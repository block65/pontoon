//! The tools `pontoon mcp` serves, and the audit log of their calls.
//!
//! Each call loads the project afresh, so an edit to pontoon.yml applies to
//! the next call. A tool that fails reports its error as the call's result.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::{Map, Value, json};

use crate::agent_client::CappedOutput;
use crate::config::config_json;
use crate::cp::{Transfer, copy};
use crate::environ::Environ;
use crate::guest::{
    Command, EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES, EXEC_TIMEOUT_S, Guest, Timeouts,
};
use crate::launch::Caller;
use crate::logfile::read_log_tail;
use crate::mcp::{INVALID_PARAMS, RpcError};
use crate::paths::{owner_uid, sudo_ids};
use crate::project::Project;
use crate::term::{printable, printable_bytes};
use crate::vmstate::VmState;
use crate::yaml::repr_str;
use crate::{launch, lifecycle, ps};

/// Every tool, in the order `tools/list` gives them.
pub const TOOL_NAMES: [&str; 12] = [
    "helo",
    "topology_get",
    "range_up",
    "range_down",
    "range_status",
    "vm_exec",
    "vm_bulk_exec",
    "vm_cp",
    "vm_logs",
    "vm_restart",
    "proxy_flows",
    "proxy_flow",
];
/// Flows `proxy_flows` lists unless asked for more or fewer.
const FLOWS_LIMIT: u64 = 50;
/// Bytes of a body `proxy_flow` returns unless asked for more or fewer.
const FLOW_BODY_BYTES: u64 = 64 * 1024;
/// Most VMs `vm_bulk_exec` runs a command on at once; each holds up to
/// [`EXEC_OUTPUT_HEAD_BYTES`] + [`EXEC_OUTPUT_TAIL_BYTES`] of output.
pub const BULK_WORKERS: usize = 8;
const LOG_LINES: u64 = 50;

type Args = Map<String, Value>;

/// The tools, each loading the project with `load` when called.
pub struct Tools<'a> {
    load: &'a dyn Fn() -> Result<Project>,
}

impl<'a> Tools<'a> {
    /// Tools that load the project with `load`.
    #[must_use]
    pub fn new(load: &'a dyn Fn() -> Result<Project>) -> Self {
        Self { load }
    }

    /// The tools as `tools/list` describes them.
    #[must_use]
    pub fn list(&self) -> Value {
        let none = json!({"type": "object", "properties": {}});
        let vm = json!({"type": "string", "description": "VM name or IPv4 address"});
        let command =
            json!({"type": "string", "description": "Shell command line run by /bin/sh in the VM"});
        let timeout = json!({
            "type": "integer",
            "minimum": 1,
            "default": EXEC_TIMEOUT_S,
            "description": "Seconds the command may run before it is killed",
        });
        let user = json!({
            "type": "string",
            "default": "pontoon",
            "description": "User to run the command as. Use root only for what needs it: interfaces, routes, firewall rules, tcpdump.",
        });
        with_proxy_tools(json!([
            {
                "name": "helo",
                "description": "Check the server answers; returns pontoon's version and how many VMs run.",
                "inputSchema": none,
            },
            {
                "name": "topology_get",
                "description": "The resolved pontoon.yml as JSON, environment values blanked.",
                "inputSchema": none,
            },
            {
                "name": "range_up",
                "description": "Launch every VM not running and wait for each to boot and pass its healthcheck. The host network must already be up.",
                "inputSchema": none,
            },
            {
                "name": "range_down",
                "description": "Stop every VM and remove its runtime files. Logs are kept.",
                "inputSchema": none,
            },
            {
                "name": "range_status",
                "description": "Each network's and VM's status.",
                "inputSchema": none,
            },
            {
                "name": "vm_exec",
                "description": "Run a shell command in a VM, by default as the unprivileged 'pontoon' user. Returns stdout and stderr, with '[exit status N]' appended when it exits non-zero.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"vm": vm, "command": command, "timeout_s": timeout, "user": user},
                    "required": ["vm", "command"],
                },
            },
            {
                "name": "vm_bulk_exec",
                "description": "Run one shell command in several VMs at once. Returns a JSON object of each VM's output, as vm_exec gives it.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "vms": {"type": "array", "items": vm, "minItems": 1},
                        "command": command,
                        "timeout_s": timeout,
                        "user": user,
                    },
                    "required": ["vms", "command"],
                },
            },
            {
                "name": "vm_cp",
                "description": "Copy a file from the project directory into a VM, keeping its permission bits.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "vm": vm,
                        "src": {"type": "string", "description": "File in the project directory, relative to it or absolute"},
                        "dst": {"type": "string", "description": "Path in the VM; a directory receives the file under its own name"},
                    },
                    "required": ["vm", "src", "dst"],
                },
            },
            {
                "name": "vm_logs",
                "description": "The last lines of a VM's console log, read on the host.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "vm": vm,
                        "lines": {"type": "integer", "minimum": 0, "default": LOG_LINES},
                    },
                    "required": ["vm"],
                },
            },
            {
                "name": "vm_restart",
                "description": "Stop a VM and launch it again, waiting for it to boot and pass its healthcheck. Its filesystem starts fresh.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"vm": vm},
                    "required": ["vm"],
                },
            },
        ]))
    }

    /// Run the tool `name`: its result, `isError` when it failed.
    ///
    /// # Errors
    /// There is no tool `name`.
    pub fn call(&self, name: &str, args: &Args) -> Result<Value, RpcError> {
        if !TOOL_NAMES.contains(&name) {
            return Err(RpcError::new(
                INVALID_PARAMS,
                format!("unknown tool: {name}"),
            ));
        }
        let outcome = (self.load)().and_then(|project| {
            let request = serde_json::to_string(args).unwrap_or_default();
            audit(&project, &format!("REQ {name} {request}"));
            let outcome = run(&project, name, args);
            let entry = match &outcome {
                Ok(text) => format!("RES {name} ok {text}"),
                Err(error) => format!("RES {name} error {error:#}"),
            };
            audit(&project, &entry);
            outcome
        });
        Ok(match outcome {
            Ok(text) => json!({"content": [{"type": "text", "text": text}], "isError": false}),
            Err(error) => json!({
                "content": [{"type": "text", "text": format!("error: {error:#}")}],
                "isError": true,
            }),
        })
    }
}

/// `tools` and, after them, the tools that read the project's proxy, as `tools/list` describes them.
fn with_proxy_tools(mut tools: Value) -> Value {
    let proxy = [
        json!({
            "name": "proxy_flows",
            "description": "The most recent HTTP requests through the project's intercepting proxy, oldest first, as JSON: each with its id, consumer, method, url, status, sizes and timings, and why it was denied or failed. The project must serve its flows (PROXY_FLOWS_LISTEN on the proxy's service, published with ports).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "consumer": {"type": "string", "description": "Only this consumer project instance's requests"},
                    "limit": {"type": "integer", "minimum": 1, "default": FLOWS_LIMIT, "description": "The most recent this many"},
                },
            },
        }),
        json!({
            "name": "proxy_flow",
            "description": "One request through the proxy, by the id proxy_flows gives: its request and response headers as JSON, and with 'body' one of its bodies, which the proxy holds only while PROXY_CAPTURE_BODIES is set. A header carrying a credential the proxy put in shows the credential's binding, never its value.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer", "minimum": 1},
                    "body": {"type": "string", "enum": ["request", "response"], "description": "Also return this body, as text"},
                    "max_bytes": {"type": "integer", "minimum": 1, "default": FLOW_BODY_BYTES, "description": "The first this many bytes of the body"},
                },
                "required": ["id"],
            },
        }),
    ];
    if let Some(tools) = tools.as_array_mut() {
        tools.extend(proxy);
    }
    tools
}

fn run(project: &Project, name: &str, args: &Args) -> Result<String> {
    if !matches!(name, "helo" | "topology_get") {
        project.check_claim()?;
    }
    let env = Environ::from_process();
    let caller = Caller {
        owner: sudo_ids(&env),
        uid: owner_uid(&env),
    };
    match name {
        "helo" => helo(project),
        "topology_get" => Ok(serde_json::to_string_pretty(&topology(project)?)?),
        "range_up" => reported(|status| {
            launch::ensure_built(project, &[], "up", &env, status)?;
            launch::up(project, &[], &caller, status)
        }),
        "range_down" => reported(|status| {
            lifecycle::down(
                project,
                &[],
                &lifecycle::DownOptions::default(),
                caller.uid,
                status,
            )
        }),
        "range_status" => reported(|out| ps::ps(project, &[], caller.uid, out)),
        "vm_exec" => {
            let vm = find_vm(project, args)?;
            exec(project, vm, &ExecArgs::parse(args)?)
        }
        "vm_bulk_exec" => bulk_exec(project, args),
        "vm_cp" => cp(project, args, caller.owner),
        "vm_logs" => logs(project, args),
        "vm_restart" => {
            let vm = find_vm(project, args)?.to_owned();
            let vms = [vm];
            reported(|status| {
                launch::ensure_built(project, &vms, "restart", &env, status)?;
                launch::restart(project, &vms, &caller, status)
            })
        }
        "proxy_flows" => proxy_flows(project, args),
        "proxy_flow" => proxy_flow(project, args),
        other => bail!("unknown tool {other}"),
    }
}

fn proxy_flows(project: &Project, args: &Args) -> Result<String> {
    let limit = usize::try_from(int_arg(args, "limit", FLOWS_LIMIT, 1)?).unwrap_or(usize::MAX);
    let consumer = args.get("consumer").and_then(Value::as_str);
    let flows: Vec<_> = crate::flows::connect(project)?
        .flows()?
        .into_iter()
        .filter(|flow| consumer.is_none_or(|consumer| flow.consumer.as_deref() == Some(consumer)))
        .collect();
    let recent: Vec<Value> = flows[flows.len().saturating_sub(limit)..]
        .iter()
        .map(|flow| {
            let mut summary = crate::flows::flow_json(flow);
            // Headers are proxy_flow's to give.
            if let Some(summary) = summary.as_object_mut() {
                summary.remove("request_headers");
                summary.remove("response_headers");
            }
            summary
        })
        .collect();
    Ok(printable(&serde_json::to_string_pretty(&recent)?))
}

fn proxy_flow(project: &Project, args: &Args) -> Result<String> {
    let id = args
        .get("id")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("id must be a flow's number"))?;
    let direction = match args.get("body").and_then(Value::as_str) {
        None => None,
        Some(name) => Some(
            pontoon_proxy_proto::Direction::from_name(name)
                .ok_or_else(|| anyhow!("body must be request or response"))?,
        ),
    };
    let max_bytes =
        usize::try_from(int_arg(args, "max_bytes", FLOW_BODY_BYTES, 1)?).unwrap_or(usize::MAX);
    let mut client = crate::flows::connect(project)?;
    let flow = client
        .flow(id)?
        .ok_or_else(|| anyhow!("the proxy does not hold flow {id}"))?;
    let mut text = printable(&serde_json::to_string_pretty(&crate::flows::flow_json(
        &flow,
    ))?);
    if let Some(direction) = direction {
        let body = client.body(id, direction)?;
        let shown = &body[..body.len().min(max_bytes)];
        let _ = write!(
            text,
            "\n\n{} body, the first {} of {} bytes held ({} passed):\n{}",
            direction.name(),
            shown.len(),
            body.len(),
            flow.body(direction).size,
            printable_bytes(shown)
        );
    }
    Ok(text)
}

/// What `run` wrote to `out`; when it failed, its error with that output after it.
fn reported(run: impl FnOnce(&mut Vec<u8>) -> Result<()>) -> Result<String> {
    let mut out = Vec::new();
    let result = run(&mut out);
    let text = printable_bytes(&out);
    match result {
        Ok(()) => Ok(text),
        Err(error) if text.is_empty() => Err(error),
        Err(error) => Err(anyhow!("{error:#}\n{text}")),
    }
}

fn helo(project: &Project) -> Result<String> {
    let all: Vec<String> = project.compose.service_names().map(str::to_owned).collect();
    let running = project.running_vms(&all)?.len();
    Ok(json!({
        "status": "ok",
        "version": crate::VERSION,
        "vms": format!("{running}/{} running", all.len()),
    })
    .to_string())
}

/// The resolved topology with each service's environment values blanked and its `env_file` dropped.
///
/// # Errors
/// As [`config_json`].
pub fn topology(project: &Project) -> Result<Value> {
    let mut config = config_json(project)?;
    if let Some(services) = config.get_mut("services").and_then(Value::as_object_mut) {
        for svc in services.values_mut().filter_map(Value::as_object_mut) {
            svc.remove("env_file");
            match svc.get_mut("environment") {
                Some(Value::Object(vars)) => vars.values_mut().for_each(|value| *value = json!("")),
                Some(Value::Array(entries)) => {
                    for entry in entries.iter_mut() {
                        let name = entry
                            .as_str()
                            .and_then(|text| text.split('=').next())
                            .unwrap_or_default();
                        *entry = json!(format!("{name}="));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(config)
}

fn str_arg<'a>(args: &'a Args, key: &str) -> Result<&'a str> {
    match args.get(key) {
        Some(Value::String(text)) if !text.is_empty() => Ok(text),
        Some(Value::String(_)) => bail!("{key} must not be empty"),
        None | Some(Value::Null) => bail!("{key} is required"),
        Some(_) => bail!("{key} must be a string"),
    }
}

fn int_arg(args: &Args, key: &str, default: u64, min: u64) -> Result<u64> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => match value.as_u64() {
            Some(number) if number >= min => Ok(number),
            _ => bail!("{key} must be an integer of at least {min}"),
        },
    }
}

/// The VM `name_or_ip` names, by service name or address.
fn resolve<'p>(project: &'p Project, name_or_ip: &str) -> Result<&'p str> {
    project
        .compose
        .find_vm(name_or_ip)
        .ok_or_else(|| anyhow!("unknown VM or IP {}", repr_str(name_or_ip)))
}

fn find_vm<'p>(project: &'p Project, args: &Args) -> Result<&'p str> {
    resolve(project, str_arg(args, "vm")?)
}

/// The command, user and timeout of `vm_exec` and `vm_bulk_exec`.
struct ExecArgs {
    line: Vec<u8>,
    user: Vec<u8>,
    timeout: Duration,
}

impl ExecArgs {
    fn parse(args: &Args) -> Result<Self> {
        let timeout_s = int_arg(args, "timeout_s", u64::from(EXEC_TIMEOUT_S), 1)?;
        if timeout_s > u64::from(u32::MAX) / 1000 {
            bail!("timeout_s {timeout_s} is too long");
        }
        let user = match args.get("user") {
            None | Some(Value::Null) => "pontoon",
            Some(_) => str_arg(args, "user")?,
        };
        Ok(Self {
            line: str_arg(args, "command")?.as_bytes().to_vec(),
            user: user.as_bytes().to_vec(),
            timeout: Duration::from_secs(timeout_s),
        })
    }
}

/// The command's output, escaped, with its status after it when not 0.
fn exec(project: &Project, vm: &str, args: &ExecArgs) -> Result<String> {
    let guest = Guest::of(project, vm)?;
    let command = Command {
        line: &args.line,
        user: &args.user,
        timeout: args.timeout,
    };
    let mut output = CappedOutput::new(EXEC_OUTPUT_HEAD_BYTES, EXEC_OUTPUT_TAIL_BYTES);
    let status = guest.exec(&command, &mut output, &Timeouts::default());
    let mut text = printable_bytes(&output.bytes());
    // A command killed at its timeout keeps what it wrote, as the CLI's terminal shows it.
    let status = match status {
        Ok(status) => status,
        Err(error) if text.is_empty() => return Err(error),
        Err(error) => return Err(anyhow!("{error:#}\n{text}")),
    };
    if status != 0 {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        let _ = write!(text, "[exit status {status}]");
    }
    Ok(text)
}

fn bulk_exec(project: &Project, args: &Args) -> Result<String> {
    let names = match args.get("vms") {
        Some(Value::Array(names)) if !names.is_empty() => names,
        _ => bail!("vms must be a non-empty array of VM names or addresses"),
    };
    // A VM named twice, or by name and address, runs once: a second run
    // would wait on the first for the agent lock and could fail as busy.
    let mut vms: Vec<&str> = Vec::new();
    let mut targets = Vec::with_capacity(names.len());
    for name in names {
        let name = name
            .as_str()
            .context("vms must hold VM names or addresses")?;
        let vm = resolve(project, name)?;
        let at = vms.iter().position(|seen| *seen == vm).unwrap_or_else(|| {
            vms.push(vm);
            vms.len() - 1
        });
        targets.push((name, at));
    }
    let exec_args = ExecArgs::parse(args)?;
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<String>>> = Mutex::new(vec![None; vms.len()]);
    std::thread::scope(|scope| {
        for _ in 0..vms.len().min(BULK_WORKERS) {
            scope.spawn(|| {
                loop {
                    let at = next.fetch_add(1, Ordering::Relaxed);
                    let Some(vm) = vms.get(at) else {
                        break;
                    };
                    let text = exec(project, vm, &exec_args)
                        .unwrap_or_else(|error| format!("error: {error:#}"));
                    if let Ok(mut results) = results.lock() {
                        results[at] = Some(text);
                    }
                }
            });
        }
    });
    let results = results
        .into_inner()
        .map_err(|_| anyhow!("a vm_bulk_exec worker panicked"))?;
    let mut out = Map::new();
    for (name, at) in targets {
        out.insert(
            name.to_owned(),
            json!(results[at].clone().unwrap_or_default()),
        );
    }
    Ok(serde_json::to_string_pretty(&out)?)
}

/// Copy a file of the project directory into a VM, as `pontoon cp` does.
fn cp(project: &Project, args: &Args, owner: Option<(u32, u32)>) -> Result<String> {
    let vm = find_vm(project, args)?;
    let src_arg = str_arg(args, "src")?;
    let dst = str_arg(args, "dst")?;
    let workspace = project.compose.workspace();
    let base = workspace
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", workspace.display()))?;
    let src = base
        .join(src_arg)
        .canonicalize()
        .with_context(|| format!("cannot resolve {src_arg} in {}", base.display()))?;
    if !src.starts_with(&base) {
        bail!(
            "{src_arg} is outside the project directory {}",
            base.display()
        );
    }
    if !matches!(project.vm_state(vm)?, VmState::Running(_)) {
        bail!("{vm} is not started");
    }
    let guest = Guest::of(project, vm)?;
    let transfer = Transfer::Into {
        src,
        dest: dst.as_bytes().to_vec(),
    };
    copy(&guest, &transfer, owner, &Timeouts::default())?;
    Ok(format!("copied {src_arg} to {vm}:{dst}"))
}

fn logs(project: &Project, args: &Args) -> Result<String> {
    let vm = find_vm(project, args)?;
    let lines = usize::try_from(int_arg(args, "lines", LOG_LINES, 0)?).unwrap_or(usize::MAX);
    let path = project.vm_log(vm)?;
    if !path.exists() {
        return Ok(format!("no log for {vm} at {}", path.display()));
    }
    let tail =
        read_log_tail(&path, lines).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(printable(&tail))
}

/// Append one entry to the project's MCP audit log, as one line with its controls and newlines escaped.
fn audit(project: &Project, entry: &str) {
    let Ok(path) = project.audit_log() else {
        return;
    };
    let line = format!("[{}] {}\n", clock(), printable(entry).replace('\n', "\\n"));
    let written = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| {
            OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .open(&path)
        })
        .and_then(|mut file| file.write_all(line.as_bytes()));
    if let Err(error) = written {
        eprintln!("warning: cannot write {}: {error}", path.display());
    }
}

/// The local time of day as HH:MM:SS.
fn clock() -> String {
    // SAFETY: time accepts a null pointer.
    crate::term::time_of_day(unsafe { libc::time(std::ptr::null_mut()) })
}
