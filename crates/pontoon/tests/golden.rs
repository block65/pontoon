//! Each golden case's config, launch plan, QEMU argv, guest environment and
//! Dockerfiles match those recorded in its expected.json.

use std::fs;
use std::path::{Path, PathBuf};

use pontoon::compose::{Compose, attachments};
use pontoon::config::config_json;
use pontoon::environ::Environ;
use pontoon::environment::{env_digest, render_guest_env};
use pontoon::project::Project;
use pontoon::qemu::{argv, kernel_cmdline};
use serde_json::{Value, json};

/// The state home, under the runtime home, where volumes are made as a launch makes them.
fn state_home(runtime_home: &Path) -> PathBuf {
    runtime_home.join("state")
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).expect("repository root")
}

/// Every case directory: corpus cases hold a pontoon.yml, example cases a case.json naming one.
fn cases() -> Vec<PathBuf> {
    fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .expect("readable")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        for entry in entries {
            if entry.is_dir() {
                if entry.join("pontoon.yml").exists() || entry.join("case.json").exists() {
                    found.push(entry.clone());
                }
                walk(&entry, found);
            }
        }
    }
    let mut found = Vec::new();
    walk(&golden_dir(), &mut found);
    found
}

/// A runtime directory short enough for the socket paths under it.
struct RuntimeHome(PathBuf);

impl RuntimeHome {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("pt-golden-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("runtime home");
        Self(dir)
    }
}

impl Drop for RuntimeHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Outcome {
    stderr: String,
    project: Option<Project>,
}

fn run(case: &Path, spec: &Value, runtime_home: &Path) -> (Outcome, PathBuf) {
    let compose = match spec.get("compose").and_then(Value::as_str) {
        Some(rel) => repo_root().join(rel),
        None => case.join("pontoon.yml"),
    };
    let mut env: Environ = [("PATH", "/usr/bin:/bin"), ("HOME", "/golden-home")]
        .into_iter()
        .collect();
    env.set("XDG_RUNTIME_DIR", runtime_home.to_string_lossy());
    env.set("XDG_STATE_HOME", state_home(runtime_home).to_string_lossy());
    for (name, value) in spec
        .get("env")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        env.set(name, value.as_str().expect("env values are strings"));
    }
    let cli_name = spec.get("project").and_then(Value::as_str);
    let mut warnings = Vec::new();
    let loaded = Compose::load(&compose, &env, &mut warnings)
        .and_then(|loaded| Project::new(loaded, cli_name, &env));
    let mut stderr = String::new();
    for warning in &warnings {
        stderr.push_str("warning: ");
        stderr.push_str(warning);
        stderr.push('\n');
    }
    let project = match loaded {
        Ok(project) => Some(project),
        Err(error) => {
            stderr.extend(
                format!("{error:#}")
                    .lines()
                    .map(|line| format!("error: {line}\n")),
            );
            None
        }
    };
    let base = compose
        .parent()
        .expect("compose has a directory")
        .to_path_buf();
    (Outcome { stderr, project }, base)
}

fn placeholders(text: &str, base: &Path, runtime_home: &Path) -> String {
    let mut text = text.to_owned();
    for (path, name) in [
        // The shared kernel: under the cache HOME gives, keyed by the
        // kernel's definition, which would otherwise churn every golden.
        (
            format!(
                "/golden-home/.cache/pontoon/kernel/{}",
                pontoon::kernel::definition_key()
            ),
            "{kernel}",
        ),
        (format!("{}/pontoon", runtime_home.display()), "{run_root}"),
        (
            format!("{}/pontoon", state_home(runtime_home).display()),
            "{state_root}",
        ),
        (base.display().to_string(), "{base}"),
        (repo_root().display().to_string(), "{repo}"),
    ] {
        text = text.replace(&path, name);
    }
    text
}

/// `text` with each root size cap as `{root_cap}`.
fn mask_root_cap(text: &str) -> String {
    const KEY: &str = "initramfs_options=size=";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(KEY) {
        let (head, tail) = rest.split_at(at + KEY.len());
        out.push_str(head);
        let digits = tail
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(tail.len());
        out.push_str(if digits > 0 { "{root_cap}" } else { "" });
        rest = &tail[digits..];
    }
    out.push_str(rest);
    out
}

fn plan(project: &Project) -> Value {
    let compose = &project.compose;
    let mut vms = serde_json::Map::new();
    for (index, (vm, svc)) in compose.services().enumerate() {
        let interfaces: Vec<Value> = attachments(svc)
            .enumerate()
            .map(|(iface, (net, _))| {
                let tap = if compose.network_flag(net, "host") {
                    json!(project.tap(vm, iface))
                } else {
                    Value::Null
                };
                json!({"network": net, "mac": project.mac(vm, iface), "tap": tap})
            })
            .collect();
        vms.insert(
            vm.to_owned(),
            json!({
                "index": index,
                "cid": project.cid(vm),
                "interfaces": interfaces,
                "cmdline": kernel_cmdline(project, vm).unwrap(),
                "env_sha256": env_digest(&guest_env(svc)),
            }),
        );
    }
    let links: serde_json::Map<String, Value> = compose
        .links
        .iter()
        .map(|link| {
            (
                link.network.clone(),
                json!({"listener": link.listener, "connector": link.connector}),
            )
        })
        .collect();
    let bridges: serde_json::Map<String, Value> = compose
        .host_networks()
        .map(|net| (net.to_owned(), json!(project.bridge(net))))
        .collect();
    let switches: serde_json::Map<String, Value> = project
        .switched_networks()
        .map(|net| {
            let args = project.switch_options(net).map_or_else(
                |error| json!(format!("error: {error:#}")),
                |options| json!(options.args()),
            );
            (net.to_owned(), args)
        })
        .collect();
    json!({
        "project": project.name,
        "cid_base": project.cid_base,
        "launch_order": compose.launch_order,
        "links": links,
        "bridges": bridges,
        "switches": switches,
        "vms": vms,
    })
}

fn guest_env(svc: &pontoon::yaml::Map) -> String {
    let env = svc.get("environment").and_then(pontoon::yaml::Node::as_map);
    render_guest_env(
        env.into_iter()
            .flat_map(pontoon::yaml::Map::iter)
            .filter_map(|(key, value)| Some((key.as_str()?, value.as_str()?))),
    )
}

/// Text as its lines, which read and diff better in JSON than one escaped string.
fn lines(text: &str) -> Value {
    let body = text.strip_suffix('\n').unwrap_or(text);
    json!(body.split('\n').collect::<Vec<_>>())
}

/// What a case's run produces, as recorded in its expected.json; empty outputs are left out.
fn outputs(case: &Path, runtime_home: &Path) -> Value {
    let spec = fs::read_to_string(case.join("case.json")).map_or(Value::Null, |text| {
        serde_json::from_str(&text).expect("case.json")
    });
    let (outcome, base) = run(case, &spec, runtime_home);
    let mut out = serde_json::Map::new();
    let stderr = placeholders(&outcome.stderr, &base, runtime_home);
    let Some(project) = outcome.project else {
        out.insert("error".into(), lines(&stderr));
        return Value::Object(out);
    };
    if !stderr.is_empty() {
        out.insert("stderr".into(), lines(&stderr));
    }
    // Placeholders go in through the text, so a path inside any string is caught.
    let json = |value: Value| -> Value {
        let text = serde_json::to_string(&value).expect("JSON");
        serde_json::from_str(&placeholders(&text, &base, runtime_home)).expect("JSON")
    };
    // An example's build directory is `pontoon build`'s, so the root's size
    // cap, which counts a built image, varies with what was built there.
    let example = spec.get("compose").is_some();
    let unbuilt = |value: Value| -> Value {
        if example {
            let text = serde_json::to_string(&value).expect("JSON");
            serde_json::from_str(&mask_root_cap(&text)).expect("JSON")
        } else {
            value
        }
    };
    out.insert(
        "config".into(),
        json(config_json(&project).expect("config")),
    );
    out.insert("plan".into(), unbuilt(json(plan(&project))));
    let argvs: serde_json::Map<String, Value> = project
        .compose
        .services()
        .map(|(vm, _)| {
            for dir in project.compose.volume_dirs(vm) {
                fs::create_dir_all(dir).expect("volume directory");
            }
            let got = argv(&project, vm, "{console_fd}", &|_| Some("{fd}".to_owned())).map_or_else(
                |error| json!(format!("error: {error:#}")),
                |argv| json!(argv),
            );
            (vm.to_owned(), got)
        })
        .collect();
    out.insert("qemu".into(), unbuilt(json(Value::Object(argvs))));
    let mut envs = serde_json::Map::new();
    let mut dockerfiles = serde_json::Map::new();
    for (vm, svc) in project.compose.services() {
        let env = guest_env(svc);
        if !env.is_empty() {
            envs.insert(vm.to_owned(), lines(&env));
        }
        if example {
            let dockerfile = pontoon::initrd::plan(
                &project.compose,
                vm,
                &Environ::default(),
                Path::new("/unused/pontoon-agent"),
            )
            .map_or_else(|error| format!("error: {error:#}"), |plan| plan.dockerfile);
            dockerfiles.insert(vm.to_owned(), lines(&dockerfile));
        }
    }
    if !envs.is_empty() {
        out.insert("env".into(), Value::Object(envs));
    }
    if !dockerfiles.is_empty() {
        out.insert("dockerfile".into(), Value::Object(dockerfiles));
    }
    Value::Object(out)
}

/// With `PONTOON_UPDATE_GOLDENS=1` (`just goldens`) each expected.json is rewritten instead.
#[test]
fn every_case_matches_its_goldens() {
    let runtime_home = RuntimeHome::new();
    let cases = cases();
    assert!(cases.len() > 30, "found only {} golden cases", cases.len());
    let update = std::env::var_os("PONTOON_UPDATE_GOLDENS").is_some_and(|value| value == "1");
    let mut failures = Vec::new();
    for case in &cases {
        let got = outputs(case, &runtime_home.0);
        let path = case.join("expected.json");
        if update {
            let text = serde_json::to_string_pretty(&got).expect("JSON") + "\n";
            fs::write(&path, text).expect("expected.json");
            continue;
        }
        let want: Value = fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or(Value::Null);
        if got != want {
            failures.push(format!(
                "== {}\n--- got\n{}\n--- want\n{}",
                case.strip_prefix(golden_dir()).unwrap_or(case).display(),
                serde_json::to_string_pretty(&got).expect("JSON"),
                serde_json::to_string_pretty(&want).expect("JSON"),
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}
