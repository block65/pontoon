//! Command line: global options, compose file discovery, and subcommand dispatch.
//!
//! Data goes to stdout; status, warnings and errors to stderr, as docker compose does.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};

use crate::commands::{self, UsageError};
use crate::compose::Compose;
use crate::config::config_json;
use crate::egress;
use crate::environ::Environ;
use crate::global::{Host, Mapping};
use crate::hostnet;
use crate::paths::owner_uid;
use crate::project::Project;

const USAGE: &str = "\
usage: pontoon [-f FILE] [-p NAME] [COMMAND]

Compose topologies of QEMU microVMs. With no command, launch the project's
VMs if they are not running and open a terminal in the default VM, as
`pontoonx` does.

options:
  -f, --file, --compose FILE   pontoon.yml to use (default: the global project config.yml maps
                               this directory to, else walk up from the current directory)
  -p, --project-name NAME      project name (default: the mapping's instance, else
                               PONTOON_PROJECT_NAME, then `name:` in pontoon.yml, then the
                               directory name); a shared project in config.yml, one with
                               exports, is selected by its name from anywhere
  -h, --help                   show this help

commands:
  config                       validate and show the resolved configuration
  doctor                       check prerequisites, build state and memory sizing
  build [--refresh] [VM...]    build VMs' initrds from their layers (--refresh: current base image
                               and packages, not the pinned ones)
  build-kernel [--no-cache]    build the guest kernel (kept while it exists; --no-cache rebuilds)
  up [VM...]                   launch VMs and what they depend on; report running ones that are out of date
  start [VM...]                launch VMs that are not running
  restart [VM...]              stop VMs and launch them again
  ps [VM...]                   show VM status
  logs [VM...] [--lines N]     print one VM's console log, or follow several interleaved
  exec [-u USER] [--timeout N] VM COMMAND [ARG...]
                               run a command in a VM (as pontoon unless -u; default timeout 30s)
  shell [-u USER] [-w DIR] [VM] [-- COMMAND [ARG...]]
                               open a terminal of your own in a VM, running a login shell or
                               COMMAND; default or only VM if none
  console [VM]                 attach to a VM's one serial console; default or only VM if none (Ctrl-] detaches)
  cp SRC DEST                  copy a file between the host and a VM (VM:PATH on one side)
  stop [VM...] [--force]       stop VMs, keeping their runtime directories (--force: even an
                               export's service with consumers attached)
  kill [-s SIGNAL] [VM...]     send a signal to VMs (default: KILL)
  rm [-s] [VM...]              remove stopped VMs' runtime directories (-s: stop them first)
  down [VM...] [--purge] [--force]
                               stop VMs and remove their runtime files (--purge: logs too,
                               and volumes without VMs named; --force: even an export's
                               service with consumers attached)
  network up|down              create or remove the host bridges, TAPs and egress rules of the
                               project's `host: true` networks (as root; PONTOON_IPTABLES=false
                               leaves iptables alone)
  flows [--follow] [--json] [FLOW [request|response]]
                               list the requests through the project's proxy, follow them as
                               they end, show one with its headers, or write one of its bodies
  mcp                          serve the project's VMs to an MCP client on stdin and stdout
  version                      show pontoon's version
";

/// Exit status for a command line pontoon cannot parse.
pub const USAGE_ERROR: u8 = 2;

/// Global options and the command they precede.
#[derive(Debug, Default, PartialEq)]
struct Args {
    compose: Option<PathBuf>,
    project_name: Option<String>,
    command: Option<String>,
    rest: Vec<OsString>,
}

/// What the command line asks for.
enum Parsed {
    Run(Args),
    Help,
}

fn parse_args(raw: impl IntoIterator<Item = OsString>) -> Result<Parsed, lexopt::Error> {
    use lexopt::prelude::*;
    let mut parser = lexopt::Parser::from_args(raw);
    let mut args = Args::default();
    while let Some(arg) = parser.next()? {
        match arg {
            Short('f') | Long("file" | "compose") => args.compose = Some(parser.value()?.into()),
            Short('p') | Long("project-name") => {
                args.project_name = Some(parser.value()?.string()?);
            }
            Short('h') | Long("help") => return Ok(Parsed::Help),
            Value(command) => {
                args.command = Some(command.string()?);
                args.rest = parser.raw_args()?.collect();
                break;
            }
            _ => return Err(arg.unexpected()),
        }
    }
    Ok(Parsed::Run(args))
}

/// Run pontoon with this process's arguments and environment.
pub fn main() -> ExitCode {
    let args = match parse_args(std::env::args_os().skip(1)) {
        Ok(Parsed::Run(args)) => args,
        Ok(Parsed::Help) => {
            return if print_stdout(USAGE).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        Err(error) => return usage_error(&error.to_string()),
    };
    let Some(command) = args.command.as_deref() else {
        return go(&args, None);
    };
    match command {
        "exec" => return crate::exec::main(&args.rest, || load_project_warning(&args)),
        "cp" => return crate::cp::main(&args.rest, || load_project_warning(&args)),
        "shell" => return crate::terminal::main(&args.rest, || load_project_warning(&args)),
        "console" => return crate::console::main(&args.rest, || load_project_warning(&args)),
        "mcp" => return crate::mcp::main(&args.rest, &|| load_project_warning(&args)),
        "flows" => return flows(&args),
        // Not in the usage: pontoon starts it itself, one per switched socket network.
        crate::switch::COMMAND => return crate::switch::main(&args.rest),
        // Likewise, one per VM with captures.
        crate::capture::COMMAND => return crate::capture::main(&args.rest),
        // Likewise, one per VM.
        crate::consolelog::COMMAND => return crate::consolelog::main(&args.rest),
        crate::publish::COMMAND => return crate::publish::main(&args.rest),
        _ => {}
    }
    if !args.rest.is_empty() && command != "network" && !commands::COMMANDS.contains(&command) {
        let extra: Vec<String> = args
            .rest
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        return usage_error(&format!("unrecognized arguments: {}", extra.join(" ")));
    }
    let env = Environ::from_process();
    let mut warnings = Vec::new();
    let result = match command {
        "version" => print_stdout(&format!("pontoon {}\n", crate::VERSION)),
        "config" => config(&args, &env, &mut warnings),
        "network" => network(&args, &env, &mut warnings),
        name if commands::COMMANDS.contains(&name) => load_project(&args, &env, &mut warnings)
            .and_then(|project| commands::run(&project, name, args.rest.clone(), &env)),
        other => return usage_error(&format!("unknown command {other:?}")),
    };
    for warning in &warnings {
        eprintln!("warning: {warning}");
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.is::<commands::Silent>() => ExitCode::FAILURE,
        Err(error) if error.is::<commands::UsageError>() => usage_error(&error.to_string()),
        Err(error) => {
            for line in format!("{error:#}").lines() {
                eprintln!("error: {line}");
            }
            ExitCode::FAILURE
        }
    }
}

/// `pontoonx`: as `pontoon` with no command, for `vm` (default: the
/// project's default VM). pontoon's own helpers, started as this
/// executable, run as they would under `pontoon`.
pub fn main_x() -> ExitCode {
    let mut argv = std::env::args_os().skip(1).peekable();
    if argv
        .peek()
        .is_some_and(|arg| arg.to_string_lossy().starts_with("__"))
    {
        return main();
    }
    let parsed = match parse_args(argv) {
        Ok(Parsed::Run(parsed)) => parsed,
        Ok(Parsed::Help) => {
            return if print_stdout(USAGE_X).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        Err(error) => {
            eprint!("{USAGE_X}");
            eprintln!("error: {error}");
            return ExitCode::from(USAGE_ERROR);
        }
    };
    if !parsed.rest.is_empty() {
        eprint!("{USAGE_X}");
        eprintln!("error: one VM at most");
        return ExitCode::from(USAGE_ERROR);
    }
    let vm = parsed.command.clone().map(OsString::from);
    go(&parsed, vm)
}

const USAGE_X: &str = "\
usage: pontoonx [-f FILE] [-p NAME] [VM]

Launch the project's VMs if they are not running (VM and what it depends on,
when named), then open a terminal in VM (default: the project's default VM).
The same as `pontoon` with no command, or `pontoon up [VM] && pontoon shell [VM]`.
";

/// `pontoon` with no command, and `pontoonx`: `up` (just `vm` and its
/// dependencies when named), then `shell` on `vm`.
fn go(args: &Args, vm: Option<OsString>) -> ExitCode {
    let env = Environ::from_process();
    let mut warnings = Vec::new();
    let project = match load_project(args, &env, &mut warnings) {
        Ok(project) => project,
        Err(error) if vm.is_none() && args.compose.is_none() => {
            for warning in &warnings {
                eprintln!("warning: {warning}");
            }
            return usage_error(&format!(
                "a command is required, or a project here to start: {error:#}"
            ));
        }
        Err(error) => {
            for line in format!("{error:#}").lines() {
                eprintln!("error: {line}");
            }
            return ExitCode::FAILURE;
        }
    };
    for warning in &warnings {
        eprintln!("warning: {warning}");
    }
    let vms: Vec<OsString> = vm.into_iter().collect();
    match commands::run(&project, "up", vms.clone(), &env) {
        Ok(()) => {}
        Err(error) if error.is::<commands::Silent>() => return ExitCode::FAILURE,
        Err(error) => {
            for line in format!("{error:#}").lines() {
                eprintln!("error: {line}");
            }
            return ExitCode::FAILURE;
        }
    }
    crate::terminal::main(&vms, || Ok(project))
}

/// `pontoon flows`; its data goes to stdout.
fn flows(args: &Args) -> ExitCode {
    let result = load_project_warning(args).and_then(|project| {
        crate::flows::flows(&project, args.rest.clone(), &mut std::io::stdout().lock())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if crate::logs::is_broken_pipe(&error) => ExitCode::SUCCESS,
        Err(error) if error.is::<UsageError>() => usage_error(&error.to_string()),
        Err(error) => {
            for line in format!("{error:#}").lines() {
                eprintln!("error: {line}");
            }
            ExitCode::FAILURE
        }
    }
}

fn usage_error(message: &str) -> ExitCode {
    eprint!("{USAGE}");
    eprintln!("error: {message}");
    ExitCode::from(USAGE_ERROR)
}

fn print_stdout(text: &str) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .context("cannot write to stdout")
}

/// Load the project the command line names: `-f`'s file; else the shared
/// project `-p` names, one with exports in the host's `config.yml`; else the
/// global project `config.yml` maps this directory to; else the nearest pontoon.yml.
fn load_project(args: &Args, env: &Environ, warnings: &mut Vec<String>) -> Result<Project> {
    if let Some(path) = &args.compose {
        let compose = Compose::load(path, env, warnings)?;
        return Project::new(compose, args.project_name.as_deref(), env);
    }
    let cwd = std::env::current_dir().context("cannot read the current directory")?;
    let host = Host::load(env)?;
    if let Some(host) = &host
        && let Some(provider) = args
            .project_name
            .as_deref()
            .and_then(|name| host.provider(name))
    {
        return Project::provider(host, &provider, env, warnings);
    }
    if let Some(host) = &host
        && let Some(mapping) = host.mapping(&cwd)?
    {
        if let Some(local) = shadowed_compose(&cwd, &mapping.directory) {
            warnings.push(format!(
                "ignoring {}: {} maps {} to project {}; pass -f to use the file",
                local.display(),
                host.config.display(),
                mapping.written,
                mapping.project
            ));
        }
        let compose = Compose::global(host, &mapping, env, warnings)?;
        return Project::mapped(compose, host, &mapping, args.project_name.as_deref(), env);
    }
    if let Some((host, mapping)) = host
        .as_ref()
        .and_then(|host| Some((host, owned_instance(host, args, env)?)))
    {
        let compose = Compose::global(host, &mapping, env, warnings)?;
        return Project::mapped(compose, host, &mapping, args.project_name.as_deref(), env);
    }
    let compose = Compose::load(&find_compose(&cwd)?, env, warnings)?;
    Project::new(compose, args.project_name.as_deref(), env)
}

/// For `ps` and `down` outside every mapped directory, the mapping whose
/// instance `-p` names, when `config.yml` owns that instance's runtime
/// directory: the way to see and stop an instance whose directory has moved.
fn owned_instance(host: &Host, args: &Args, env: &Environ) -> Option<Mapping> {
    if !matches!(args.command.as_deref(), Some("ps" | "down")) {
        return None;
    }
    let name = args.project_name.as_deref()?;
    let mapping = host.instance(name)?;
    let run_dir = crate::paths::runtime_root(env).ok()?.join(name);
    let owner = crate::runtime::project_owner(&run_dir)?;
    (Path::new(&owner) == crate::paths::resolve(&host.config)).then_some(mapping)
}

/// The nearest pontoon.yml from `dir` up to the mapped directory `root`, which the mapping overrides.
fn shadowed_compose(dir: &Path, root: &Path) -> Option<PathBuf> {
    let dir = crate::paths::resolve(dir);
    dir.ancestors()
        .take_while(|ancestor| ancestor.starts_with(root))
        .map(|ancestor| ancestor.join("pontoon.yml"))
        .find(|candidate| candidate.exists())
}

/// [`load_project`] from this process's environment, printing compose warnings as they arise.
fn load_project_warning(args: &Args) -> Result<Project> {
    let mut warnings = Vec::new();
    let project = load_project(args, &Environ::from_process(), &mut warnings);
    for warning in &warnings {
        eprintln!("warning: {warning}");
    }
    project
}

fn config(args: &Args, env: &Environ, warnings: &mut Vec<String>) -> Result<()> {
    let project = load_project(args, env, warnings)?;
    let json = serde_json::to_string_pretty(&config_json(&project)?)?;
    print_stdout(&format!("{json}\n"))
}

/// `pontoon network up` or `network down`; status goes to stderr.
fn network(args: &Args, env: &Environ, warnings: &mut Vec<String>) -> Result<()> {
    let words: Vec<_> = args.rest.iter().map(|arg| arg.to_string_lossy()).collect();
    let up = match words.first().map(AsRef::as_ref) {
        Some("up") => true,
        Some("down") => false,
        Some(other) => return Err(UsageError(format!("network: unknown action {other:?}")).into()),
        None => return Err(UsageError("network: up or down is required".to_owned()).into()),
    };
    if words.len() > 1 {
        let extra = words[1..].join(" ");
        return Err(UsageError(format!("unrecognized arguments: {extra}")).into());
    }
    let iptables = egress::enabled(env.get(egress::ENV_IPTABLES))?;
    let project = load_project(args, env, warnings)?;
    let mut stderr = std::io::stderr().lock();
    if up {
        hostnet::up(&project, owner_uid(env), iptables, &mut stderr)
    } else {
        hostnet::down(&project, iptables, &mut stderr)
    }
}

/// The nearest pontoon.yml in `dir` or a directory above it, as docker compose finds its file.
///
/// # Errors
/// There is none.
pub fn find_compose(dir: &Path) -> Result<PathBuf> {
    match dir
        .ancestors()
        .map(|dir| dir.join("pontoon.yml"))
        .find(|candidate| candidate.exists())
    {
        Some(found) => Ok(found),
        None => bail!(
            "no pontoon.yml in {} or any directory above it; pass -f",
            dir.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(words: &[&str]) -> Args {
        match parse_args(words.iter().map(OsString::from)) {
            Ok(Parsed::Run(args)) => args,
            _ => panic!("{words:?} did not parse"),
        }
    }

    #[test]
    fn global_options_precede_the_command() {
        let args = parse(&["-f", "x.yml", "--project-name=demo", "config"]);
        assert_eq!(args.compose, Some(PathBuf::from("x.yml")));
        assert_eq!(args.project_name.as_deref(), Some("demo"));
        assert_eq!(args.command.as_deref(), Some("config"));
        assert_eq!(args.rest, Vec::<OsString>::new());
        assert_eq!(
            parse(&["--compose", "y.yml", "-pdemo", "version"]).compose,
            Some(PathBuf::from("y.yml"))
        );
    }

    #[test]
    fn arguments_after_the_command_are_the_commands() {
        assert_eq!(parse(&["exec", "-u", "root", "vm", "ls"]).rest.len(), 4);
    }

    #[test]
    fn unknown_option_is_an_error() {
        assert!(parse_args(["--nope"].into_iter().map(OsString::from)).is_err());
    }
}
