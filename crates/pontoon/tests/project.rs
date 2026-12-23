//! Project scoping: names, directories, interface names and vsock CIDs.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pontoon::compose::Compose;
use pontoon::environ::Environ;
use pontoon::project::{Project, resolve_project_name};
use pontoon::yaml::Node;
use serde_json::Value;

/// A runtime directory short enough for the socket paths under it, and a state home.
struct Roots {
    run: tempfile::TempDir,
    state: tempfile::TempDir,
}

impl Roots {
    fn new() -> Self {
        let run = tempfile::Builder::new()
            .prefix("pt-")
            .tempdir_in("/tmp")
            .unwrap();
        Self {
            run,
            state: tempfile::tempdir().unwrap(),
        }
    }

    fn env(&self) -> Environ {
        [
            ("XDG_RUNTIME_DIR", self.run.path().to_str().unwrap()),
            ("XDG_STATE_HOME", self.state.path().to_str().unwrap()),
        ]
        .into_iter()
        .collect()
    }
}

/// A pontoon.yml in `dir` whose VMs each have one interface on network `net`, plus `extra` top-level YAML.
fn compose_in(dir: &Path, vms: &[&str], extra: &str) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let mut yml = format!("{extra}networks:\n  net: {{subnet: 10.10.0.0/24}}\nservices:\n");
    for (i, vm) in vms.iter().enumerate() {
        let _ = writeln!(
            yml,
            "  {vm}:
    layers: [base]
    networks: {{net: {{ipv4_address: 10.10.0.{}}}}}",
            i + 10
        );
    }
    let path = dir.join("pontoon.yml");
    fs::write(&path, yml).unwrap();
    path
}

fn project(path: &Path, cli: Option<&str>, env: &Environ) -> anyhow::Result<Project> {
    Project::new(Compose::load(path, env, &mut Vec::new())?, cli, env)
}

#[test]
fn name_precedence_cli_env_yml_dir() {
    let path = Path::new("/nonexistent/Some Dir/pontoon.yml");
    let yml = Node::string("yml");
    assert_eq!(
        resolve_project_name(Some("cli"), Some("env"), Some(&yml), path).unwrap(),
        "cli"
    );
    assert_eq!(
        resolve_project_name(None, Some("env"), Some(&yml), path).unwrap(),
        "env"
    );
    assert_eq!(
        resolve_project_name(None, None, Some(&yml), path).unwrap(),
        "yml"
    );
    assert_eq!(
        resolve_project_name(None, None, None, path).unwrap(),
        "somedir"
    );
    assert_eq!(
        resolve_project_name(Some(""), Some(""), Some(&Node::null()), path).unwrap(),
        "somedir"
    );
}

#[test]
fn underivable_directory_name_is_rejected() {
    let error = resolve_project_name(None, None, None, Path::new("/nonexistent/.../pontoon.yml"))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "cannot derive a project name from directory '...' — pass -p"
    );
}

#[test]
fn two_projects_with_identical_topologies_share_nothing() {
    let roots = Roots::new();
    let dir = tempfile::tempdir().unwrap();
    let vms = ["vm1", "vm2"];
    let alpha = project(
        &compose_in(&dir.path().join("alpha"), &vms, ""),
        None,
        &roots.env(),
    )
    .unwrap();
    let beta = project(
        &compose_in(&dir.path().join("beta"), &vms, ""),
        None,
        &roots.env(),
    )
    .unwrap();
    assert_eq!((alpha.name.as_str(), beta.name.as_str()), ("alpha", "beta"));
    assert_ne!(alpha.run_dir, beta.run_dir);
    assert_ne!(alpha.state_dir, beta.state_dir);
    assert_ne!(alpha.bridge("net"), beta.bridge("net"));
    for vm in vms {
        assert_ne!(alpha.tap(vm, 0), beta.tap(vm, 0));
    }
}

#[test]
fn a_cid_base_is_whole_and_leaves_every_service_a_valid_cid() {
    let roots = Roots::new();
    let dir = tempfile::tempdir().unwrap();
    let error = |vms: &[&str], extra: &str, env: &Environ| {
        let path = compose_in(dir.path(), vms, extra);
        format!("{:#}", project(&path, None, env).unwrap_err())
    };
    // 0xFFFFFFFF is the wildcard address, so 0xFFFFFFFE is the last a guest may take.
    let last = "vsock: {cid_base: 4294967294}\n";
    let path = compose_in(dir.path(), &["a"], last);
    let only = project(&path, None, &roots.env()).unwrap();
    assert_eq!(only.cid("a"), Some(4_294_967_294));
    assert_eq!(
        error(&["a", "b"], last, &roots.env()),
        "vsock CID base 4294967294 is too high: the last of 2 services would take a CID above \
         4294967294, the largest"
    );
    let mut env = roots.env();
    env.set("PONTOON_CID_BASE", "9223372036854775807");
    assert!(
        error(&["a", "b"], "", &env).starts_with("vsock CID base 9223372036854775807 is too high"),
    );
    assert_eq!(
        error(&["a"], "vsock: {cid_base: 3.5}\n", &roots.env()),
        "vsock CID base 3.5 must be an integer >= 3"
    );
}

#[test]
fn overlong_socket_path_is_rejected() {
    let roots = Roots::new();
    let dir = tempfile::tempdir().unwrap();
    let path = compose_in(&dir.path().join("p"), &["vm"], "");
    let error = project(&path, Some(&"n".repeat(100)), &roots.env())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("/vm/console.sock exceeds 107 bytes"),
        "{error}"
    );
}

fn pontoon(args: &[&str], cwd: &Path, env: &[(&str, &str)]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .args(args)
        .current_dir(cwd)
        // Never the developer's own config.yml: a directory that holds none.
        .env("XDG_CONFIG_HOME", cwd.join(".no-config"))
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

#[test]
fn cli_rejects_invalid_project_name() {
    let dir = tempfile::tempdir().unwrap();
    compose_in(&dir.path().join("d"), &["vm"], "");
    let out = pontoon(&["-p", "Bad Name", "config"], &dir.path().join("d"), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, b"");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.starts_with("error: invalid project name 'Bad Name' from -p/--project-name"),
        "{stderr}"
    );
}

#[test]
fn cli_warnings_go_to_stderr_and_data_to_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pontoon.yml");
    fs::write(
        &path,
        "services:\n  vm: {layers: [base], kernel_args: {x: '${PT_UNSET}'}}\n",
    )
    .unwrap();
    let out = pontoon(
        &["-f", path.to_str().unwrap(), "-p", "w", "config"],
        dir.path(),
        &[],
    );
    assert!(out.status.success());
    assert!(serde_json::from_slice::<Value>(&out.stdout).is_ok());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "warning: the \"PT_UNSET\" variable is not set, defaulting to a blank string\n"
    );
}

#[test]
fn cli_version() {
    let out = pontoon(&["version"], Path::new("/"), &[]);
    assert!(pontoon::VERSION.starts_with(env!("CARGO_PKG_VERSION")));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("pontoon {}\n", pontoon::VERSION)
    );
}
