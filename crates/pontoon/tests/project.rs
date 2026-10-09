//! Project scoping: names, directories, interface names and vsock CIDs.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pontoon::compose::Compose;
use pontoon::environ::Environ;
use pontoon::project::{Project, normalize_name, resolve_cid_base, resolve_project_name};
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
fn directory_name_is_normalized() {
    assert_eq!(normalize_name("My.Range_2"), "myrange_2");
    assert_eq!(normalize_name("--x"), "x");
}

#[test]
fn explicit_invalid_name_is_rejected() {
    let path = Path::new("/nonexistent/d/pontoon.yml");
    for bad in ["Upper", "has space", "-lead", "a/b"] {
        assert!(
            resolve_project_name(None, None, Some(&Node::string(bad)), path).is_err(),
            "{bad}"
        );
        assert!(
            resolve_project_name(Some(bad), None, None, path).is_err(),
            "{bad}"
        );
    }
    let error = resolve_project_name(None, None, Some(&Node::int(7)), path)
        .unwrap_err()
        .to_string();
    assert!(
        error.starts_with("invalid project name 7 from name:"),
        "{error}"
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
fn yml_name_key_and_env_applied() {
    let roots = Roots::new();
    let dir = tempfile::tempdir().unwrap();
    let path = compose_in(&dir.path().join("d"), &["vm"], "name: from-yml\n");
    let mut env = roots.env();
    assert_eq!(project(&path, None, &env).unwrap().name, "from-yml");
    env.set("PONTOON_PROJECT_NAME", "from-env");
    assert_eq!(project(&path, None, &env).unwrap().name, "from-env");
    assert_eq!(
        project(&path, Some("from-cli"), &env).unwrap().name,
        "from-cli"
    );
}

#[test]
fn cid_base_precedence_and_range() {
    let configured = |base: i64| {
        let mut vsock = pontoon::yaml::Map::new();
        vsock.set("cid_base", Node::int(base));
        Node::Map(vsock)
    };
    assert_eq!(
        resolve_cid_base(None, &Node::Map(pontoon::yaml::Map::new())).unwrap(),
        3
    );
    assert_eq!(
        resolve_cid_base(Some("200"), &configured(100)).unwrap(),
        200
    );
    assert_eq!(resolve_cid_base(None, &configured(100)).unwrap(), 100);
    assert_eq!(resolve_cid_base(Some(""), &configured(100)).unwrap(), 100);
    for bad in ["2", "x", "-5"] {
        assert!(resolve_cid_base(Some(bad), &Node::null()).is_err(), "{bad}");
    }
}

#[test]
fn cids_are_positional() {
    let roots = Roots::new();
    let dir = tempfile::tempdir().unwrap();
    let path = compose_in(
        &dir.path().join("p"),
        &["a", "b", "c"],
        "vsock: {cid_base: 40}\n",
    );
    let project = project(&path, None, &roots.env()).unwrap();
    assert_eq!(
        [project.cid("a"), project.cid("b"), project.cid("c")],
        [Some(40), Some(41), Some(42)]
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
fn project_dirs_live_under_the_users_runtime_and_state_dirs() {
    let roots = Roots::new();
    let dir = tempfile::tempdir().unwrap();
    let project = project(
        &compose_in(&dir.path().join("mine"), &["vm"], ""),
        None,
        &roots.env(),
    )
    .unwrap();
    assert_eq!(project.run_dir, Ok(roots.run.path().join("pontoon/mine")));
    assert_eq!(
        project.state_dir,
        Ok(roots.state.path().join("pontoon/mine"))
    );
}

#[test]
fn vms_sharing_a_slug_get_their_own_taps() {
    let roots = Roots::new();
    let dir = tempfile::tempdir().unwrap();
    let vms = ["node-7", "node-17", "node-71"];
    let project = project(
        &compose_in(&dir.path().join("x"), &vms, ""),
        None,
        &roots.env(),
    )
    .unwrap();
    let mut taps: Vec<String> = vms.iter().map(|vm| project.tap(vm, 0).unwrap()).collect();
    taps.sort();
    taps.dedup();
    assert_eq!(taps.len(), vms.len(), "{taps:?}");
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

#[test]
fn overlong_link_socket_path_is_rejected() {
    let roots = Roots::new();
    let dir = tempfile::tempdir().unwrap();
    let net = "w".repeat(100);
    let path = dir.path().join("pontoon.yml");
    fs::write(
        &path,
        format!("networks:\n  {net}: {{link: true}}\nservices:\n  a: {{layers: [base], networks: {{{net}: {{}}}}}}\n  b: {{layers: [base], networks: {{{net}: {{}}}}}}\n"),
    )
    .unwrap();
    let error = project(&path, Some("p"), &roots.env())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&format!("links/{net}.sock exceeds")),
        "{error}"
    );
}

fn pontoon(args: &[&str], cwd: &Path, env: &[(&str, &str)]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .args(args)
        .current_dir(cwd)
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

#[test]
fn cli_config_reports_project_name() {
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join("Example_Dir");
    compose_in(&directory, &["vm"], "");
    let out = pontoon(&["config"], &directory, &[("PONTOON_PROJECT_NAME", "")]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let config: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(config["name"], "example_dir");
    let out = pontoon(
        &["-p", "picked", "config"],
        &directory,
        &[("PONTOON_PROJECT_NAME", "ignored")],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["name"],
        "picked"
    );
}

#[test]
fn cli_finds_the_compose_file_above_the_current_directory() {
    let dir = tempfile::tempdir().unwrap();
    compose_in(&dir.path().join("top"), &["vm"], "");
    let below = dir.path().join("top/a/b");
    fs::create_dir_all(&below).unwrap();
    let out = pontoon(&["config"], &below, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["name"],
        "top"
    );
}

#[test]
fn cli_rejects_invalid_project_name() {
    let dir = tempfile::tempdir().unwrap();
    compose_in(&dir.path().join("d"), &["vm"], "");
    let out = pontoon(&["-p", "Bad Name", "config"], &dir.path().join("d"), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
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
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("pontoon {}\n", env!("CARGO_PKG_VERSION"))
    );
}
