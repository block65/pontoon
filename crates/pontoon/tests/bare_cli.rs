//! `pontoon` with no command, and `pontoonx`: up, then console.

use std::process::{Command, Output};

fn run(exe: &str, args: &[&str], dir: &std::path::Path) -> Output {
    Command::new(exe)
        .args(args)
        .current_dir(dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_RUNTIME_DIR", dir.join("run"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env_remove("PONTOON_PROJECT_NAME")
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn bare_pontoon_with_no_project_here_asks_for_a_command() {
    let dir = tempfile::tempdir().unwrap();
    let output = run(env!("CARGO_BIN_EXE_pontoon"), &[], dir.path());
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains(
            "error: a command is required, or a project here to start: no pontoon.yml in"
        ),
        "{}",
        stderr(&output)
    );
}

#[test]
fn pontoonx_takes_one_vm_at_most() {
    let dir = tempfile::tempdir().unwrap();
    let output = run(env!("CARGO_BIN_EXE_pontoonx"), &["a", "b"], dir.path());
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("usage: pontoonx"));
    assert!(stderr(&output).contains("error: one VM at most"));

    let output = run(env!("CARGO_BIN_EXE_pontoonx"), &["--help"], dir.path());
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("usage: pontoonx"));
}

#[test]
fn pontoonx_names_an_unknown_vm() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("pontoon.yml"),
        "name: demo\nservices:\n  vm: {layers: [base]}\n",
    )
    .unwrap();
    let output = run(env!("CARGO_BIN_EXE_pontoonx"), &["nope"], dir.path());
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("nope"), "{}", stderr(&output));
}
