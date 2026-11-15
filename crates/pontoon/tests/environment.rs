//! Compose-style interpolation, dotenv parsing and service environments.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use pontoon::compose::Compose;
use pontoon::config::config_json;
use pontoon::dotenv::parse_dotenv;
use pontoon::environ::Environ;
use pontoon::environment::{env_digest, render_guest_env};
use pontoon::interpolate::interpolate;
use pontoon::project::Project;
use serde_json::{Value, json};

fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |name| {
        pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }
}

#[test]
fn interpolate_matches_compose() {
    let lookup = vars(&[("A", "a"), ("EMPTY", "")]);
    for (text, expected) in [
        ("$A", "a"),
        ("${A}", "a"),
        ("x${A}y$A.z", "xaya.z"),
        ("$$A", "$A"),
        ("$${A}", "${A}"),
        ("cost $$5", "cost $5"),
        ("${EMPTY:-d}", "d"),
        ("${EMPTY-d}", ""),
        ("${UNSET:-d}", "d"),
        ("${UNSET-d}", "d"),
        ("${A:-d}", "a"),
        ("${A:+r}", "r"),
        ("${EMPTY:+r}", ""),
        ("${EMPTY+r}", "r"),
        ("${UNSET+r}", ""),
        ("${UNSET:-${A}-${B:-b}}", "a-b"),
        ("${A?}", "a"),
        ("${UNSET:-}", ""),
    ] {
        assert_eq!(
            interpolate(text, &lookup, None).unwrap(),
            expected,
            "{text}"
        );
    }
}

#[test]
fn interpolate_rejects_a_bare_dollar() {
    let lookup = vars(&[("A", "a")]);
    for text in [
        "$(cat x)",
        "$1",
        "a $ b",
        "trailing $",
        "${",
        "${A",
        "${1}",
        "${A!x}",
    ] {
        assert!(interpolate(text, &lookup, None).is_err(), "{text}");
    }
}

#[test]
fn required_variable_without_value_fails_with_its_message() {
    let lookup = vars(&[("EMPTY", "")]);
    for text in ["${UNSET:?need it}", "${EMPTY:?need it}", "${UNSET?need it}"] {
        let error = interpolate(text, &lookup, None).unwrap_err().to_string();
        assert!(error.contains("need it"), "{text}: {error}");
    }
}

#[test]
fn empty_satisfies_required_without_colon() {
    assert_eq!(
        interpolate("${EMPTY?need it}", &vars(&[("EMPTY", "")]), None).unwrap(),
        ""
    );
}

#[test]
fn unset_variable_is_blank_and_reported_once_used() {
    let mut unset = BTreeSet::new();
    let out = interpolate(
        "$NOPE-${ALSO}-${A:-$UNUSED}",
        &vars(&[("A", "a")]),
        Some(&mut unset),
    )
    .unwrap();
    assert_eq!(out, "--a");
    // UNUSED sits in a default that was not taken, so it is not reported.
    assert_eq!(
        unset,
        BTreeSet::from(["NOPE".to_owned(), "ALSO".to_owned()])
    );
}

#[test]
fn dotenv_formats() {
    let text = [
        "# comment",
        "",
        "PLAIN=value  # trailing comment",
        "HASH=a#b",
        "export EXPORTED=yes",
        "SPACED = padded ",
        "SINGLE='lit $A \\n # not a comment'",
        "DOUBLE=\"tab\\there \\\"q\\\" \\$A $A\"",
        "MULTI='line one",
        "line two'",
        "REF=${PLAIN}-$A",
        "EMPTY=",
        "INHERITED",
        "ABSENT",
    ]
    .join("\n");
    let env = parse_dotenv(
        &text,
        &vars(&[("A", "host"), ("INHERITED", "from-host")]),
        ".env",
    )
    .unwrap();
    let expected = [
        ("PLAIN", "value"),
        ("HASH", "a#b"),
        ("EXPORTED", "yes"),
        ("SPACED", "padded"),
        ("SINGLE", "lit $A \\n # not a comment"),
        ("DOUBLE", "tab\there \"q\" $A host"),
        ("MULTI", "line one\nline two"),
        ("REF", "value-host"),
        ("EMPTY", ""),
        ("INHERITED", "from-host"),
    ];
    let expected: Vec<(String, String)> = expected
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    assert_eq!(env, expected);
}

#[test]
fn dotenv_rejects_malformed_lines_naming_the_line() {
    for text in ["A='open", "A=\"open", "A='x' junk", "NO SPACE=1", "A=$(x)"] {
        let error = parse_dotenv(text, &vars(&[]), ".env")
            .unwrap_err()
            .to_string();
        assert!(error.starts_with(".env:1"), "{text}: {error}");
    }
}

/// A project directory holding a pontoon.yml and any other files given.
fn project_dir(yml: &str, files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::Builder::new()
        .prefix("pt-env-")
        .tempdir()
        .unwrap();
    fs::write(dir.path().join("pontoon.yml"), yml).unwrap();
    for (name, content) in files {
        fs::write(dir.path().join(name), content).unwrap();
    }
    dir
}

fn load(dir: &Path, env: &Environ) -> anyhow::Result<(Compose, Vec<String>)> {
    let mut warnings = Vec::new();
    let compose = Compose::load(&dir.join("pontoon.yml"), env, &mut warnings)?;
    Ok((compose, warnings))
}

/// A service as `pontoon config` shows it, less the `PONTOON_PROJECT_DIR`
/// every service gets, which is checked and dropped.
fn service_json(dir: &Path, env: &Environ, vm: &str) -> Value {
    let (compose, _) = load(dir, env).unwrap();
    let project = Project::new(compose, Some("test"), env).unwrap();
    let mut svc = config_json(&project).unwrap()["services"][vm].clone();
    let environment = svc["environment"].as_object_mut().unwrap();
    assert_eq!(
        environment.remove("PONTOON_PROJECT_DIR"),
        Some(json!("/test"))
    );
    if environment.is_empty() {
        svc.as_object_mut().unwrap().remove("environment");
    }
    svc
}

#[test]
fn every_service_is_told_its_project_directory_and_cannot_set_it() {
    let dir = project_dir(
        "services:\n  a:\n    layers: [base]\n    environment: {A: '1'}\n  b: {layers: [base]}\n",
        &[],
    );
    let (compose, _) = load(dir.path(), &Environ::default()).unwrap();
    let project = Project::new(compose, Some("proj"), &Environ::default()).unwrap();
    let services = &config_json(&project).unwrap()["services"];
    assert_eq!(
        services["a"]["environment"],
        json!({"PONTOON_PROJECT_DIR": "/proj", "A": "1"})
    );
    assert_eq!(
        services["b"]["environment"],
        json!({"PONTOON_PROJECT_DIR": "/proj"})
    );
    for (service, files) in [
        ("environment: {PONTOON_PROJECT_DIR: /x}", &[][..]),
        (
            "env_file: a.env",
            &[("a.env", "PONTOON_PROJECT_DIR=/x\n")][..],
        ),
    ] {
        let dir = project_dir(
            &format!("services:\n  vm:\n    layers: [base]\n    {service}\n"),
            files,
        );
        let (compose, _) = load(dir.path(), &Environ::default()).unwrap();
        let error = format!(
            "{:#}",
            Project::new(compose, Some("proj"), &Environ::default()).unwrap_err()
        );
        assert!(
            error.contains("vm.environment: PONTOON_PROJECT_DIR is pontoon's own, set to /proj"),
            "{service}: {error}"
        );
    }
}

#[test]
fn interpolation_takes_the_shell_over_dotenv() {
    let dir = project_dir(
        "services:\n  vm:\n    layers: [base]\n    kernel_args: {a: '${PT_SHELL}', b: '${PT_DOTENV}', c: '$$PT_SHELL'}\n",
        &[(".env", "PT_SHELL=dotenv\nPT_DOTENV=dotenv\n")],
    );
    let env: Environ = [("PT_SHELL", "shell")].into_iter().collect();
    assert_eq!(
        service_json(dir.path(), &env, "vm")["kernel_args"],
        json!({"a": "shell", "b": "dotenv", "c": "$PT_SHELL"})
    );
}

#[test]
fn dotenv_does_not_reach_the_vm() {
    let dir = project_dir(
        "services:\n  vm: {layers: [base]}\n",
        &[(".env", "PT_ONLY_INTERPOLATION=1\n")],
    );
    assert!(
        service_json(dir.path(), &Environ::default(), "vm")
            .get("environment")
            .is_none()
    );
}

#[test]
fn environment_overrides_env_files_and_later_files_win() {
    let dir = project_dir(
        "services:\n  vm:\n    layers: [base]\n    env_file: [one.env, {path: two.env}, {path: missing.env, required: false}]\n    \
         environment: {BOTH: environment, NUM: 5, FLAG: true, PT_FROM_HOST: null}\n",
        &[
            ("one.env", "ONE=1\nBOTH=one\nSHARED=one\n"),
            ("two.env", "SHARED=two\nBOTH=two\n"),
        ],
    );
    let env: Environ = [("PT_FROM_HOST", "host")].into_iter().collect();
    assert_eq!(
        service_json(dir.path(), &env, "vm")["environment"],
        json!({"ONE": "1", "SHARED": "two", "BOTH": "environment", "NUM": "5", "FLAG": "true", "PT_FROM_HOST": "host"})
    );
}

#[test]
fn environment_values_keep_the_text_written() {
    let dir = project_dir(
        "services:\n  vm:\n    layers: [base]\n    environment: {DEBUG: yes, VERSION: 3.20, ON: on, HEX: 0x1F}\n",
        &[],
    );
    assert_eq!(
        service_json(dir.path(), &Environ::default(), "vm")["environment"],
        json!({"DEBUG": "yes", "VERSION": "3.20", "ON": "on", "HEX": "0x1F"})
    );
}

#[test]
fn environment_list_form() {
    let dir = project_dir(
        "services:\n  vm:\n    layers: [base]\n    environment: [A=1, B=x=y, EMPTY=, PT_PASSED, PT_NOT_SET]\n",
        &[],
    );
    let env: Environ = [("PT_PASSED", "through")].into_iter().collect();
    assert_eq!(
        service_json(dir.path(), &env, "vm")["environment"],
        json!({"A": "1", "B": "x=y", "EMPTY": "", "PT_PASSED": "through"})
    );
}

#[test]
fn bare_key_takes_its_value_from_dotenv_too() {
    let dir = project_dir(
        "services:\n  vm:\n    layers: [base]\n    environment: [PT_IN_DOTENV]\n",
        &[(".env", "PT_IN_DOTENV=dotenv\n")],
    );
    assert_eq!(
        service_json(dir.path(), &Environ::default(), "vm")["environment"],
        json!({"PT_IN_DOTENV": "dotenv"})
    );
}

#[test]
fn env_file_values_interpolate_from_the_project() {
    let dir = project_dir(
        "services:\n  vm:\n    layers: [base]\n    env_file: '${PT_WHICH:-svc}.env'\n",
        &[(
            "svc.env",
            "URL=postgres://${PT_HOST}/${PT_DB:-app}\nLIT='${PT_HOST}'\n",
        )],
    );
    let env: Environ = [("PT_HOST", "h")].into_iter().collect();
    assert_eq!(
        service_json(dir.path(), &env, "vm")["environment"],
        json!({"URL": "postgres://h/app", "LIT": "${PT_HOST}"})
    );
}

#[test]
fn bad_environment_is_an_error() {
    for (service, message) in [
        ("env_file: nope.env", "nope.env not found"),
        ("environment: {BAD-NAME: x}", "cannot export: BAD-NAME"),
        ("environment: {A: [list]}", "must be a string"),
        ("environment: A=1", "map or a list"),
        (
            "kernel_args: {x: $(date)}",
            "services.vm.kernel_args.x: invalid interpolation format in '$(date)': escape a literal $ as $$",
        ),
        ("kernel_args: {x: '${PT_NEED:?set PT_NEED}'}", "set PT_NEED"),
    ] {
        let dir = project_dir(
            &format!("services:\n  vm:\n    layers: [base]\n    {service}\n"),
            &[],
        );
        let error = format!("{:#}", load(dir.path(), &Environ::default()).unwrap_err());
        assert!(error.contains(message), "{service}: {error}");
    }
}

#[test]
fn unset_variable_warns() {
    let dir = project_dir(
        "services:\n  vm:\n    layers: [base]\n    kernel_args: {x: '${PT_UNSET}'}\n",
        &[],
    );
    let (_, warnings) = load(dir.path(), &Environ::default()).unwrap();
    assert_eq!(
        warnings,
        ["the \"PT_UNSET\" variable is not set, defaulting to a blank string"]
    );
}

#[test]
fn config_shows_the_resolved_environment() {
    let dir = project_dir(
        "services:\n  vm:\n    layers: [base]\n    env_file: a.env\n    environment: {B: '2'}\n",
        &[("a.env", "A=1\n")],
    );
    let svc = service_json(dir.path(), &Environ::default(), "vm");
    assert_eq!(svc["environment"], json!({"A": "1", "B": "2"}));
    assert!(svc.get("env_file").is_none());
}

#[test]
fn render_quotes_single_quotes() {
    assert_eq!(render_guest_env([("A", "it's")]), "export A='it'\\''s'\n");
}

#[test]
fn rendered_environment_round_trips_through_a_shell() {
    let secret = "s3cr3t-'quoted' \"double\" $HOME `tick` \\ \n newline";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".pontoon-env");
    fs::write(&path, render_guest_env([("SECRET", secret), ("EMPTY", "")])).unwrap();
    for (name, want) in [("SECRET", secret), ("EMPTY", "")] {
        let out = std::process::Command::new("sh")
            .args(["-c", &format!(". \"$1\"; printf %s \"${name}\""), "sh"])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), want);
    }
}

#[test]
fn env_digest_changes_with_any_value_and_hides_it() {
    let digest = |value: &str| env_digest(&render_guest_env([("P", value)]));
    let one = digest("one").unwrap();
    assert_eq!(Some(one.clone()), digest("one"));
    assert_ne!(Some(one.clone()), digest("two"));
    assert_eq!(env_digest(""), None);
    assert!(!one.contains("one"));
}
