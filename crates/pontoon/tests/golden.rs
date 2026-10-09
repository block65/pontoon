//! The port reproduces the goldens recorded from the Python implementation (see golden/generate.py).

use std::fs;
use std::path::{Path, PathBuf};

use pontoon::compose::{Compose, attachments};
use pontoon::config::config_json;
use pontoon::environ::Environ;
use pontoon::environment::{env_digest, render_guest_env};
use pontoon::project::Project;
use pontoon::qemu::{argv, kernel_cmdline};
use serde_json::{Value, json};

const STATE_HOME: &str = "/golden-state";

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
            if entry.is_dir() && entry.file_name().is_some_and(|name| name != "expected") {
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

/// A runtime directory short enough for the socket paths under it, as the generator's was.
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
    let mut env: Environ = [
        ("PATH", "/usr/bin:/bin"),
        ("HOME", "/golden-home"),
        ("XDG_STATE_HOME", STATE_HOME),
    ]
    .into_iter()
    .collect();
    env.set("XDG_RUNTIME_DIR", runtime_home.to_string_lossy());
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
        (format!("{}/pontoon", runtime_home.display()), "{run_root}"),
        (format!("{STATE_HOME}/pontoon"), "{state_root}"),
        (base.display().to_string(), "{base}"),
        (repo_root().display().to_string(), "{repo}"),
    ] {
        text = text.replace(&path, name);
    }
    text
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).expect("golden file")).expect("golden JSON")
}

fn plan(project: &Project) -> Value {
    let compose = &project.compose;
    let mut vms = serde_json::Map::new();
    for (index, (vm, svc)) in compose.services().enumerate() {
        let interfaces: Vec<Value> = attachments(svc)
            .enumerate()
            .map(|(iface, (net, _))| {
                let tap = compose
                    .link(net)
                    .map_or_else(|| json!(project.tap(vm, iface)), |_| Value::Null);
                json!({"network": net, "mac": project.mac(vm, iface), "tap": tap})
            })
            .collect();
        vms.insert(
            vm.to_owned(),
            json!({
                "index": index,
                "cid": project.cid(vm),
                "interfaces": interfaces,
                "cmdline": kernel_cmdline(project, vm),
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
        .bridged_networks()
        .map(|net| (net.to_owned(), json!(project.bridge(net))))
        .collect();
    json!({
        "project": project.name,
        "cid_base": project.cid_base,
        "launch_order": compose.launch_order,
        "links": links,
        "bridges": bridges,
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

/// What a case's run differs from its goldens in, or nothing.
fn check(case: &Path, runtime_home: &Path) -> Vec<String> {
    let spec = fs::read_to_string(case.join("case.json")).map_or(Value::Null, |text| {
        serde_json::from_str(&text).expect("case.json")
    });
    let expected = case.join("expected");
    let (outcome, base) = run(case, &spec, runtime_home);
    let stderr = placeholders(&outcome.stderr, &base, runtime_home);
    let mut problems = Vec::new();
    let mut compare_text = |what: &str, got: &str, want: &str| {
        if got != want {
            problems.push(format!("{what}:\n--- got\n{got}\n--- want\n{want}"));
        }
    };
    let Some(project) = outcome.project else {
        let want = fs::read_to_string(expected.join("error.txt")).unwrap_or_default();
        compare_text("error", &stderr, &want);
        return problems;
    };
    let want_stderr = fs::read_to_string(expected.join("stderr.txt")).unwrap_or_default();
    compare_text("stderr", &stderr, &want_stderr);

    let normalised = |value: Value| -> Value {
        serde_json::from_str(&placeholders(&value.to_string(), &base, runtime_home)).expect("JSON")
    };
    for (file, got) in [
        ("config.json", config_json(&project)),
        ("plan.json", plan(&project)),
    ] {
        let got = normalised(got);
        let want = read_json(&expected.join(file));
        if got != want {
            let pretty = |value: &Value| serde_json::to_string_pretty(value).expect("JSON");
            compare_text(file, &pretty(&got), &pretty(&want));
        }
    }
    let argvs: serde_json::Map<String, Value> = project
        .compose
        .services()
        .map(|(vm, _)| {
            let got = argv(&project, vm, &|_| Some("{fd}".to_owned())).map_or_else(
                |error| json!(format!("error: {error:#}")),
                |argv| json!(argv),
            );
            (vm.to_owned(), got)
        })
        .collect();
    let got = normalised(Value::Object(argvs));
    let want = read_json(&expected.join("qemu.json"));
    if got != want {
        let pretty = |value: &Value| serde_json::to_string_pretty(value).expect("JSON");
        compare_text("qemu.json", &pretty(&got), &pretty(&want));
    }
    for (vm, svc) in project.compose.services() {
        let want = fs::read_to_string(expected.join("env").join(vm)).unwrap_or_default();
        compare_text(&format!("env/{vm}"), &guest_env(svc), &want);
    }
    let dockerfiles = expected.join("Dockerfile");
    if dockerfiles.is_dir() {
        for (vm, _) in project.compose.services() {
            let got = pontoon::initrd::plan(
                &project.compose,
                vm,
                &Environ::default(),
                Path::new("/unused/pontoon-agent"),
            )
            .map_or_else(|error| format!("error: {error:#}"), |plan| plan.dockerfile);
            let want = fs::read_to_string(dockerfiles.join(vm)).unwrap_or_default();
            compare_text(&format!("Dockerfile/{vm}"), &got, &want);
        }
    }
    problems
}

#[test]
fn every_case_matches_its_goldens() {
    let runtime_home = RuntimeHome::new();
    let cases = cases();
    assert!(cases.len() > 60, "found only {} golden cases", cases.len());
    let mut failures = Vec::new();
    for case in &cases {
        let problems = check(case, &runtime_home.0);
        if !problems.is_empty() {
            failures.push(format!(
                "== {}\n{}",
                case.strip_prefix(golden_dir()).unwrap_or(case).display(),
                problems.join("\n")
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
