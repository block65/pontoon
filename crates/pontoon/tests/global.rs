//! Global projects: definitions in the host's `config.yml`, instantiated by
//! the directory mappings there, with their inputs, instance names and profiles.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pontoon::compose::Compose;
use pontoon::environ::Environ;
use pontoon::global::{Host, Source};
use pontoon::project::Project;
use pontoon::qemu::{argv, kernel_cmdline};
use serde_json::Value;

/// A host: a configuration directory, a cache, runtime and state roots, and a tree of directories to map.
struct Fixture {
    root: tempfile::TempDir,
    run: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for dir in [
            "config/pontoon/layers/shell",
            "work/widget/sub/deep",
            "work/widget/src/a",
            "work/other",
        ] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        fs::write(
            root.path().join("config/pontoon/layers/shell/layer.yml"),
            "packages: [bash]\n",
        )
        .unwrap();
        // Short, for the socket paths under it.
        let run = tempfile::Builder::new()
            .prefix("pt-")
            .tempdir_in("/tmp")
            .unwrap();
        Self { root, run }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }

    /// `config.yml`, with `@` standing for the fixture's root.
    fn config(&self, text: &str) -> PathBuf {
        let path = self.path("config/pontoon/config.yml");
        fs::write(&path, text.replace('@', self.root.path().to_str().unwrap())).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn host(&self, text: &str) -> anyhow::Result<Host> {
        let path = self.config(text);
        // The fixture's root stands for the owner's home.
        Host::from_text(
            &fs::read_to_string(&path).unwrap(),
            &path,
            Some(self.root.path()),
        )
    }

    fn vars(&self) -> Vec<(&'static str, String)> {
        [
            ("XDG_CONFIG_HOME", self.path("config")),
            ("XDG_CACHE_HOME", self.path("cache")),
            ("XDG_STATE_HOME", self.path("state")),
            ("XDG_RUNTIME_DIR", self.run.path().to_path_buf()),
        ]
        .into_iter()
        .map(|(key, value)| (key, value.to_string_lossy().into_owned()))
        .collect()
    }

    fn env(&self) -> Environ {
        self.vars().into_iter().collect()
    }

    /// The project the mapping for `dir` instantiates.
    fn project(&self, config: &str, dir: &str, env: &Environ) -> anyhow::Result<Project> {
        let host = self.host(config)?;
        let mapping = host.mapping(&self.path(dir))?.expect("mapped");
        let compose = Compose::global(&host, &mapping, env, &mut Vec::new())?;
        Project::mapped(compose, &host, &mapping, None, env)
    }

    fn pontoon(&self, args: &[&str], cwd: &str, env: &[(&str, &str)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_pontoon"))
            .args(args)
            .current_dir(self.path(cwd))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .envs(self.vars())
            .envs(env.iter().copied())
            .output()
            .unwrap()
    }
}

fn error<T: std::fmt::Debug>(result: anyhow::Result<T>) -> String {
    format!("{:#}", result.expect_err("expected an error"))
}

fn config_of(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

const CONFIG: &str = "\
version: 1
secrets:
  work-key: {environment: WORK_KEY}
  home-key: {file: /keys/home}
profiles:
  work:
    grants:
      token: {secret: work-key}
  personal:
    grants:
      token: {secret: home-key}
projects:
  development:
    inputs:
      workspace: {type: directory}
    services:
      shell:
        layers: [shell]
        secrets: [token]
        mounts:
          - source: {input: workspace}
            target: /work
            read_only: false
          - source: layers
            target: /layers
            read_only: true
    networks:
      lan: {subnet: 10.9.0.0/24}
  plain:
    services:
      vm: {layers: [shell]}
directories:
  '@/work/widget':
    project: development
    instance: widget-work
    profile: work
    inputs:
      workspace: '@/work/widget'
  '@/work/widget/sub':
    project: plain
    instance: widget-sub
  '@/work/other':
    project: development
    instance: other
    profile: personal
    inputs:
      workspace: '@/work/other'
";

#[test]
fn the_nearest_mapped_ancestor_selects_the_definition_and_instance() {
    let fixture = Fixture::new();
    let host = fixture.host(CONFIG).unwrap();
    let instance = |dir: &str| {
        host.mapping(&fixture.path(dir))
            .unwrap()
            .map(|mapping| mapping.instance)
    };
    assert_eq!(instance("work/widget").as_deref(), Some("widget-work"));
    assert_eq!(instance("work/widget/sub").as_deref(), Some("widget-sub"));
    // From below a nested mapping, that mapping is the nearest.
    assert_eq!(
        instance("work/widget/sub/deep").as_deref(),
        Some("widget-sub")
    );
    assert_eq!(instance("work/other").as_deref(), Some("other"));
    assert_eq!(instance("work"), None);
    // A sibling whose name extends a mapped one's is not under it.
    fs::create_dir_all(fixture.path("work/widget-two")).unwrap();
    assert_eq!(instance("work/widget-two"), None);
}

#[test]
fn a_mapping_matches_through_symbolic_links_on_either_side() {
    let fixture = Fixture::new();
    std::os::unix::fs::symlink(fixture.path("work/widget"), fixture.path("link")).unwrap();
    let host = fixture
        .host(&CONFIG.replace("'@/work/widget':\n", "'@/link':\n"))
        .unwrap();
    let mapping = host
        .mapping(&fixture.path("work/widget/sub/deep"))
        .unwrap()
        .unwrap();
    // The nested mapping is still nearer than the one written through the link.
    assert_eq!(mapping.instance, "widget-sub");
    let mapping = host.mapping(&fixture.path("link")).unwrap().unwrap();
    assert_eq!(mapping.instance, "widget-work");
    assert_eq!(mapping.directory, fixture.path("work/widget"));
}

#[test]
fn conflicting_or_incomplete_mappings_are_refused() {
    let fixture = Fixture::new();
    std::os::unix::fs::symlink(fixture.path("work/other"), fixture.path("alias")).unwrap();
    let base = "version: 1\nprofiles: {p: {}}\nprojects:\n  plain: {services: {vm: {layers: [shell]}}}\n  \
                dev:\n    inputs: {ws: {type: directory}}\n    services: {vm: {layers: [shell]}}\n";
    for (directories, expected) in [
        (
            "  '@/work/other': {project: plain, instance: a}\n  '@/alias': {project: plain, instance: b}\n",
            "are the same directory",
        ),
        (
            "  '@/work/other': {project: plain, instance: a}\n  '@/work/widget': {project: plain, instance: a}\n",
            "both name instance a",
        ),
        (
            "  'work/other': {project: plain, instance: a}\n",
            "is not an absolute directory path",
        ),
        (
            "  '@/work/other': {project: nope, instance: a}\n",
            "names nope, which projects does not define",
        ),
        (
            "  '@/work/other': {project: plain}\n",
            "instance is required",
        ),
        (
            "  '@/work/other': {project: plain, instance: Bad}\n",
            "instance must be a name",
        ),
        (
            "  '@/work/other': {project: plain, instance: a, profile: nope}\n",
            "names nope, which profiles does not define",
        ),
        (
            "  '@/work/other': {project: dev, instance: a}\n",
            "inputs.ws is required",
        ),
        (
            "  '@/work/other': {project: dev, instance: a, inputs: {ws: rel}}\n",
            "must be an absolute directory path",
        ),
        (
            "  '@/work/other': {project: plain, instance: a, inputs: {ws: /x}}\n",
            "project plain declares no input ws",
        ),
        (
            "  '@/work/other': {project: plain, instance: a, attachments: {}}\n",
            "unknown key 'attachments'",
        ),
        (
            "  '~root/work': {project: plain, instance: a}\n",
            "~user is not supported",
        ),
        (
            "  '~work': {project: plain, instance: a}\n",
            "~user is not supported",
        ),
        (
            "  '~/work/../..': {project: plain, instance: a}\n",
            "holds . or ..",
        ),
        (
            "  '@/work/./other': {project: plain, instance: a}\n",
            "holds . or ..",
        ),
        (
            "  '$HOME/work': {project: plain, instance: a}\n",
            "is not an absolute directory path or one starting with ~/",
        ),
        (
            "  '${HOME}/work/*': {project: plain, instance: 'a-{name}'}\n",
            "is not an absolute directory path or one starting with ~/",
        ),
        (
            "  '@/work/other': {project: dev, instance: a, inputs: {ws: '~/work/../../etc'}}\n",
            "inputs.ws holds . or ..",
        ),
        (
            "  '@/work/other': {project: dev, instance: a, inputs: {ws: '~nobody/x'}}\n",
            "inputs.ws: ~user is not supported",
        ),
    ] {
        let out = error(fixture.host(&format!("{base}directories:\n{directories}")));
        assert!(out.contains(expected), "{directories}: {out}");
        assert!(out.contains("config.yml: "), "{out}");
    }
    for (projects, expected) in [
        (
            "  p: {inputs: {ws: {type: file}}, services: {}}\n",
            "projects.p.inputs.ws must be {type: directory}",
        ),
        ("  p: [vm]\n", "projects.p must be a mapping"),
        ("  P: {}\n", "invalid name 'P'"),
    ] {
        let out = error(fixture.host(&format!("version: 1\nprojects:\n{projects}")));
        assert!(out.contains(expected), "{projects}: {out}");
    }
}

#[test]
fn a_tilde_means_the_owner_s_home_in_keys_patterns_and_inputs() {
    let fixture = Fixture::new();
    let host = fixture
        .host(
            "version: 1\nprojects:\n  dev:\n    inputs: {ws: {type: directory}}\n    \
             services: {vm: {layers: [shell]}}\ndirectories:\n  \
             '~/work/other': {project: dev, instance: other, inputs: {ws: '~/work/other'}}\n  \
             '~/work/w*': {project: dev, instance: 'w-{name}', inputs: {ws: '{dir}/src'}}\n",
        )
        .unwrap();
    let other = host
        .mapping(&fixture.path("work/other"))
        .unwrap()
        .expect("~/work/other maps");
    assert_eq!(other.instance, "other");
    assert_eq!(
        other.inputs["ws"],
        fs::canonicalize(fixture.path("work/other")).unwrap()
    );
    let widget = host
        .mapping(&fixture.path("work/widget/sub"))
        .unwrap()
        .expect("~/work/w* matches widget");
    assert_eq!(widget.instance, "w-idget");
    assert_eq!(
        widget.inputs["ws"],
        fs::canonicalize(fixture.path("work/widget"))
            .unwrap()
            .join("src")
    );
}

#[test]
fn without_a_home_a_tilde_is_an_error_not_a_relative_path() {
    let fixture = Fixture::new();
    let path = fixture.config(
        "version: 1\nprojects: {plain: {services: {vm: {layers: [shell]}}}}\ndirectories:\n  \
         '~/work': {project: plain, instance: a}\n",
    );
    let out = error(Host::from_text(
        &fs::read_to_string(&path).unwrap(),
        &path,
        None,
    ));
    assert!(out.contains("~ needs a home directory"), "{out}");
}

#[test]
fn cli_a_tilde_is_the_password_database_s_home_whatever_home_says() {
    // This crate's directory, written under ~, maps; HOME points elsewhere.
    let Some(home) = pontoon::paths::owner_home(&Environ::default()) else {
        println!("skipped: no home in the password database");
        return;
    };
    let crate_dir = fs::canonicalize(env!("CARGO_MANIFEST_DIR")).unwrap();
    let Ok(below) = crate_dir.strip_prefix(fs::canonicalize(&home).unwrap()) else {
        println!("skipped: the crate is not under the home directory");
        return;
    };
    let fixture = Fixture::new();
    fixture.config(&format!(
        "version: 1\nprojects: {{plain: {{services: {{vm: {{layers: [shell]}}}}}}}}\n\
         directories:\n  '~/{}': {{project: plain, instance: tilde-test}}\n",
        below.display()
    ));
    let out = Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .arg("config")
        .current_dir(&crate_dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .envs(fixture.vars())
        .env("HOME", fixture.path("work"))
        .output()
        .unwrap();
    let config: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| {
        panic!("{}", String::from_utf8_lossy(&out.stderr));
    });
    assert_eq!(config["name"], "tilde-test", "~ is not $HOME");
}

#[test]
fn the_mapping_names_the_instance_and_its_runtime_files_networks_and_state() {
    let fixture = Fixture::new();
    let env = fixture.env();
    let work = fixture.project(CONFIG, "work/widget/src/a", &env).unwrap();
    assert_eq!(work.name, "widget-work");
    assert_eq!(
        work.run_dir.as_ref().unwrap(),
        &fixture.run.path().join("pontoon/widget-work")
    );
    assert_eq!(
        work.state_dir.as_ref().unwrap(),
        &fixture.path("state/pontoon/widget-work")
    );
    // The same definition under another mapping is another project on the host.
    let other = fixture.project(CONFIG, "work/other", &env).unwrap();
    assert_eq!(other.name, "other");
    assert_ne!(work.bridge("lan"), other.bridge("lan"));
    assert_ne!(work.tap("shell", 0), other.tap("shell", 0));
    assert_eq!(
        work.bridge("lan"),
        pontoon::network::bridge("widget-work", "lan")
    );
    // The config file owns both, and each interface alias names its instance.
    assert_eq!(work.compose.path, fixture.path("config/pontoon/config.yml"));
    assert!(
        work.alias().starts_with("pontoon widget-work /"),
        "{}",
        work.alias()
    );
    assert_eq!(work.cid("shell"), Some(3));
}

#[test]
fn a_project_name_from_the_command_line_or_environment_may_only_repeat_the_instance() {
    let fixture = Fixture::new();
    let host = fixture.host(CONFIG).unwrap();
    let mapping = host.mapping(&fixture.path("work/widget")).unwrap().unwrap();
    let load = |cli: Option<&str>, env: &Environ| {
        let compose = Compose::global(&host, &mapping, env, &mut Vec::new()).unwrap();
        Project::mapped(compose, &host, &mapping, cli, env)
    };
    let mut env = fixture.env();
    assert_eq!(load(Some("widget-work"), &env).unwrap().name, "widget-work");
    let out = error(load(Some("mine"), &env));
    assert!(
        out.contains("-p/--project-name names project 'mine'")
            && out.contains("instance widget-work"),
        "{out}"
    );
    env.set("PONTOON_PROJECT_NAME", "mine");
    let out = error(load(None, &env));
    assert!(
        out.contains("PONTOON_PROJECT_NAME names project 'mine'"),
        "{out}"
    );
    env.set("PONTOON_PROJECT_NAME", "");
    assert_eq!(load(None, &env).unwrap().name, "widget-work");
}

#[test]
fn the_mapping_selects_the_profile_and_pontoon_profile_cannot_select_another() {
    let fixture = Fixture::new();
    let mut env = fixture.env();
    let work = fixture.project(CONFIG, "work/widget", &env).unwrap();
    let grants = work.grants().unwrap();
    assert_eq!(grants.profile.as_deref(), Some("work"));
    assert_eq!(
        grants.require("token").unwrap().source,
        Source::Environment("WORK_KEY".into())
    );
    let home = fixture.project(CONFIG, "work/other", &env).unwrap();
    assert_eq!(
        home.grants().unwrap().require("token").unwrap().source,
        Source::File("/keys/home".into())
    );

    env.set("PONTOON_PROFILE", "work");
    assert!(
        fixture
            .project(CONFIG, "work/widget", &env)
            .unwrap()
            .grants()
            .is_ok()
    );
    env.set("PONTOON_PROFILE", "personal");
    // The project loads, for ps and down; what reads its grants fails.
    let work = fixture.project(CONFIG, "work/widget", &env).unwrap();
    let out = error(work.grants());
    assert!(
        out.contains("PONTOON_PROFILE selects profile 'personal'")
            && out.contains("to profile work; the mapping decides"),
        "{out}"
    );
    // A mapping without a profile grants nothing, and PONTOON_PROFILE cannot add one.
    let sub = fixture.project(CONFIG, "work/widget/sub", &env).unwrap();
    let out = error(sub.grants());
    assert!(out.contains("to no profile"), "{out}");
    env.set("PONTOON_PROFILE", "");
    let sub = fixture.project(CONFIG, "work/widget/sub", &env).unwrap();
    let out = error(sub.grants().unwrap().require("token").map(|_| ()));
    assert!(out.contains("without a profile"), "{out}");
}

#[test]
fn inputs_become_mounts_and_relative_paths_resolve_from_the_config_directory() {
    let fixture = Fixture::new();
    let env = fixture.env();
    let project = fixture.project(CONFIG, "work/widget/src/a", &env).unwrap();
    let compose = &project.compose;
    assert_eq!(compose.base, fixture.path("config/pontoon"));
    assert_eq!(compose.workspace(), fixture.path("work/widget"));
    let global = compose.global.as_ref().unwrap();
    assert_eq!(global.project, "development");
    let mounts = compose
        .services
        .get("shell")
        .unwrap()
        .as_map()
        .unwrap()
        .get("mounts");
    let mounts = mounts.unwrap().to_json();
    assert_eq!(
        mounts,
        serde_json::json!([
            {"source": fixture.path("work/widget"), "target": "/work", "read_only": false},
            {"source": fixture.path("config/pontoon/layers"), "target": "/layers", "read_only": true},
        ])
    );
    // Images go to a build directory of the definition's own, shared by its instances.
    assert_eq!(
        pontoon::initrd::build_dir(compose),
        fixture.path("cache/pontoon/build/development")
    );
    let cmdline = kernel_cmdline(&project, "shell").unwrap().unwrap();
    assert!(
        cmdline.contains(" mount.9p=m0:/work:rw,m1:/layers:ro"),
        "{cmdline}"
    );
    let argv = argv(&project, "shell", "{console_fd}", &|_| None)
        .unwrap()
        .join(" ");
    let widget = fixture.path("work/widget");
    assert!(
        argv.contains(&format!(
            "local,id=mount0,path={},security_model=none,readonly=off",
            widget.display()
        )) && argv.contains("virtio-9p-device,fsdev=mount1,mount_tag=m1"),
        "{argv}"
    );
}

#[test]
fn a_mount_without_a_target_lands_under_the_instance() {
    let fixture = Fixture::new();
    let env = fixture.env();
    let config = CONFIG.replace("            target: /work\n", "");
    let project = fixture.project(&config, "work/widget", &env).unwrap();
    let svc = project.compose.services.get("shell").unwrap().to_json();
    assert_eq!(svc["mounts"][0]["target"], "/widget-work/workspace");
    assert_eq!(svc["mounts"][1]["target"], "/layers");
    assert_eq!(svc["environment"]["PONTOON_PROJECT_DIR"], "/widget-work");
    let other = fixture.project(&config, "work/other", &env).unwrap();
    let svc = other.compose.services.get("shell").unwrap().to_json();
    assert_eq!(svc["mounts"][0]["target"], "/other/workspace");
    // The default is checked as a written target is, where config.yml says.
    let config = config.replace("target: /layers", "target: /widget-work");
    let out = error(fixture.project(&config, "work/widget", &env));
    assert!(
        out.contains("config.yml: projects.development: shell: mounts[1]: target /widget-work overlaps the target /widget-work/workspace"),
        "{out}"
    );
}

#[test]
fn each_instance_keeps_its_own_volumes() {
    let fixture = Fixture::new();
    let env = fixture.env();
    let config = CONFIG.replace(
        "  development:\n",
        "  development:\n    volumes:\n      home: {}\n",
    );
    let config = config.replace(
        "          - source: layers\n",
        "          - source: {volume: home}\n            target: /home/pontoon\n            read_only: false\n          - source: layers\n",
    );
    for (dir, instance) in [("work/widget", "widget-work"), ("work/other", "other")] {
        let project = fixture.project(&config, dir, &env).unwrap();
        let svc = project.compose.services.get("shell").unwrap().to_json();
        let want = fixture
            .path("state/pontoon")
            .join(instance)
            .join("volumes/home");
        assert_eq!(svc["mounts"][1]["source"], want.to_str().unwrap());
        assert_eq!(svc["mounts"][1]["volume"], "home");
    }
}

#[test]
fn a_global_project_interpolates_from_the_shell_and_never_from_the_workspace() {
    let fixture = Fixture::new();
    fs::write(fixture.path("work/widget/.env"), "MEMORY=4g\n").unwrap();
    let config = CONFIG.replace(
        "        layers: [shell]\n        secrets",
        "        layers: [shell]\n        memory: ${MEMORY:-128m}\n        secrets",
    );
    let mut env = fixture.env();
    let memory = |env: &Environ| {
        let project = fixture.project(&config, "work/widget", env).unwrap();
        project
            .compose
            .services
            .get("shell")
            .unwrap()
            .as_map()
            .unwrap()
            .get("memory")
            .unwrap()
            .to_text()
    };
    assert_eq!(memory(&env), "128m");
    env.set("MEMORY", "256m");
    assert_eq!(memory(&env), "256m");
}

#[test]
fn a_global_project_cannot_expose_the_configuration_directory_or_name_itself() {
    let fixture = Fixture::new();
    let env = fixture.env();
    for (from, to, expected) in [
        (
            "source: layers\n            target: /layers\n            read_only: true",
            "source: layers\n            target: /layers\n            read_only: false",
            "would expose",
        ),
        ("source: layers\n", "source: ..\n", "would expose"),
        ("source: layers\n", "source: /\n", "would expose"),
        (
            "  plain:\n    services:",
            "  plain:\n    name: mine\n    services:",
            "name is not read in a global project",
        ),
        (
            "  plain:\n    services:",
            "  plain:\n    exports: {http: {service: vm, type: socks}}\n    services:",
            "type must be http-proxy",
        ),
        (
            "source: layers\n",
            "source: {input: nope}\n",
            "input 'nope' is not declared; the project declares workspace",
        ),
        (
            "target: /layers",
            "target: /run/secrets/x",
            "overlaps /run/secrets",
        ),
        (
            "target: /layers",
            "target: /work/inner",
            "overlaps the target /work",
        ),
        (
            "target: /layers",
            "target: '/a b'",
            "must be an absolute guest directory",
        ),
        (
            "target: /layers",
            "target: /a/../b",
            "without . or .. parts",
        ),
    ] {
        assert!(CONFIG.contains(from), "{from}");
        let config = CONFIG.replace(from, to);
        let dir = if to.contains("name:") || to.contains("exports") {
            "work/widget/sub"
        } else {
            "work/widget"
        };
        let out = error(fixture.project(&config, dir, &env));
        assert!(out.contains(expected), "{to}: {out}");
        assert!(out.contains("config.yml: projects."), "{out}");
    }
    // Read-only, a directory inside it is the host's to share.
    let config = CONFIG.replace("source: layers", "source: layers/shell");
    assert!(fixture.project(&config, "work/widget", &env).is_ok());
}

#[test]
fn a_pontoon_yml_takes_mounts_but_no_inputs() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("data")).unwrap();
    let load = |yml: &str| {
        fs::write(dir.path().join("pontoon.yml"), yml).unwrap();
        Compose::load(
            &dir.path().join("pontoon.yml"),
            &Environ::default(),
            &mut Vec::new(),
        )
    };
    let compose = load(
        "services:\n  vm:\n    layers: [base]\n    mounts: [{source: ./data, target: /data, read_only: true}]\n",
    )
    .unwrap();
    let mount = compose
        .services
        .get("vm")
        .unwrap()
        .as_map()
        .unwrap()
        .get("mounts")
        .unwrap()
        .to_json();
    assert_eq!(
        mount[0]["source"],
        dir.path().join("data").to_str().unwrap()
    );
    for (yml, expected) in [
        (
            "inputs: {ws: {type: directory}}\nservices: {}\n",
            "inputs is read only in a global project",
        ),
        (
            "exports: {}\nservices: {}\n",
            "exports is read only in a global project",
        ),
        (
            "services:\n  vm:\n    layers: [base]\n    mounts: [{source: {input: ws}, target: /w, read_only: true}]\n",
            "only a global project",
        ),
        (
            "services:\n  vm:\n    layers: [base]\n    mounts: [{source: data, target: /w}]\n",
            "read_only is required",
        ),
        (
            "services:\n  vm:\n    layers: [base]\n    kernel_args: {mount.9p: 'm0:/x:rw'}\n",
            "kernel_args.mount.9p is pontoon's own",
        ),
        (
            "services:\n  vm:\n    layers: [base]\n    kernel_args: {net.ip: 'eth0:10.0.0.1/24'}\n",
            "kernel_args.net.ip is pontoon's own",
        ),
        (
            "services:\n  vm:\n    layers: [base]\n    kernel_args: {quiet: '1 mount.9p=nope:/x:rw'}\n",
            "kernel_args.quiet must be one word",
        ),
        (
            "services:\n  vm:\n    layers: [base]\n    kernel_args: {'rdinit=/x quiet': 1}\n",
            "must be one word without '='",
        ),
        (
            "services:\n  vm:\n    layers: [base]\n    kernel_args: {a: '\"x'}\n",
            "kernel_args.a must be one word",
        ),
    ] {
        let out = error(load(yml));
        assert!(out.contains(expected), "{yml}: {out}");
    }
}

#[test]
fn cli_ps_says_which_configuration_and_mapping_a_directory_runs_under() {
    let fixture = Fixture::new();
    fixture.config(CONFIG);
    let out = fixture.pontoon(&["ps"], "work/widget/sub/deep", &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let first = stdout.lines().next().unwrap_or_default();
    assert_eq!(
        first,
        format!(
            "config: {} → plain (mapped from {})",
            fixture.path("config/pontoon/config.yml").display(),
            fixture.path("work/widget/sub").display()
        ),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_a_mapped_directory_needs_no_pontoon_yml_and_overrides_one() {
    let fixture = Fixture::new();
    fixture.config(CONFIG);
    let out = fixture.pontoon(&["config"], "work/widget/sub/deep", &[]);
    let config = config_of(&out);
    assert_eq!(config["name"], "widget-sub");
    assert_eq!(config["mapping"]["project"], "plain");
    assert_eq!(
        config["mapping"]["directory"],
        fixture.path("work/widget/sub").to_str().unwrap()
    );
    assert_eq!(config["profile"], Value::Null);

    let config = config_of(&fixture.pontoon(&["config"], "work/widget", &[("WORK_KEY", "x")]));
    assert_eq!(config["name"], "widget-work");
    assert_eq!(config["profile"], "work");
    assert_eq!(config["secrets"]["token"]["secret"], "work-key");

    // A pontoon.yml under the mapping is ignored, and said to be.
    fs::write(
        fixture.path("work/widget/pontoon.yml"),
        "services:\n  local: {layers: [base]}\n",
    )
    .unwrap();
    let out = fixture.pontoon(&["config"], "work/widget", &[]);
    assert_eq!(config_of(&out)["name"], "widget-work");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("warning: ignoring ") && stderr.contains("pass -f"),
        "{stderr}"
    );

    // -f selects that file, as an unmapped project: no mapping, no mapped profile.
    let out = fixture.pontoon(&["-f", "pontoon.yml", "config"], "work/widget", &[]);
    let config = config_of(&out);
    assert_eq!(config["name"], "widget");
    assert_eq!(config["mapping"], Value::Null);
    assert_eq!(config["profile"], Value::Null);

    // Outside every mapping, the nearest pontoon.yml as before.
    fs::create_dir_all(fixture.path("work/loose")).unwrap();
    fs::write(
        fixture.path("work/loose/pontoon.yml"),
        "services:\n  vm: {layers: [base]}\n",
    )
    .unwrap();
    let config = config_of(&fixture.pontoon(&["config"], "work/loose", &[]));
    assert_eq!(config["name"], "loose");
    assert_eq!(config["mapping"], Value::Null);
}

#[test]
fn cli_a_host_configuration_others_can_write_is_refused_everywhere() {
    let fixture = Fixture::new();
    let path = fixture.config(CONFIG);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o620)).unwrap();
    fs::create_dir_all(fixture.path("work/loose")).unwrap();
    fs::write(
        fixture.path("work/loose/pontoon.yml"),
        "services:\n  vm: {layers: [base]}\n",
    )
    .unwrap();
    let out = fixture.pontoon(&["config"], "work/loose", &[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("writable by other users"), "{stderr}");
}

#[test]
fn without_a_config_file_nothing_is_mapped() {
    let fixture = Fixture::new();
    assert!(Host::load(&fixture.env()).unwrap().is_none());
    let path: &Path = &fixture.path("config/pontoon/config.yml");
    assert!(!path.exists());
}

#[test]
fn no_mount_is_reached_through_a_writable_one() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    for sub in ["ws/inner", "ro"] {
        fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    // What a guest with ws writable could leave there.
    std::os::unix::fs::symlink(outside.path(), dir.path().join("ws/escape")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("ws/inner"), dir.path().join("into")).unwrap();
    let load = |mounts: &str| {
        fs::write(
            dir.path().join("pontoon.yml"),
            format!(
                "services:\n  a:\n    layers: [base]\n    mounts:\n      - {{source: ws, target: /ws, read_only: false}}\n  b:\n    layers: [base]\n    mounts: [{mounts}]\n"
            ),
        )
        .unwrap();
        Compose::load(
            &dir.path().join("pontoon.yml"),
            &Environ::default(),
            &mut Vec::new(),
        )
    };
    for (mounts, through) in [
        (
            "{source: ws/inner, target: /x, read_only: true}",
            "ws/inner",
        ),
        (
            "{source: ws/escape, target: /x, read_only: true}",
            "ws/escape",
        ),
        ("{source: into, target: /x, read_only: true}", "ws/inner"),
        (
            "{source: ws/inner, target: /x, read_only: false}",
            "ws/inner",
        ),
    ] {
        let out = error(load(mounts));
        assert!(
            out.contains("inside the writable source of a: mounts[0]") && out.contains(through),
            "{mounts}: {out}"
        );
    }
    // Beside it, or the same directory again, is fine.
    load("{source: ro, target: /x, read_only: true}").unwrap();
    load("{source: ws, target: /x, read_only: true}").unwrap();
}

#[test]
fn a_global_project_cannot_expose_a_secret_file_or_the_kernel() {
    let fixture = Fixture::new();
    for dir in ["keys", "kern"] {
        fs::create_dir_all(fixture.path(dir)).unwrap();
    }
    let env = fixture.env();
    let config = CONFIG
        .replace("{file: /keys/home}", "{file: '@/keys/home'}")
        .replace(
            "    services:\n      shell:",
            "    defaults: {kernel: '@/kern/vmlinuz'}\n    services:\n      shell:",
        );
    assert!(fixture.project(&config, "work/widget", &env).is_ok());
    for (source, exposed) in [
        ("'@/keys'", "keys/home"),
        ("'@/kern'", "kern/vmlinuz"),
        ("'@'", "config/pontoon"),
    ] {
        let config = config.replace("source: layers\n", &format!("source: {source}\n"));
        let out = error(fixture.project(&config, "work/widget", &env));
        assert!(
            out.contains("would expose") && out.contains(exposed),
            "{source}: {out}"
        );
    }
}

#[test]
fn a_service_fits_the_microvm_virtio_transports() {
    let dir = tempfile::tempdir().unwrap();
    let mounts = |count: usize| {
        (0..count)
            .map(|index| format!("{{source: /, target: /m{index}, read_only: true}}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let load = |count: usize, extra: &str| {
        fs::write(
            dir.path().join("pontoon.yml"),
            format!(
                "networks: {{lan: {{}}}}\nservices:\n  vm:\n    layers: [base]\n    networks: {{lan: {{}}}}\n    mounts: [{}]\n{extra}",
                mounts(count)
            ),
        )
        .unwrap();
        Compose::load(
            &dir.path().join("pontoon.yml"),
            &Environ::default(),
            &mut Vec::new(),
        )
    };
    // Serial, the 9p share and the balloon are pontoon's own: 3 + 1 + 20 = 24.
    load(20, "").unwrap();
    let out = error(load(21, ""));
    assert!(
        out.contains("needs 25 virtio devices (1 networks and attachments, 21 mounts, 0 vsock, 0 scratch, 0 disk root and 3 of pontoon's own)")
            && out.contains("has 24"),
        "{out}"
    );
    // A scratch disk takes one too.
    let scratch = "    scratch: {size: 1g, target: /work}\n";
    load(19, scratch).unwrap();
    let out = error(load(20, scratch));
    assert!(
        out.contains(
            "needs 25 virtio devices (1 networks and attachments, 20 mounts, 0 vsock, 1 scratch"
        ),
        "{out}"
    );
    // A disk root's image takes one more.
    let disk = format!("{scratch}    root: disk\n");
    load(18, &disk).unwrap();
    let out = error(load(19, &disk));
    assert!(out.contains("1 scratch, 1 disk root and 3"), "{out}");
}

#[test]
fn a_scratch_disk_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    let load = |scratch: &str| {
        fs::write(
            dir.path().join("pontoon.yml"),
            format!(
                "services:\n  vm:\n    layers: [base]\n    mounts: [{{source: /, target: /data, read_only: true}}]\n    scratch: {scratch}\n"
            ),
        )
        .unwrap();
        Compose::load(
            &dir.path().join("pontoon.yml"),
            &Environ::default(),
            &mut Vec::new(),
        )
    };
    let compose = load("{size: 30g, target: /home/pontoon/work}").unwrap();
    // Inside a writable mount is fine: the init mounts the disk after it.
    fs::write(
        dir.path().join("pontoon.yml"),
        "services:\n  vm:\n    layers: [base]\n    mounts: [{source: /tmp, target: /home/pontoon, read_only: false}]\n    scratch: {size: 1g, target: /home/pontoon/work}\n",
    )
    .unwrap();
    Compose::load(
        &dir.path().join("pontoon.yml"),
        &Environ::default(),
        &mut Vec::new(),
    )
    .unwrap();
    let svc = compose
        .services
        .get("vm")
        .and_then(|svc| svc.as_map())
        .unwrap();
    assert_eq!(
        pontoon::scratch::of(svc),
        Some((30 << 30, "/home/pontoon/work"))
    );
    for (scratch, want) in [
        ("20g", "vm: scratch must be a mapping of size and target"),
        ("{target: /w}", "vm: scratch needs a size"),
        ("{size: 1g}", "vm: scratch needs a target"),
        (
            "{size: lots, target: /w}",
            "vm: scratch.size must be a size such as 512m or 20g, got 'lots'",
        ),
        (
            "{size: 32m, target: /w}",
            "vm: scratch.size 32m must be from 64m to 16383g",
        ),
        ("{size: 1g, target: /w, mode: rw}", "unknown key 'mode'"),
        (
            "{size: 1g, target: w}",
            "vm: scratch.target 'w' must be an absolute guest directory",
        ),
        ("{size: 1g, target: /svc/x}", "overlaps /svc"),
        (
            "{size: 1g, target: /data/x}",
            "vm: scratch.target /data/x is inside the read-only mount at /data",
        ),
        (
            "{size: 1g, target: /data}",
            "vm: scratch.target /data would cover the mount at /data",
        ),
        (
            "{size: 1g, target: /}",
            "must be an absolute guest directory other than /",
        ),
    ] {
        let out = error(load(scratch));
        assert!(out.contains(want), "{scratch}: {out}");
    }
}

#[test]
fn a_global_project_boots_the_stdlib_init_and_checks_sources_at_launch() {
    let fixture = Fixture::new();
    fs::write(fixture.path("config/pontoon/init.sh"), "#!/bin/sh\n").unwrap();
    let env = fixture.env();
    let project = fixture.project(CONFIG, "work/widget", &env).unwrap();
    assert!(matches!(
        project.compose.init(),
        pontoon::initrd::Source::Embedded(_)
    ));
    // A source that has gone still loads, so the instance can be stopped; launching it fails.
    let config = CONFIG.replace("source: layers\n", "source: missing\n");
    let project = fixture.project(&config, "work/widget", &env).unwrap();
    let out = error(argv(&project, "shell", "{console_fd}", &|_| None));
    assert!(out.contains("is not an existing directory"), "{out}");
}

#[test]
fn cli_ps_and_down_reach_an_instance_by_name_once_its_directory_is_gone() {
    let fixture = Fixture::new();
    let config = format!(
        "{CONFIG}  '@/gone':\n    project: development\n    instance: gone\n    inputs:\n      workspace: '@/gone'\n"
    );
    let path = fixture.config(&config);
    fs::create_dir_all(fixture.path("work/loose")).unwrap();
    // Unowned, -p is an ordinary project name and there is no pontoon.yml here.
    let out = fixture.pontoon(&["-p", "gone", "ps"], "work/loose", &[]);
    assert!(!out.status.success());
    let run_dir = fixture.run.path().join("pontoon/gone");
    fs::create_dir_all(&run_dir).unwrap();
    std::os::unix::fs::symlink(fs::canonicalize(&path).unwrap(), run_dir.join("compose")).unwrap();
    let out = fixture.pontoon(&["-p", "gone", "ps"], "work/loose", &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("gone"));
    let out = fixture.pontoon(&["-p", "gone", "down"], "work/loose", &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Only ps and down: config by name is not a way to select it.
    fs::create_dir_all(&run_dir).unwrap();
    std::os::unix::fs::symlink(fs::canonicalize(&path).unwrap(), run_dir.join("compose")).unwrap();
    assert!(
        !fixture
            .pontoon(&["-p", "gone", "config"], "work/loose", &[])
            .status
            .success()
    );
}

#[test]
fn cli_a_conflicting_profile_fails_only_what_reads_grants() {
    let fixture = Fixture::new();
    fixture.config(CONFIG);
    let profile = [("PONTOON_PROFILE", "personal")];
    let out = fixture.pontoon(&["ps"], "work/widget", &profile);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = fixture.pontoon(&["config"], "work/widget", &profile);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("the mapping decides"));
}

#[test]
fn a_writable_mount_over_the_cache_cannot_reach_the_shared_kernel() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.path("cache")).unwrap();
    let env = fixture.env();
    let config = "version: 1\nprojects:\n  dev:\n    services:\n      vm:\n        \
                  layers: [shell]\n        \
                  mounts: [{source: '@/cache', target: /c, read_only: false}]\n\
                  directories:\n  '@/work/other': {project: dev, instance: other}\n";
    let out = error(fixture.project(config, "work/other", &env));
    assert!(
        out.contains("the kernel") && out.contains("cache/pontoon/kernel"),
        "the kernel no project names is protected like a named one: {out}"
    );
}

#[test]
fn a_secret_file_or_kernel_reached_through_a_writable_mount_is_refused() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.path("keys")).unwrap();
    fs::write(fixture.path("keys/home"), "x").unwrap();
    // The workspace is mounted writable: a guest could retarget this link.
    std::os::unix::fs::symlink(fixture.path("keys"), fixture.path("work/widget/link")).unwrap();
    let env = fixture.env();
    let config = CONFIG.replace("{file: /keys/home}", "{file: '@/work/widget/link/home'}");
    let out = error(fixture.project(&config, "work/widget", &env));
    assert!(
        out.contains("secret file")
            && out.contains("reached through")
            && out.contains("work/widget/link"),
        "{out}"
    );
    let config = CONFIG.replace(
        "    services:\n      shell:",
        "    defaults: {kernel: '@/work/widget/link/vmlinuz'}\n    services:\n      shell:",
    );
    let out = error(fixture.project(&config, "work/widget", &env));
    assert!(
        out.contains("the kernel") && out.contains("reached through"),
        "{out}"
    );
}
