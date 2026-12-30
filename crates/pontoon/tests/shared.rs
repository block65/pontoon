//! Pattern mappings, shared projects and their consumers, as `config.yml`
//! and `pontoon config` read them; no VM is started.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pontoon::global::Host;
use serde_json::Value;

struct Fixture {
    root: tempfile::TempDir,
}

impl Fixture {
    fn new(dirs: &[&str]) -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("config/pontoon/layers/shell")).unwrap();
        fs::write(
            root.path().join("config/pontoon/layers/shell/layer.yml"),
            "packages: [bash]\n",
        )
        .unwrap();
        for dir in dirs {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        Self { root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }

    fn write(&self, text: &str) -> PathBuf {
        let path = self.path("config/pontoon/config.yml");
        fs::write(&path, text.replace('@', self.root.path().to_str().unwrap())).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn host(&self, text: &str) -> anyhow::Result<Host> {
        let path = self.write(text);
        // The fixture's root stands for the owner's home.
        Host::from_text(
            &fs::read_to_string(&path).unwrap(),
            &path,
            Some(self.root.path()),
        )
    }

    fn pontoon(&self, dir: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_pontoon"))
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_CACHE_HOME", self.path("cache"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .output()
            .unwrap()
    }
}

fn instance(host: &Host, dir: &Path) -> anyhow::Result<Option<String>> {
    Ok(host.mapping(dir)?.map(|mapping| mapping.instance))
}

const PATTERNS: &str = "\
version: 1
projects:
  dev:
    inputs:
      workspace: {type: directory}
    services:
      vm: {layers: [shell]}
directories:
  '@/repos/*':
    project: dev
    instance: dev-{name}
    inputs: {workspace: '{dir}'}
  '@/repos/special':
    project: dev
    instance: special
    inputs: {workspace: '@/repos/special'}
  '@/trees/app-*-wt':
    project: dev
    instance: 'wt-{name}'
    inputs: {workspace: '{dir}/src'}
";

#[test]
fn a_pattern_maps_each_matching_directory_to_its_own_instance() {
    let fixture = Fixture::new(&[
        "repos/Alpha/deep",
        "repos/beta",
        "repos/special/x",
        "repos/.hidden",
        "trees/app-feature_1-wt/src",
        "trees/app--wt",
        "trees/other",
    ]);
    let host = fixture.host(PATTERNS).unwrap();
    let at = |rel: &str| instance(&host, &fixture.path(rel)).unwrap();
    assert_eq!(at("repos/Alpha").as_deref(), Some("dev-alpha"));
    // Nested anywhere under the matched directory, as with a written-out one.
    assert_eq!(at("repos/Alpha/deep").as_deref(), Some("dev-alpha"));
    assert_eq!(at("repos/beta").as_deref(), Some("dev-beta"));
    // A directory written out wins over a pattern matching the same one.
    assert_eq!(at("repos/special/x").as_deref(), Some("special"));
    assert_eq!(at("repos/.hidden"), None, "* skips hidden directories");
    assert_eq!(at("repos"), None);
    assert_eq!(
        at("trees/app-feature_1-wt").as_deref(),
        Some("wt-feature_1")
    );
    assert_eq!(
        at("trees/app--wt"),
        None,
        "* matches at least one character"
    );
    assert_eq!(at("trees/other"), None);
    let mapping = host
        .mapping(&fixture.path("trees/app-feature_1-wt/src"))
        .unwrap()
        .unwrap();
    assert_eq!(mapping.directory, fixture.path("trees/app-feature_1-wt"));
    assert_eq!(
        mapping.inputs["workspace"],
        fixture.path("trees/app-feature_1-wt/src")
    );
    assert_eq!(
        host.instance("dev-beta").unwrap().directory,
        fixture.path("repos/beta")
    );
}

#[test]
fn a_derived_instance_must_be_valid_and_no_one_elses() {
    let fixture = Fixture::new(&["repos/Same", "repos/same", "repos/___", "repos/special"]);
    let host = fixture
        .host(&PATTERNS.replace("instance: special", "instance: dev-other"))
        .unwrap();
    let error = format!(
        "{:#}",
        host.mapping(&fixture.path("repos/Same")).unwrap_err()
    );
    assert!(error.contains("instance dev-same"), "{error}");
    let error = format!(
        "{:#}",
        host.mapping(&fixture.path("repos/___")).unwrap_err()
    );
    assert!(error.contains("no valid instance name"), "{error}");
    fs::create_dir_all(fixture.path("repos/other")).unwrap();
    let error = format!(
        "{:#}",
        host.mapping(&fixture.path("repos/other")).unwrap_err()
    );
    assert!(error.contains("dev-other"), "{error}");
}

#[test]
fn two_patterns_matching_one_directory_are_an_error() {
    let fixture = Fixture::new(&["repos/abc"]);
    let host = fixture
        .host(&format!(
            "{PATTERNS}  '@/repos/a*':\n    project: dev\n    instance: a-{{name}}\n    inputs: {{workspace: '{{dir}}'}}\n"
        ))
        .unwrap();
    let error = format!(
        "{:#}",
        host.mapping(&fixture.path("repos/abc")).unwrap_err()
    );
    assert!(error.contains("both match"), "{error}");
}

#[test]
fn malformed_patterns_are_refused() {
    let fixture = Fixture::new(&[]);
    for (from, to, said) in [
        (
            "instance: dev-{name}",
            "instance: dev",
            "holding {name} once",
        ),
        (
            "instance: dev-{name}",
            "instance: 'Dev-{name}'",
            "holding {name} once",
        ),
        (
            "'@/repos/*'",
            "'@/re*s/*'",
            "one * and only in its last component",
        ),
        (
            "'@/repos/*'",
            "'@/repos/**'",
            "one * and only in its last component",
        ),
        (
            "inputs: {workspace: '{dir}'}",
            "inputs: {workspace: 'rel/{dir}'}",
            "or one starting with {dir}",
        ),
        (
            "inputs: {workspace: '@/repos/special'}",
            "inputs: {workspace: '{dir}'}",
            "absolute directory path",
        ),
    ] {
        assert!(PATTERNS.contains(from), "{from}");
        let error = format!(
            "{:#}",
            fixture.host(&PATTERNS.replace(from, to)).unwrap_err()
        );
        assert!(error.contains(said), "{to}: {error}");
    }
}

const SHARED: &str = "\
version: 1
secrets:
  key: {environment: KEY}
profiles:
  p:
    attachments:
      egress.http: {bindings: {token: key}}
projects:
  egress:
    services:
      proxy: {layers: [http-proxy]}
    exports:
      http:
        service: proxy
        type: http-proxy
        credentials:
          token: {host: api.example.com, header: Authorization, scheme: Bearer}
  agent:
    attachments:
      out: {project: egress, export: http}
    services:
      vm:
        layers: [shell]
        attachments: [out]
        environment:
          PROXY: {attachment: out, output: url}
          TOKEN: {attachment: out, output: sentinel, binding: token}
          PLAIN: value
directories:
  '@/work':
    project: agent
    instance: agent
    profile: p
";

fn json(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn a_shared_project_is_selected_by_name_from_anywhere_and_given_its_segment() {
    let fixture = Fixture::new(&["work", "elsewhere"]);
    fixture.write(SHARED);
    for dir in ["work", "elsewhere"] {
        let config = json(&fixture.pontoon(&fixture.path(dir), &["-p", "egress", "config"]));
        assert_eq!(config["name"], "egress");
        assert_eq!(config["profile"], Value::Null);
        let proxy = &config["services"]["proxy"];
        assert_eq!(
            proxy["networks"]["export-http"]["ipv4_address"],
            "10.254.0.1"
        );
        assert_eq!(proxy["environment"]["PROXY_LISTEN"], "10.254.0.1:3128");
        assert_eq!(proxy["kernel_args"]["svc.start"], "http-proxy");
        assert_eq!(
            proxy["healthcheck"]["test"],
            "test -e /run/pontoon-proxy/ready"
        );
        let mounts = proxy["mounts"].as_array().unwrap();
        assert_eq!(mounts[0]["target"], "/var/lib/pontoon-proxy/ca");
        assert_eq!(
            mounts[0]["source"],
            fixture
                .path("state/pontoon/egress/exports/http/ca")
                .to_str()
                .unwrap()
        );
        assert_eq!(mounts[1]["target"], "/var/lib/pontoon-proxy/access-log");
        assert_eq!(
            mounts[1]["source"],
            fixture
                .path("state/pontoon/egress/logs/access-http")
                .to_str()
                .unwrap()
        );
        assert_eq!(
            proxy["environment"]["PROXY_ACCESS_LOG"],
            "/var/lib/pontoon-proxy/access-log"
        );
        assert_eq!(config["networks"]["export-http"]["subnet"], "10.254.0.0/24");
        assert_eq!(config["exports"]["http"]["url"], "http://10.254.0.1:3128");
    }
}

const CACHES: &str = "\
version: 1
profiles:
  p:
    attachments:
      caches.ci: {}
projects:
  caches:
    services:
      cache:
        layers: [shell]
        healthcheck: {test: [CMD, nc, -z, 127.0.0.1, '9092']}
    exports:
      ci:
        service: cache
        type: tcp
        network: {subnet: 10.254.1.0/24}
        endpoints:
          bazel: {port: 9092, scheme: grpc}
          npm: {port: 4873, path: /}
  agent:
    attachments:
      cache: {project: caches, export: ci, start: if-needed}
    services:
      vm:
        layers: [shell]
        attachments: [cache]
        environment:
          MOON_REMOTE_HOST: {attachment: cache, output: url, endpoint: bazel}
          NPM_PORT: {attachment: cache, output: port, endpoint: npm}
          CACHE_HOST: {attachment: cache, output: address}
directories:
  '@/work':
    project: agent
    instance: agent
    profile: p
";

#[test]
fn a_tcp_export_gives_its_service_the_segment_and_nothing_of_a_proxy() {
    let fixture = Fixture::new(&["work"]);
    fixture.write(CACHES);
    let config = json(&fixture.pontoon(&fixture.path("work"), &["-p", "caches", "config"]));
    let cache = &config["services"]["cache"];
    assert_eq!(cache["networks"]["export-ci"]["ipv4_address"], "10.254.1.1");
    assert_eq!(cache["environment"]["PROXY_LISTEN"], Value::Null);
    assert_eq!(cache["kernel_args"]["svc.start"], Value::Null);
    assert_eq!(cache["mounts"], Value::Null);
    let export = &config["exports"]["ci"];
    assert_eq!(export["type"], "tcp");
    assert_eq!(export["url"], Value::Null);
    assert_eq!(export["endpoints"]["bazel"], "grpc://10.254.1.1:9092");
    assert_eq!(export["endpoints"]["npm"], "http://10.254.1.1:4873/");
    let consumer = json(&fixture.pontoon(&fixture.path("work"), &["config"]));
    assert_eq!(
        consumer["services"]["vm"]["environment"]["MOON_REMOTE_HOST"],
        serde_json::json!({"attachment": "cache", "output": "url", "endpoint": "bazel"})
    );
}

#[test]
fn a_tcp_export_and_its_consumers_are_checked() {
    let fixture = Fixture::new(&["work"]);
    for (from, to, dir, said) in [
        (
            "        healthcheck: {test: [CMD, nc, -z, 127.0.0.1, '9092']}\n",
            "",
            "-p caches",
            "service cache needs a healthcheck",
        ),
        (
            "CACHE_HOST: {attachment: cache, output: address}",
            "CACHE_HOST: {attachment: cache, output: address, endpoint: npm}",
            "",
            "address takes none",
        ),
    ] {
        fixture.write(&CACHES.replace(from, to));
        let mut args: Vec<&str> = dir.split_whitespace().collect();
        args.push("config");
        let out = fixture.pontoon(&fixture.path("work"), &args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(said),
            "{to}: {stderr}"
        );
    }
}

#[test]
fn cli_ps_of_a_shared_project_selected_by_name_claims_no_mapping() {
    let fixture = Fixture::new(&["elsewhere"]);
    fixture.write(SHARED);
    let out = fixture.pontoon(&fixture.path("elsewhere"), &["-p", "egress", "ps"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.lines().next().unwrap_or_default(),
        format!(
            "config: {} → egress",
            fixture.path("config/pontoon/config.yml").display()
        ),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_consumer_shows_its_grant_and_where_each_output_comes_from_never_a_value() {
    let fixture = Fixture::new(&["work"]);
    fixture.write(SHARED);
    let config = json(&fixture.pontoon(&fixture.path("work"), &["config"]));
    let environment = &config["services"]["vm"]["environment"];
    assert_eq!(environment["PLAIN"], "value");
    assert_eq!(
        environment["TOKEN"],
        serde_json::json!({"attachment": "out", "output": "sentinel", "binding": "token"})
    );
    assert_eq!(
        config["attachments"]["out"]["granted"]["bindings"]["token"],
        serde_json::json!({"secret": "key", "source": "environment"})
    );
}

#[test]
fn shared_projects_and_their_consumers_are_checked() {
    let fixture = Fixture::new(&["work"]);
    for (from, to, said) in [
        (
            "  '@/work':\n    project: agent",
            "  '@/work':\n    project: egress",
            "runs as one shared instance",
        ),
        (
            "    instance: agent\n",
            "    instance: egress\n",
            "whose shared instance takes it",
        ),
        (
            "proxy: {layers: [http-proxy]}",
            "proxy: {layers: [shell]}",
            "must list the http-proxy layer",
        ),
        (
            "proxy: {layers: [http-proxy]}",
            "proxy: {layers: [http-proxy]}\n      other: {layers: [shell], networks: {export-http: {}}}",
            "joins networks.export-http, the export's own segment",
        ),
        (
            "egress.http: {bindings: {token: key}}",
            "egress.http: {bindings: {other: key}}",
            "has no credential other",
        ),
        (
            "TOKEN: {attachment: out, output: sentinel, binding: token}",
            "TOKEN: {attachment: out, output: sentinel}",
            "required for sentinel",
        ),
        (
            "PROXY: {attachment: out, output: url}",
            "PROXY: {attachment: other, output: url}",
            "is not one vm lists",
        ),
        (
            "attachments: [out]",
            "attachments: [nope]",
            "not a key under the top-level attachments",
        ),
        (
            "  egress:\n    services:",
            "  egress:\n    inputs: {w: {type: directory}}\n    services:",
            "cannot declare inputs",
        ),
    ] {
        assert!(SHARED.contains(from), "{from}");
        fixture.write(&SHARED.replace(from, to));
        let out = fixture.pontoon(&fixture.path("work"), &["config"]);
        let out = if out.status.success() {
            fixture.pontoon(&fixture.path("work"), &["-p", "egress", "config"])
        } else {
            out
        };
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(said),
            "{to}: {stderr}"
        );
    }
}

#[test]
fn the_example_config_reads() {
    let example =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/shared-egress/config.yml");
    let fixture = Fixture::new(&["analyses/q3/data", "analyses/q3/reports"]);
    // Read as written: the fixture's root stands for the owner's home, ~.
    let text = fs::read_to_string(example).unwrap();
    let host = fixture.host(&text).unwrap();
    let mapping = host.mapping(&fixture.path("analyses/q3")).unwrap().unwrap();
    assert_eq!(mapping.instance, "analysis-q3");
    assert_eq!(
        mapping.inputs["reports"],
        fixture.path("analyses/q3/reports")
    );
    assert!(host.provider("shared-egress").is_some());
}

#[test]
fn a_pontoon_yml_attaches_under_the_profile_pontoon_profile_selects() {
    let fixture = Fixture::new(&["proj"]);
    fixture.write(SHARED);
    fs::write(
        fixture.path("proj/pontoon.yml"),
        "attachments:\n  out: {project: egress, export: http}\nservices:\n  vm:\n    layers: [base]\n    attachments: [out]\n    environment:\n      TOKEN: {attachment: out, output: sentinel, binding: token}\n",
    )
    .unwrap();
    let config = json(&fixture.pontoon(&fixture.path("proj"), &["config"]));
    assert_eq!(config["attachments"]["out"]["granted"], Value::Null);
    let out = Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .arg("config")
        .current_dir(fixture.path("proj"))
        .env_clear()
        .env("XDG_CONFIG_HOME", fixture.path("config"))
        .env("XDG_RUNTIME_DIR", fixture.path("run"))
        .env("PONTOON_PROFILE", "p")
        .output()
        .unwrap();
    assert_eq!(
        json(&out)["attachments"]["out"]["granted"]["bindings"]["token"]["secret"],
        "key"
    );
}

#[test]
fn a_registration_is_built_out_of_the_guests_reach_and_a_planted_link_stops_it() {
    let root = tempfile::tempdir().unwrap();
    let (vm_dir, share, elsewhere) = (
        root.path().join("vm"),
        root.path().join("vm/share"),
        root.path().join("elsewhere"),
    );
    for dir in [&share, &elsewhere] {
        fs::create_dir_all(dir).unwrap();
    }
    // What the guest sees is only the share: the directory is built beside it.
    let (entry, ()) = pontoon::attach::stage_in_share(&vm_dir, &share, "stage-a", None, |dir| {
        assert!(!dir.starts_with(&share), "{}", dir.display());
        fs::write(dir.join("secrets/token"), "value").unwrap();
        Ok(())
    })
    .unwrap();
    assert_eq!(entry, share.join("stage-a"));
    assert_eq!(
        fs::read_to_string(entry.join("secrets/token")).unwrap(),
        "value"
    );
    // A guest that planted a link where the entry goes gets nothing written through it.
    std::os::unix::fs::symlink(&elsewhere, share.join("stage-b")).unwrap();
    let error = pontoon::attach::stage_in_share(&vm_dir, &share, "stage-b", None, |dir| {
        fs::write(dir.join("secrets/token"), "value").unwrap();
        Ok(())
    })
    .unwrap_err();
    assert!(format!("{error:#}").contains("cannot move"), "{error:#}");
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
    assert!(
        !vm_dir.join(".stage-b").exists(),
        "the private copy is left behind"
    );
}
