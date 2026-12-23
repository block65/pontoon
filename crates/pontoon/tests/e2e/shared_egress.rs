//! `examples/shared-egress`: one shared proxy serving two consumers mapped
//! from host directories, each with its own isolated attachment, sentinel and
//! credential, against a local HTTPS upstream instead of the internet.
//!
//! The host configuration is written per run: the example's shared project,
//! its export and credential, with an `upstream` VM on an internal network in
//! place of `wan` and the proxy trusting that upstream's CA; the consumer
//! definition mapped by a directory pattern (profile `alpha`) and by one
//! directory written out (profile `beta`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{MutexGuard, PoisonError};
use std::time::Duration;

use crate::harness::{
    BUILD_TIMEOUT, COMMAND_TIMEOUT, SERIAL, UP_TIMEOUT, e2e_project, pontoon_bin, repo_root, run,
    text, token, unavailable,
};

/// The shared project, and the two consumer instances its mappings make.
const SHARED: &str = e2e_project!("shared-egress");
const ONE: &str = e2e_project!("agent-one");
const WIDGET: &str = e2e_project!("widget-personal");
/// The prefix of the instance a directory under `work/` maps to: [`ONE`] is `work/one`'s.
const WORK_INSTANCE: &str = e2e_project!("agent-");
const PROXY: &str = "proxy";
const VM: &str = "default";
const UPSTREAM_HOST: &str = "api.example.test";
const PROXY_ADDRESS: &str = "10.254.0.1";
/// The proxy's flow protocol: its port on the proxy VM's loopback, and where the host publishes it.
const FLOWS_GUEST_PORT: u16 = 3130;
const FLOWS_HOST_PORT: u16 = 47181;
/// Bounds a probe meant to fail: the switch drops it without an answer.
const PROBE_TIMEOUT_S: u64 = 3;

const UPSTREAM_LAYER: &str = r#"packages: [openssl, socat]
start: |
  set -eu
  cd /root
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=e2e-upstream-ca -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj /CN=api.example.test -keyout leaf.key -out leaf.csr 2>/dev/null
  printf 'subjectAltName=DNS:api.example.test\nbasicConstraints=CA:FALSE\n' > leaf.ext
  openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
    -extfile leaf.ext -out leaf.crt 2>/dev/null
  # Answers every request with the request line and headers it received.
  cat > /usr/local/bin/echo-request <<'EOF'
  #!/bin/sh
  head=""
  while IFS= read -r line; do
    line=$(printf '%s' "$line" | tr -d '\r')
    [ -z "$line" ] && break
    head="$head$line
  "
  done
  printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' "${#head}" "$head"
  EOF
  chmod 755 /usr/local/bin/echo-request
  cp ca.crt /tls/ca.crt
  socat openssl-listen:443,reuseaddr,fork,cert=leaf.crt,key=leaf.key,verify=0 \
    SYSTEM:/usr/local/bin/echo-request &
"#;

const UPSTREAM_NAME_LAYER: &str = r#"start: |
  echo "10.77.0.2 api.example.test" >> /etc/hosts
"#;

const CLIENT_LAYER: &str = "packages: [curl]\n";

/// The host configuration for this run.
fn config(root: &Path, tls: &Path) -> String {
    // The kernel every project shares, in the real cache: this run's own cache
    // holds only its images.
    let kernel = shared_kernel();
    let build = repo_root().join("target/examples/shared-egress");
    let root = root.display();
    let kernel = kernel.display();
    let build = build.display();
    let tls = tls.display();
    format!(
        r#"version: 1
secrets:
  token-a: {{environment: E2E_TOKEN_A}}
  token-b: {{environment: E2E_TOKEN_B}}
profiles:
  alpha:
    attachments:
      {SHARED}.http: {{bindings: {{api-token: token-a}}}}
  beta:
    attachments:
      {SHARED}.http: {{bindings: {{api-token: token-b}}}}
projects:
  {SHARED}:
    defaults: {{kernel: {kernel}}}
    build: {{directory: {build}/shared-egress}}
    networks:
      lab: {{subnet: 10.77.0.0/24}}
    services:
      upstream:
        memory: 128m
        layers: [upstream]
        networks: {{lab: {{ipv4_address: 10.77.0.2}}}}
        mounts: [{{source: {tls}, target: /tls, read_only: false}}]
        kernel_args: {{svc.pre: upstream}}
        healthcheck: {{test: [CMD, test, -s, /tls/ca.crt], interval: 1s, retries: 30}}
      proxy:
        memory: 96m
        layers: [upstream-name, http-proxy]
        networks: {{lab: {{ipv4_address: 10.77.0.1}}}}
        mounts: [{{source: {tls}, target: /upstream-tls, read_only: true}}]
        ports: ["{FLOWS_HOST_PORT}:{FLOWS_GUEST_PORT}"]
        environment:
          PROXY_UPSTREAM_CA_FILE: /upstream-tls/ca.crt
          PROXY_CAPTURE_BODIES: "-1"
          PROXY_FLOWS_LISTEN: "127.0.0.1:{FLOWS_GUEST_PORT}"
        kernel_args: {{svc.pre: upstream-name}}
        depends_on: {{upstream: {{condition: service_healthy}}}}
    exports:
      http:
        service: proxy
        type: http-proxy
        port: 3128
        network: {{isolation: per-attachment, access: proxy-only}}
        credentials:
          api-token: {{host: api.example.test, port: 443, header: Authorization, scheme: Bearer}}
  agent:
    defaults: {{kernel: {kernel}}}
    build: {{directory: {build}/agent}}
    attachments:
      outbound: {{project: {SHARED}, export: http, start: if-needed}}
    services:
      default:
        memory: 96m
        layers: [client]
        attachments: [outbound]
        environment:
          HTTPS_PROXY: {{attachment: outbound, output: url}}
          CURL_CA_BUNDLE: {{attachment: outbound, output: ca_bundle_path}}
          API_TOKEN: {{attachment: outbound, output: sentinel, binding: api-token}}
directories:
  {root}/work/*: {{project: agent, instance: "{WORK_INSTANCE}{{name}}", profile: alpha}}
  {root}/personal/widget: {{project: agent, instance: {WIDGET}, profile: beta}}
"#
    )
}

/// The host this run makes: its own runtime, state, cache and config
/// directories, the two consumer directories, and the secrets' values.
struct Host {
    home: tempfile::TempDir,
    one: PathBuf,
    widget: PathBuf,
    token_a: String,
    token_b: String,
    cid_base: u32,
    /// The proxy's pid when the first consumer started it.
    first_pid: String,
    failures: Vec<String>,
    _serial: MutexGuard<'static, ()>,
}

impl Host {
    fn new() -> Option<Self> {
        if let Some(reason) = unavailable() {
            println!("skipped shared-egress: {reason}");
            return None;
        }
        let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let home = tempfile::Builder::new()
            .prefix("pe2e")
            .tempdir_in("/tmp")
            .expect("temporary directory");
        let root = home.path();
        for sub in [
            "run",
            "state",
            "cache",
            "tls",
            "work/one",
            "personal/widget",
        ] {
            fs::create_dir_all(root.join(sub)).expect("directory");
        }
        let pontoon = root.join("config/pontoon");
        for (name, layer) in [
            ("upstream", UPSTREAM_LAYER),
            ("upstream-name", UPSTREAM_NAME_LAYER),
            ("client", CLIENT_LAYER),
        ] {
            fs::create_dir_all(pontoon.join("layers").join(name)).expect("layer directory");
            fs::write(pontoon.join("layers").join(name).join("layer.yml"), layer).expect("layer");
        }
        fs::write(pontoon.join("config.yml"), config(root, &root.join("tls"))).expect("config");
        let host = Self {
            one: root.join("work/one"),
            widget: root.join("personal/widget"),
            home,
            token_a: format!("token-a-{}", token::<12>()),
            token_b: format!("token-b-{}", token::<12>()),
            cid_base: 0x10_0000 + u32::from_str_radix(&token::<2>(), 16).expect("hex") * 64,
            first_pid: String::new(),
            failures: Vec::new(),
            _serial: serial,
        };
        if !shared_kernel().exists() {
            host.ok(&Where::Shared, &["build-kernel"], BUILD_TIMEOUT);
        }
        host.ok(&Where::Shared, &["build"], BUILD_TIMEOUT);
        host.ok(&Where::Dir(host.one.clone()), &["build"], BUILD_TIMEOUT);
        Some(host)
    }

    fn command(&self, place: &Where, args: &[&str], timeout: Duration) -> Output {
        let root = self.home.path();
        let mut cmd = Command::new(pontoon_bin());
        match place {
            Where::Shared => {
                cmd.args(["-p", SHARED]).current_dir(root);
            }
            Where::Dir(dir) => {
                cmd.current_dir(dir);
            }
        }
        cmd.args(args)
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("PONTOON_CID_BASE", self.cid_base.to_string())
            .env("E2E_TOKEN_A", &self.token_a)
            .env("E2E_TOKEN_B", &self.token_b)
            .env_remove("PONTOON_PROJECT_NAME")
            .env_remove("PONTOON_PROFILE");
        run(&mut cmd, None, timeout)
    }

    /// Everything the command printed, failing unless it exits 0.
    fn ok(&self, place: &Where, args: &[&str], timeout: Duration) -> String {
        let output = self.command(place, args, timeout);
        let both = text(&output.stdout) + &text(&output.stderr);
        assert!(
            output.status.success(),
            "`pontoon {}` in {place:?} exited {}\n{both}",
            args.join(" "),
            output.status
        );
        both
    }

    /// Run `line` in the consumer at `dir` as `user`; its exit status and output.
    fn exec(&self, dir: &Path, user: &str, line: &str) -> (i32, String) {
        let output = self.command(
            &Where::Dir(dir.to_path_buf()),
            &["exec", "-u", user, VM, "sh", "-c", line],
            COMMAND_TIMEOUT,
        );
        (
            output.status.code().unwrap_or(-1),
            text(&output.stdout) + &text(&output.stderr),
        )
    }

    /// Run `line` as root in the shared project's proxy VM.
    fn in_proxy(&self, line: &str) -> String {
        self.ok(
            &Where::Shared,
            &["exec", "-u", "root", PROXY, "sh", "-c", line],
            COMMAND_TIMEOUT,
        )
    }

    /// `curl` through the consumer's proxy to the upstream, sending `credential`.
    fn fetch(&self, dir: &Path, path: &str, credential: &str) -> (i32, String) {
        self.exec(
            dir,
            "pontoon",
            &format!(
                "curl -sS -m 10 -w '\\n%{{http_code}}' -H 'Authorization: Bearer {credential}' \
                 https://{UPSTREAM_HOST}/{path}"
            ),
        )
    }

    fn sentinel(&self, dir: &Path) -> String {
        let (status, out) = self.exec(dir, "pontoon", "printf %s \"$API_TOKEN\"");
        assert_eq!(status, 0, "{out}");
        out.trim().to_owned()
    }

    fn proxy_pid(&self) -> String {
        let ps = self.ok(&Where::Shared, &["ps"], COMMAND_TIMEOUT);
        ps.lines()
            .find(|line| line.contains("[proxy] running"))
            .and_then(|line| line.split("pid=").nth(1))
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_else(|| panic!("proxy not running:\n{ps}"))
            .to_owned()
    }

    fn registry(&self) -> Vec<String> {
        let dir = self
            .home
            .path()
            .join("run/pontoon")
            .join(SHARED)
            .join(".attachments");
        let mut names: Vec<String> = fs::read_dir(dir).map_or_default(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| Path::new(name).extension().is_some_and(|ext| ext == "json"))
                .collect()
        });
        names.sort();
        names
    }

    fn check(&mut self, name: &str, check: impl FnOnce(&mut Self)) {
        println!("shared-egress: {name}");
        if let Err(panic) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(self))) {
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
                .unwrap_or_default();
            self.failures.push(format!("{name}: {message}"));
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        for dir in [self.one.clone(), self.widget.clone()] {
            let _ = self.command(&Where::Dir(dir), &["down"], COMMAND_TIMEOUT);
        }
        let _ = self.command(&Where::Shared, &["down", "--force"], COMMAND_TIMEOUT);
    }
}

#[derive(Debug, Clone)]
enum Where {
    Shared,
    Dir(PathBuf),
}

const ID_ONE: &str = concat!(e2e_project!("agent-one"), ".default.outbound");
const ID_WIDGET: &str = concat!(e2e_project!("widget-personal"), ".default.outbound");

#[test]
fn range() {
    let Some(mut host) = Host::new() else {
        return;
    };
    host.check(
        "the first consumer starts the shared project",
        the_first_consumer_starts_the_shared_project,
    );
    host.check(
        "the second consumer reuses the running proxy",
        the_second_consumer_reuses_the_running_proxy,
    );
    host.check(
        "each consumer's sentinel becomes its own credential",
        each_sentinel_becomes_its_consumers_credential,
    );
    host.check(
        "a sentinel works only from its own attachment",
        a_sentinel_works_only_from_its_own_attachment,
    );
    host.check(
        "consumers share no segment and cannot pose as each other",
        consumers_share_no_segment_and_cannot_pose_as_each_other,
    );
    host.check(
        "the proxy logs every flow by attachment and never a credential",
        the_proxy_logs_every_flow_by_attachment_and_never_a_credential,
    );
    host.check(
        "pontoon flows shows the host every consumer's flows, and no consumer reaches them",
        flows_shows_the_host_every_flow_and_no_consumer_reaches_them,
    );
    host.check(
        "the shared project refuses to stop under its consumers",
        the_shared_project_refuses_to_stop_under_its_consumers,
    );
    host.check(
        "down of a consumer revokes only its attachment",
        down_of_a_consumer_revokes_only_its_attachment,
    );
    host.check(
        "a restarted proxy is given its attachments back",
        a_restarted_proxy_is_given_its_attachments_back,
    );
    host.check(
        "forced down cuts consumers off; their next up restores them",
        forced_down_cuts_consumers_off_their_next_up_restores_them,
    );
    let failures = std::mem::take(&mut host.failures);
    drop(host);
    assert!(
        failures.is_empty(),
        "{} of shared-egress's checks failed:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

fn the_first_consumer_starts_the_shared_project(h: &mut Host) {
    let out = h.ok(&Where::Dir(h.one.clone()), &["up"], UP_TIMEOUT);
    assert!(
        out.contains(&format!("starting shared project {SHARED}")),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "attachment outbound to {SHARED}.http at 10.254.0.2"
        )),
        "{out}"
    );
    h.first_pid = h.proxy_pid();
}

fn the_second_consumer_reuses_the_running_proxy(h: &mut Host) {
    let out = h.ok(&Where::Dir(h.widget.clone()), &["up"], UP_TIMEOUT);
    assert!(!out.contains("starting shared project"), "{out}");
    assert!(out.contains("at 10.254.0.3"), "{out}");
    assert_eq!(h.proxy_pid(), h.first_pid);
    assert_eq!(
        h.registry(),
        [format!("{ID_ONE}.json"), format!("{ID_WIDGET}.json")]
    );
}

fn each_sentinel_becomes_its_consumers_credential(h: &mut Host) {
    for (dir, secret) in [(&h.one, h.token_a.clone()), (&h.widget, h.token_b.clone())] {
        let sentinel = h.sentinel(dir);
        assert!(sentinel.starts_with("pontoon-sentinel-"), "{sentinel}");
        let (status, out) = h.fetch(dir, "swap", &sentinel);
        assert_eq!(status, 0, "{out}");
        assert!(out.ends_with("200"), "{out}");
        assert!(
            out.contains(&format!("authorization: Bearer {secret}")),
            "{out}"
        );
        assert!(
            !out.contains(&sentinel),
            "the sentinel reached upstream: {out}"
        );
    }
    let (_, env) = h.exec(&h.one, "pontoon", "env");
    assert!(
        !env.contains(&h.token_a) && !env.contains(&h.token_b),
        "{env}"
    );
}

fn a_sentinel_works_only_from_its_own_attachment(h: &mut Host) {
    // Anything but its own sentinel goes upstream as sent: the other
    // consumer's sentinel never becomes the other consumer's token.
    let theirs = h.sentinel(&h.widget);
    for credential in [theirs.as_str(), "anything"] {
        let (_, out) = h.fetch(&h.one, "cross", credential);
        assert!(out.ends_with("200"), "{credential}: {out}");
        assert!(
            out.contains(&format!("authorization: Bearer {credential}")),
            "{out}"
        );
        assert!(
            !out.contains(&h.token_b) && !out.contains(&h.token_a),
            "{out}"
        );
    }
    // A request without the sentinel, as a client's connectivity check, passes without a credential.
    let (status, out) = h.exec(
        &h.one,
        "pontoon",
        &format!("curl -sS -m 10 -w '\\n%{{http_code}}' https://{UPSTREAM_HOST}/api/hello"),
    );
    assert_eq!(status, 0, "{out}");
    assert!(
        out.ends_with("200") && !out.to_lowercase().contains("authorization"),
        "{out}"
    );
    // The sentinel anywhere but where its credential is bound is refused.
    let ours = h.sentinel(&h.one);
    let (_, out) = h.exec(
        &h.one,
        "pontoon",
        &format!(
            "curl -sS -m 10 -o /dev/null -w '%{{http_code}}' -H 'X-Api-Key: {ours}' https://{UPSTREAM_HOST}/leak"
        ),
    );
    assert!(out.contains("403"), "the sentinel in another header: {out}");
    // Headed to another destination, in the header it is bound to, it is refused too.
    let (_, out) = h.exec(
        &h.one,
        "pontoon",
        &format!(
            "curl -sS -m 10 -o /dev/null -w '%{{http_code}}' -H 'Authorization: Bearer {ours}' \
             https://example.com/ 2>&1"
        ),
    );
    assert!(
        out.ends_with("403"),
        "the sentinel to another destination: {out}"
    );
    // Without a sentinel the proxy forwards anywhere; where it can go is its
    // networks' concern, and this shared project has no route out.
    let (_, out) = h.exec(
        &h.one,
        "pontoon",
        "curl -sS -m 10 -o /dev/null -w '%{http_code}' https://example.com/ 2>&1",
    );
    assert!(
        out.ends_with("502"),
        "another destination without a sentinel: {out}"
    );
}

fn consumers_share_no_segment_and_cannot_pose_as_each_other(h: &mut Host) {
    let ours = h.sentinel(&h.one);
    let (status, out) = h.exec(
        &h.widget,
        "pontoon",
        "rm -f /tmp/got; nohup nc -lk -p 8080 >/tmp/got 2>&1 & sleep 1; nc -z 127.0.0.1 8080",
    );
    assert_eq!(status, 0, "the other consumer is not listening: {out}");
    let probes = [
        format!("nc -w {PROBE_TIMEOUT_S} 10.254.0.3 8080 </dev/null"),
        format!("ping -c 1 -W {PROBE_TIMEOUT_S} 10.254.0.3"),
        format!("nc -w {PROBE_TIMEOUT_S} {PROXY_ADDRESS} 22 </dev/null"),
        format!("ping -c 1 -W {PROBE_TIMEOUT_S} {PROXY_ADDRESS}"),
        format!("nc -w {PROBE_TIMEOUT_S} 10.77.0.2 443 </dev/null"),
    ];
    for probe in &probes {
        let (status, out) = h.exec(&h.one, "root", probe);
        assert_ne!(status, 0, "{probe} reached: {out}");
    }
    // Nor through the proxy: it opens no connection to a consumer.
    let (_, out) = h.exec(
        &h.one,
        "pontoon",
        &format!(
            "curl -sS -m {PROBE_TIMEOUT_S} -x \"$HTTPS_PROXY\" -o /dev/null -w '%{{http_code}}' \
             http://10.254.0.3:8080/through-the-proxy 2>&1"
        ),
    );
    assert!(
        !out.ends_with("200"),
        "a proxied request reached the other consumer: {out}"
    );
    let log = h.ok(
        &Where::Shared,
        &["logs", PROXY, "--lines", "100000"],
        COMMAND_TIMEOUT,
    );
    assert!(
        log.lines().any(|line| line.contains("\"proxy request\"")
            && line.contains("/through-the-proxy")
            && line.contains(ID_ONE)),
        "the probe did not go through the proxy"
    );
    let (_, got) = h.exec(&h.widget, "pontoon", "cat /tmp/got");
    assert!(
        !got.contains("through-the-proxy"),
        "the other consumer received: {got}"
    );
    // Taking the other consumer's address, or its MAC, gets nowhere.
    let (_, out) = h.exec(
            &h.one,
            "root",
            &format!(
                "ip addr add 10.254.0.3/32 dev eth0; \
                 curl -sS -m {PROBE_TIMEOUT_S} --interface 10.254.0.3 -o /dev/null -w '%{{http_code}}' \
                 -H 'Authorization: Bearer {ours}' https://{UPSTREAM_HOST}/spoof; \
                 ip addr del 10.254.0.3/32 dev eth0"
            ),
        );
    assert!(
        !out.contains("200") && !out.contains("403"),
        "spoofed address answered: {out}"
    );
    let (_, out) = h.exec(
        &h.one,
        "root",
        &format!(
            "ip link set eth0 address 52:54:01:00:00:02; \
                 curl -sS -m {PROBE_TIMEOUT_S} -o /dev/null -w '%{{http_code}}' \
                 -H 'Authorization: Bearer {ours}' https://{UPSTREAM_HOST}/mac; \
                 ip link set eth0 address 52:54:01:00:00:01"
        ),
    );
    assert!(!out.contains("200"), "spoofed MAC answered: {out}");
    let (_, out) = h.fetch(&h.one, "own-again", &ours);
    assert!(out.ends_with("200"), "{out}");
    let (_, out) = h.exec(&h.one, "root", "ping -6 -c 2 -W 2 ff02::1%eth0 2>&1");
    let others = out
        .lines()
        .filter(|line| line.contains("bytes from") && !line.contains("fe00:1:"))
        .count();
    assert_eq!(others, 0, "something answered over IPv6:\n{out}");
}

fn the_proxy_logs_every_flow_by_attachment_and_never_a_credential(h: &mut Host) {
    let log = h.ok(
        &Where::Shared,
        &["logs", PROXY, "--lines", "100000"],
        COMMAND_TIMEOUT,
    );
    let events: Vec<serde_json::Value> = log
        .lines()
        .filter_map(|line| {
            line.find('{')
                .and_then(|at| serde_json::from_str(&line[at..]).ok())
        })
        .collect();
    for id in [ID_ONE, ID_WIDGET] {
        assert!(
            events
                .iter()
                .any(|event| event["fields"]["message"] == "proxy flow"
                    && event["fields"]["attachment"] == id),
            "no flow of {id}"
        );
    }
    assert!(
        events
            .iter()
            .any(|event| event["fields"]["message"] == "proxy denied"
                && event["fields"]["attachment"] == ID_ONE),
        "no denial of {ID_ONE}"
    );
    assert!(
        events
            .iter()
            .any(|event| event["fields"]["message"] == "proxy body end"
                && event["fields"]["consumer"] == WIDGET),
        "no captured body of {WIDGET}"
    );
    for secret in [
        &h.token_a,
        &h.token_b,
        &h.sentinel(&h.one),
        &h.sentinel(&h.widget),
    ] {
        assert!(
            !log.contains(secret.as_str()),
            "the log holds a credential or sentinel"
        );
    }
}

fn flows_shows_the_host_every_flow_and_no_consumer_reaches_them(h: &mut Host) {
    let listed = h.ok(&Where::Shared, &["flows", "--json"], COMMAND_TIMEOUT);
    let flows: Vec<serde_json::Value> = serde_json::from_str(&listed).expect("flows as JSON");
    for consumer in [ONE, WIDGET] {
        assert!(
            flows.iter().any(|flow| flow["consumer"] == consumer
                && flow["status"] == 200
                && flow["request_headers"]
                    .to_string()
                    .contains("(credential api-token, held by the proxy)")),
            "no credentialed flow of {consumer}"
        );
    }
    assert!(
        flows.iter().any(|flow| flow["denied"].is_string()),
        "no refusal listed"
    );
    for token in [&h.token_a, &h.token_b] {
        assert!(
            !listed.contains(token.as_str()),
            "the flows hold a credential"
        );
    }
    // A consumer's own sentinel is replaced or refused, so none of its flows
    // holds it; another's, which it sent earlier, is shown as it was sent.
    for (consumer, dir) in [(ONE, &h.one), (WIDGET, &h.widget)] {
        let sentinel = h.sentinel(dir);
        assert!(
            flows
                .iter()
                .filter(|flow| flow["consumer"] == consumer)
                .all(|flow| !flow.to_string().contains(&sentinel)),
            "a flow of {consumer} holds its own sentinel"
        );
    }
    // The list names each flow, and the proxy holds its bodies: the upstream
    // echoes the request it got, its path among it.
    let swap = flows
        .iter()
        .find(|flow| {
            flow["url"]
                .as_str()
                .is_some_and(|url| url.ends_with("/swap"))
        })
        .expect("the flow that fetched /swap");
    let id = swap["id"].to_string();
    let lines = h.ok(&Where::Shared, &["flows"], COMMAND_TIMEOUT);
    assert!(
        lines.contains("/swap") && lines.contains("CONSUMER"),
        "{lines}"
    );
    let body = h.ok(&Where::Shared, &["flows", &id, "response"], COMMAND_TIMEOUT);
    assert!(
        body.contains("/swap"),
        "the response body of flow {id}: {body}"
    );
    // A consumer reaches the protocol neither through the proxy, by the
    // address it listens on, nor directly, at the proxy's address on the segment.
    let (_, through) = h.exec(
        &h.one,
        "pontoon",
        &format!(
            "curl -sS -m 10 -o /dev/null -w '%{{http_code}}' -x \"$HTTPS_PROXY\" \
             http://127.0.0.1:{FLOWS_GUEST_PORT}/"
        ),
    );
    assert_eq!(through.trim(), "502", "through the proxy: {through}");
    let (status, direct) = h.exec(
        &h.one,
        "pontoon",
        &format!(
            "curl -sS -m {PROBE_TIMEOUT_S} --noproxy '*' \
             http://{PROXY_ADDRESS}:{FLOWS_GUEST_PORT}/"
        ),
    );
    assert_ne!(status, 0, "directly: {direct}");
}

fn the_shared_project_refuses_to_stop_under_its_consumers(h: &mut Host) {
    let output = h.command(&Where::Shared, &["down"], COMMAND_TIMEOUT);
    let out = text(&output.stderr);
    assert!(!output.status.success(), "{out}");
    assert!(out.contains(ID_ONE) && out.contains(ID_WIDGET), "{out}");
    h.proxy_pid();
}

fn down_of_a_consumer_revokes_only_its_attachment(h: &mut Host) {
    let out = h.ok(&Where::Dir(h.one.clone()), &["down"], COMMAND_TIMEOUT);
    assert!(
        out.contains(&format!("attachment outbound to {SHARED}.http revoked")),
        "{out}"
    );
    assert_eq!(h.registry(), [format!("{ID_WIDGET}.json")]);
    let registered = h.in_proxy("ls /run/pontoon-proxy/attachments");
    assert_eq!(
        registered.split_whitespace().collect::<Vec<_>>(),
        ["10.254.0.3"]
    );
    assert_eq!(h.proxy_pid(), h.first_pid);
    let sentinel = h.sentinel(&h.widget);
    let (_, out) = h.fetch(&h.widget, "after-revoke", &sentinel);
    assert!(out.ends_with("200"), "{out}");
}

fn a_restarted_proxy_is_given_its_attachments_back(h: &mut Host) {
    let out = h.ok(&Where::Shared, &["restart", PROXY], UP_TIMEOUT);
    assert!(
        out.contains(&format!("attachment {ID_WIDGET} restored")),
        "{out}"
    );
    let sentinel = h.sentinel(&h.widget);
    let (_, out) = h.fetch(&h.widget, "after-restart", &sentinel);
    assert!(out.ends_with("200"), "{out}");
}

fn forced_down_cuts_consumers_off_their_next_up_restores_them(h: &mut Host) {
    let out = h.ok(&Where::Shared, &["down", "--force"], COMMAND_TIMEOUT);
    assert!(out.contains("cutting off attached consumers"), "{out}");
    let sentinel = h.sentinel(&h.widget);
    let (status, out) = h.fetch(&h.widget, "cut-off", &sentinel);
    assert_ne!(status, 0, "{out}");
    let out = h.ok(&Where::Dir(h.widget.clone()), &["up"], UP_TIMEOUT);
    assert!(
        out.contains(&format!("starting shared project {SHARED}")),
        "{out}"
    );
    assert!(out.contains("registered again"), "{out}");
    let (_, out) = h.fetch(&h.widget, "restored", &sentinel);
    assert!(out.ends_with("200"), "{out}");
}

/// The kernel projects that name none boot: this pontoon's, in the user's cache.
fn shared_kernel() -> std::path::PathBuf {
    let env: pontoon::environ::Environ = std::env::vars().collect();
    pontoon::kernel::default_kernel(&env).expect("a cache directory for the shared kernel")
}
