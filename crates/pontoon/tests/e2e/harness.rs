//! One example topology under `examples/`, built, brought up and driven only
//! through the pontoon CLI, then taken down.
//!
//! Each range runs as a project named for its directory behind a prefix no
//! host's own project carries ([`e2e_project`]), with its own runtime, state
//! and config directories and its own vsock CIDs, so it touches no other
//! pontoon project on the host, the user's own runs of the same example
//! included. Ranges run one at a time: the checks' time budgets assume an
//! otherwise idle host.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// The project name a test run gives `name`, an example or one of its
/// projects: never the name a host's own project of that example has, so
/// nothing that goes by project name can take one for the other.
macro_rules! e2e_project {
    ($name:literal) => {
        concat!("pe2e-", $name)
    };
}
pub(crate) use e2e_project;

/// The environment variable that opts a run into real VMs.
const OPT_IN: &str = "PONTOON_E2E";
/// Set, the examples' images and the kernel are used as they are found and
/// nothing is built: a host with no docker runs what another host built.
const PREBUILT: &str = "PONTOON_E2E_PREBUILT";
/// The directory holding `examples/` and `target/examples/`, when it is not
/// the checkout this test was built in.
const ROOT: &str = "PONTOON_E2E_ROOT";

/// Healthy-path budgets: the slack a ~1 s microVM boot gets. A step that
/// needs longer has found a problem.
pub const BUILD_TIMEOUT: Duration = Duration::from_mins(15);
pub const UP_TIMEOUT: Duration = Duration::from_mins(3);
pub const COMMAND_TIMEOUT: Duration = Duration::from_mins(1);

/// `pontoon exec` exits with this when it could not run the command at all.
const EXEC_FAILED_STATUS: i32 = 255;

/// Each VM must keep this much memory available after the checks' traffic,
/// the doctor's boot headroom; less and the next allocation can OOM the guest.
const MIN_AVAILABLE_KB: u64 = 15 * 1024;

/// Holds ranges to one at a time, however many test threads run.
pub static SERIAL: Mutex<()> = Mutex::new(());

pub fn repo_root() -> PathBuf {
    if let Some(root) = std::env::var_os(ROOT).filter(|root| !root.is_empty()) {
        return PathBuf::from(root);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crates/pontoon sits two below the repository root")
        .to_path_buf()
}

/// The pontoon under test: `PONTOON_BIN` (as `just integration` sets it to
/// the static release binary), else this package's own build.
pub fn pontoon_bin() -> PathBuf {
    std::env::var_os("PONTOON_BIN")
        .filter(|bin| !bin.is_empty())
        .map_or_else(
            || PathBuf::from(env!("CARGO_BIN_EXE_pontoon")),
            PathBuf::from,
        )
}

/// Why this host cannot run real VMs, if it cannot.
pub fn unavailable() -> Option<String> {
    if std::env::var_os(OPT_IN).is_none_or(|value| value.is_empty()) {
        return Some(format!(
            "real-VM test; set {OPT_IN}=1 (`just integration`) to run it"
        ));
    }
    if fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_err()
    {
        return Some("needs read-write access to /dev/kvm".to_owned());
    }
    if !Path::new("/dev/vhost-vsock").exists() {
        return Some("needs /dev/vhost-vsock".to_owned());
    }
    let qemu = format!("qemu-system-{}", std::env::consts::ARCH);
    if !Command::new(&qemu)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return Some(format!("needs {qemu}"));
    }
    if !prebuilt()
        && !Command::new("docker")
            .arg("info")
            .output()
            .is_ok_and(|out| out.status.success())
    {
        return Some("needs a docker daemon this user can reach".to_owned());
    }
    None
}

fn prebuilt() -> bool {
    std::env::var_os(PREBUILT).is_some_and(|value| !value.is_empty())
}

/// Run `cmd`, feeding it `input`, killing it once `timeout` passes.
///
/// # Panics
/// It cannot be started, or it outlives `timeout`.
pub fn run(cmd: &mut Command, input: Option<&str>, timeout: Duration) -> Output {
    let shown = format!("{cmd:?}");
    let mut child = cmd
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("cannot run {shown}: {error}"));
    if let Some(input) = input {
        let mut stdin = child.stdin.take().expect("stdin was piped");
        let input = input.to_owned();
        thread::spawn(move || stdin.write_all(input.as_bytes()));
    }
    let pid = child.id();
    let (done, finished) = mpsc::channel();
    thread::spawn(move || done.send(child.wait_with_output()));
    if let Ok(output) = finished.recv_timeout(timeout) {
        output.unwrap_or_else(|error| panic!("waiting on {shown}: {error}"))
    } else {
        // SAFETY: kill(2) on the pid of a child not yet reaped by its waiter.
        unsafe {
            libc::kill(libc::pid_t::try_from(pid).expect("pid fits"), libc::SIGKILL);
        }
        let output = finished.recv().expect("waiter reports").ok();
        let (stdout, stderr) = output.map_or_else(Default::default, |out| {
            (
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        });
        panic!(
            "{shown} still running after {}s\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
            timeout.as_secs()
        );
    }
}

/// Text a process printed on one stream.
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A fresh random hex token: what only this run can know.
pub fn token<const N: usize>() -> String {
    pontoon::random::hex::<N>().expect("random bytes")
}

pub struct Range {
    pub example: &'static str,
    pub dir: PathBuf,
    pub project: String,
    pub cfg: Value,
    pub run_dir: PathBuf,
    pub state_dir: PathBuf,
    pub up_output: String,
    home: tempfile::TempDir,
    cid_base: u32,
    failures: Vec<String>,
    _serial: MutexGuard<'static, ()>,
}

impl Range {
    /// Build and bring up `examples/<example>`, or say why this host cannot and return `None`.
    pub fn up(example: &'static str) -> Option<Self> {
        Self::up_with(example, &[])
    }

    /// [`Range::up`], with `env` in the environment of its `pontoon up`,
    /// which the network's switch then has too.
    pub fn up_with(example: &'static str, env: &[(&str, &str)]) -> Option<Self> {
        if let Some(reason) = unavailable() {
            println!("skipped {example}: {reason}");
            return None;
        }
        let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = repo_root().join("examples").join(example);
        let project = format!(
            "{}{}",
            e2e_project!(""),
            pontoon::project::normalize_name(example)
        );
        // Short: a socket path under it must fit in sun_path's 108 bytes.
        let home = tempfile::Builder::new()
            .prefix("pe2e")
            .tempdir_in("/tmp")
            .expect("temporary directory");
        for sub in ["run", "state", "config"] {
            fs::create_dir(home.path().join(sub)).expect("isolated XDG directory");
        }
        // Above any CID a host would hand out by default, and random so a
        // second range never meets this one's.
        let cid_base = 0x10_0000 + u32::from_str_radix(&token::<2>(), 16).expect("hex") * 64;
        let run_dir = home.path().join("run/pontoon").join(&project);
        let state_dir = home.path().join("state/pontoon").join(&project);
        let mut range = Self {
            example,
            dir,
            project,
            cfg: Value::Null,
            run_dir,
            state_dir,
            up_output: String::new(),
            home,
            cid_base,
            failures: Vec::new(),
            _serial: serial,
        };
        println!(
            "{example}: project {}, runtime {}, vsock CIDs from {cid_base}",
            range.project,
            range.home.path().display()
        );
        range.cfg = serde_json::from_str(&text(&range.pontoon(&["config"]).stdout))
            .expect("`pontoon config` prints JSON");
        // Examples share the kernel in the cache; build-kernel writes it where defaults.kernel points.
        let kernel = range.cfg["defaults"]["kernel"].as_str().map(PathBuf::from);
        if !prebuilt() {
            if kernel.is_none_or(|kernel| !kernel.exists()) {
                range.pontoon_with(&["build-kernel"], &[], BUILD_TIMEOUT);
            }
            range.pontoon_with(&["build"], &[], BUILD_TIMEOUT);
        }
        range.up_output = range.report_with(&["up"], env, UP_TIMEOUT);
        Some(range)
    }

    /// Run `check`, recording its failure and carrying on with the next, as
    /// separate test cases would; [`Range::finish`] fails the test on any.
    pub fn check(&mut self, name: &str, check: impl FnOnce(&mut Self)) {
        println!("{}: {name}", self.example);
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| check(self))) {
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
                .unwrap_or_default();
            self.failures.push(format!("{name}: {message}"));
        }
    }

    /// Fail the test with every check that failed.
    pub fn finish(self) {
        assert!(
            self.failures.is_empty(),
            "{} of {}'s checks failed:\n\n{}",
            self.failures.len(),
            self.example,
            self.failures.join("\n\n")
        );
    }

    /// pontoon on this range with `args`, not yet started.
    fn pontoon_command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(pontoon_bin());
        cmd.args(["-p", &self.project])
            .args(args)
            .current_dir(&self.dir)
            .env("XDG_RUNTIME_DIR", self.home.path().join("run"))
            .env("XDG_STATE_HOME", self.home.path().join("state"))
            // Never the developer's own config.yml or profile.
            .env("XDG_CONFIG_HOME", self.home.path().join("config"))
            .env("PONTOON_CID_BASE", self.cid_base.to_string())
            .env_remove("PONTOON_PROJECT_NAME")
            .env_remove("PONTOON_PROFILE");
        cmd
    }

    fn command(&self, args: &[&str], env: &[(&str, &str)], timeout: Duration) -> Output {
        let mut cmd = self.pontoon_command(args);
        cmd.envs(env.iter().copied());
        run(&mut cmd, None, timeout)
    }

    /// Start `pontoon shell ARGS` on a pseudo-terminal of its own.
    ///
    /// # Panics
    /// The pseudo-terminal cannot be opened, or pontoon cannot be started.
    pub fn shell(&self, args: &[&str]) -> Shell {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: both pointers are valid; a null name, termios and winsize are allowed.
        let opened = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0, "openpty: {}", io::Error::last_os_error());
        // SAFETY: openpty opened both and nothing else owns them.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        let mut cmd = self.pontoon_command(&[&["shell"], args].concat());
        let shown = format!("{cmd:?}");
        let child = cmd
            .env("TERM", "xterm-256color")
            .stdin(Stdio::from(slave))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("cannot run {shown}: {error}"));
        let pid = child.id();
        let (done, finished) = mpsc::channel();
        thread::spawn(move || done.send(child.wait_with_output()));
        Shell {
            shown,
            pid,
            keyboard: fs::File::from(master),
            finished,
        }
    }

    /// Run pontoon on this range, failing on a non-zero exit.
    pub fn pontoon(&self, args: &[&str]) -> Output {
        self.pontoon_with(args, &[], COMMAND_TIMEOUT)
    }

    /// [`Range::pontoon`], with `env` added to its environment as
    /// `VAR=value pontoon ...` would, and its own time budget.
    pub fn pontoon_with(&self, args: &[&str], env: &[(&str, &str)], timeout: Duration) -> Output {
        let output = self.command(args, env, timeout);
        assert!(
            output.status.success(),
            "`pontoon {}` exited {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            args.join(" "),
            output.status,
            text(&output.stdout),
            text(&output.stderr)
        );
        output
    }

    /// Everything a pontoon command printed, stdout then stderr: its status lines may go to either.
    pub fn report(&self, args: &[&str]) -> String {
        self.report_with(args, &[], COMMAND_TIMEOUT)
    }

    pub fn report_with(&self, args: &[&str], env: &[(&str, &str)], timeout: Duration) -> String {
        let output = self.pontoon_with(args, env, timeout);
        text(&output.stdout) + &text(&output.stderr)
    }

    /// Send `messages` to `pontoon mcp`, one per line, close its stdin, and return its replies by id.
    pub fn mcp(&self, messages: &[Value]) -> BTreeMap<u64, Value> {
        let input: String = messages
            .iter()
            .map(|message| message.to_string() + "\n")
            .collect();
        let mut cmd = Command::new(pontoon_bin());
        cmd.args(["-p", &self.project, "mcp"])
            .current_dir(&self.dir)
            .env("XDG_RUNTIME_DIR", self.home.path().join("run"))
            .env("XDG_STATE_HOME", self.home.path().join("state"))
            .env("XDG_CONFIG_HOME", self.home.path().join("config"))
            .env("PONTOON_CID_BASE", self.cid_base.to_string())
            .env_remove("PONTOON_PROJECT_NAME")
            .env_remove("PONTOON_PROFILE");
        let output = run(&mut cmd, Some(&input), Duration::from_mins(2));
        assert!(
            output.status.success(),
            "`pontoon mcp` exited {}\n--- stderr ---\n{}",
            output.status,
            text(&output.stderr)
        );
        // stdout carries protocol only: every line must be a JSON-RPC message.
        text(&output.stdout)
            .lines()
            .map(|line| {
                let reply: Value = serde_json::from_str(line).unwrap_or_else(|error| {
                    panic!("non-JSON line from `pontoon mcp` ({error}): {line}")
                });
                (reply["id"].as_u64().expect("reply has an id"), reply)
            })
            .collect()
    }

    /// Exit status and stdout of `command` in `vm` as `user`.
    fn exec_raw(&self, vm: &str, user: &str, command: &str, timeout: u64) -> (i32, String) {
        let budget = timeout.to_string();
        let output = self.command(
            &["exec", "--user", user, "--timeout", &budget, vm, command],
            &[],
            Duration::from_secs(timeout + 30),
        );
        let status = output.status.code().unwrap_or(-1);
        assert_ne!(
            status,
            EXEC_FAILED_STATUS,
            "`pontoon exec` could not run `{command}` on {vm} (as {user}):\n{}",
            text(&output.stderr)
        );
        (status, text(&output.stdout))
    }

    /// Output of `command` run as root in `vm`, which must exit 0.
    pub fn exec(&self, vm: &str, command: &str) -> String {
        self.exec_as(vm, "root", command)
    }

    /// Output of `command` run as `user` in `vm`, which must exit 0.
    pub fn exec_as(&self, vm: &str, user: &str, command: &str) -> String {
        self.exec_timed(vm, user, command, 10)
    }

    /// [`Range::exec_as`] with its own budget in seconds.
    pub fn exec_timed(&self, vm: &str, user: &str, command: &str, timeout: u64) -> String {
        let (status, out) = self.exec_raw(vm, user, command, timeout);
        assert_eq!(
            status, 0,
            "`{command}` on {vm} (as {user}) exited {status}:\n{out}"
        );
        out.trim_end_matches('\n').to_owned()
    }

    /// Exit status of `command` as root in `vm`, and its stdout.
    pub fn exec_status(&self, vm: &str, command: &str) -> (i32, String) {
        self.exec_raw(vm, "root", command, 10)
    }

    /// Exit status and merged output of a command expected to fail some of the time.
    pub fn rc(&self, vm: &str, command: &str, timeout: u64) -> (i32, String) {
        let out = self.exec_timed(vm, "root", &format!("{command} 2>&1; echo rc=$?"), timeout);
        let (body, rc) = out.rsplit_once("rc=").expect("rc= trailer");
        (rc.trim().parse().expect("exit status"), body.to_owned())
    }

    pub fn vms(&self) -> Vec<String> {
        self.cfg["services"]
            .as_object()
            .expect("services")
            .keys()
            .cloned()
            .collect()
    }

    /// The networks `vm` attaches to, in declaration order.
    pub fn networks_of(&self, vm: &str) -> Vec<String> {
        self.cfg["services"][vm]["networks"]
            .as_object()
            .map_or_default(|nets| nets.keys().cloned().collect())
    }

    /// The address the topology gives `vm` on `network`.
    pub fn ip(&self, vm: &str, network: &str) -> Ipv4Addr {
        self.cfg["services"][vm]["networks"][network]["ipv4_address"]
            .as_str()
            .unwrap_or_else(|| panic!("{vm} has no address on {network}"))
            .parse()
            .expect("IPv4 address")
    }

    pub fn subnet(&self, network: &str) -> String {
        self.cfg["networks"][network]["subnet"]
            .as_str()
            .expect("subnet")
            .to_owned()
    }

    /// The ADDR/PREFIX the topology assigns `vm` on `network`.
    pub fn address(&self, vm: &str, network: &str) -> String {
        let subnet = self.subnet(network);
        let prefix = subnet.split_once('/').expect("CIDR").1;
        format!("{}/{prefix}", self.ip(vm, network))
    }

    /// The `.254` of `network`'s subnet: the host's address on a host network.
    pub fn host_ip(&self, network: &str) -> Ipv4Addr {
        let subnet = self.subnet(network);
        let base: Ipv4Addr = subnet
            .split_once('/')
            .expect("CIDR")
            .0
            .parse()
            .expect("IPv4");
        Ipv4Addr::from(u32::from(base) + 254)
    }

    /// Guest interface name: pontoon attaches networks as eth0, eth1, ... in declaration order.
    pub fn iface(&self, vm: &str, network: &str) -> String {
        format!("eth{}", self.net_index(vm, network))
    }

    fn net_index(&self, vm: &str, network: &str) -> usize {
        self.networks_of(vm)
            .iter()
            .position(|net| net == network)
            .unwrap_or_else(|| panic!("{vm} is not on {network}"))
    }

    /// The MAC pontoon gives `vm`'s `index`th interface.
    pub fn mac(&self, vm: &str, index: usize) -> String {
        let vms = self.vms();
        let id = pontoon::network::vm_id(vms.iter().map(String::as_str), vm)
            .unwrap_or_else(|| panic!("no service {vm}"));
        pontoon::network::mac(id, index)
    }

    /// The IPv4 ADDR/PREFIXes `vm` holds on `iface`.
    pub fn ipv4_addrs(&self, vm: &str, iface: &str) -> Vec<String> {
        let out = self.exec(vm, &format!("ip -4 -o addr show dev {iface}"));
        let words: Vec<&str> = out.split_whitespace().collect();
        words
            .windows(2)
            .filter(|pair| pair[0] == "inet")
            .map(|pair| pair[1].to_owned())
            .collect()
    }

    /// The pid in `vm`'s pidfile, which must be its running QEMU.
    pub fn pid(&self, vm: &str) -> i32 {
        let pidfile = self.run_dir.join(vm).join("pid");
        let pid: i32 = fs::read_to_string(&pidfile)
            .unwrap_or_else(|error| panic!("{}: {error}", pidfile.display()))
            .trim()
            .parse()
            .expect("pid");
        let argv = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let name = format!("guest=pontoon.{}.{vm}", self.project);
        assert!(
            argv.split(|byte| *byte == 0)
                .any(|arg| arg == name.as_bytes()),
            "{vm} has no running QEMU named in {}",
            pidfile.display()
        );
        pid
    }

    /// Where `pontoon build` writes this topology's initrds.
    pub fn build_dir(&self) -> PathBuf {
        let configured = self.cfg["build"]["directory"]
            .as_str()
            .unwrap_or("vm/build");
        self.dir.join(configured)
    }

    pub fn capture(&self, vm: &str, network: &str) -> PathBuf {
        self.state_dir.join(vm).join(format!("{network}.pcap"))
    }

    pub fn vm_log(&self, vm: &str) -> PathBuf {
        self.state_dir.join(vm).join("console.log")
    }

    /// The first word `pontoon ps` reports for `vm`.
    pub fn ps_status(&self, vm: &str) -> String {
        let out = self.report(&["ps"]);
        let tag = format!("[{vm}]");
        out.lines()
            .filter_map(|line| line.trim_start().strip_prefix(&tag))
            .find_map(|rest| rest.split_whitespace().next().map(str::to_owned))
            .unwrap_or_else(|| panic!("`pontoon ps` does not list {vm}:\n{out}"))
    }

    /// `pontoon ps` lists each of `vms` running.
    pub fn assert_running(&self, vms: &[&str]) {
        let ps = self.report(&["ps"]);
        for vm in vms {
            assert!(ps.contains(&format!("[{vm}] running")), "{ps}");
        }
    }

    /// `pontoon ps` reports each network carried as the topology implies: a
    /// link by its socket pair, a network of one or two VMs without egress by
    /// the VMs' own sockets, any other by a running switch. Each VM interface
    /// on a socket network is a socket in that VM's runtime directory, or on
    /// an egress network in the network's ports directory.
    pub fn assert_wiring(&mut self) {
        let ps = self.report(&["ps"]);
        for (net, cfg) in self.cfg["networks"].as_object().expect("networks") {
            let members: Vec<String> = self
                .vms()
                .into_iter()
                .filter(|vm| self.networks_of(vm).contains(net))
                .collect();
            let line = ps
                .lines()
                .map(str::trim)
                .find_map(|line| line.strip_prefix(&format!("[{net}] ")))
                .unwrap_or_else(|| panic!("`pontoon ps` does not list network {net}:\n{ps}"));
            if cfg["link"].as_bool() == Some(true) {
                assert_eq!(line, "link (socket)", "{net}");
                continue;
            }
            if cfg["egress"].as_bool() == Some(true) || members.len() > 2 {
                // `switch pid=N`, and on an egress network ` gateway: built in` after it.
                let pid: i32 = line
                    .strip_prefix("switch pid=")
                    .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
                    .unwrap_or_else(|| {
                        panic!("{net}: expected a running switch, ps says {line:?}")
                    });
                if cfg["egress"].as_bool() == Some(true) {
                    let expected = " gateway: built in";
                    assert!(
                        line.contains(expected),
                        "{net}: expected{expected:?}, ps says {line:?}"
                    );
                }
                let argv = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                assert!(
                    argv.split(|byte| *byte == 0).any(|arg| arg == b"__switch"),
                    "{net}'s switch pid {pid} is not a pontoon switch"
                );
            } else {
                assert_eq!(line, "direct (sockets)", "{net}");
            }
            for vm in &members {
                // An egress network's are in a directory of their own,
                // which its switch is confined to.
                let socket = if cfg["egress"].as_bool() == Some(true) {
                    self.run_dir.join(format!(".net/{net}.ports/{vm}.sock"))
                } else {
                    self.run_dir
                        .join(vm)
                        .join(format!("net{}.sock", self.net_index(vm, net)))
                };
                assert!(
                    socket.exists(),
                    "{vm} has no socket {} on {net}",
                    socket.display()
                );
            }
        }
    }

    /// Run the VM's configured healthcheck until it passes, within the budget
    /// the config implies: `start_period`, then `retries` attempts of up to
    /// `timeout` each, `interval` apart.
    pub fn wait_healthy(&self, vm: &str) {
        let hc = &self.cfg["services"][vm]["healthcheck"];
        let secs = |key: &str| {
            hc[key]
                .as_f64()
                .unwrap_or_else(|| panic!("{vm} healthcheck {key}"))
        };
        let budget = secs("start_period") + secs("retries") * (secs("interval") + secs("timeout"));
        let test = hc["test"].as_str().expect("healthcheck test");
        let start = Instant::now();
        let mut last = String::new();
        // REASON: a healthcheck timeout is a small positive number of seconds.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let timeout = secs("timeout").ceil() as u64;
        while start.elapsed().as_secs_f64() < budget {
            let (status, out) = self.exec_raw(vm, "root", test, timeout);
            if status == 0 {
                return;
            }
            last = format!("exit {status}\n{out}");
            thread::sleep(Duration::from_secs_f64(secs("interval")));
        }
        panic!("{vm} healthcheck `{test}` not passing after {budget:.0}s; last:\n{last}");
    }

    /// `pontoon doctor` passes each of `vms` at its configured memory.
    pub fn assert_doctor_passes(&self, vms: &[&str]) {
        let out = self.report(&["doctor"]);
        for vm in vms {
            let memory = self.cfg["services"][*vm]["memory"]
                .as_str()
                .expect("memory");
            assert!(out.contains(&format!("[ok] {vm}: {memory} ram")), "{out}");
        }
    }

    /// Each of `vms` keeps the doctor's boot headroom available.
    pub fn assert_headroom(&self, vms: &[&str]) {
        for vm in vms {
            let meminfo = self.exec(vm, "cat /proc/meminfo");
            let available: u64 = meminfo
                .lines()
                .find_map(|line| line.strip_prefix("MemAvailable:"))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|kb| kb.parse().ok())
                .unwrap_or_else(|| panic!("{vm}: no MemAvailable in\n{meminfo}"));
            assert!(
                available >= MIN_AVAILABLE_KB,
                "{vm}: {available} kB available, under {MIN_AVAILABLE_KB} kB:\n{meminfo}"
            );
        }
    }

    /// Packets the one rule in `table`/`chain` on `vm` that `matches` has matched, by netfilter's counter.
    pub fn iptables_packets(
        &self,
        vm: &str,
        table: &str,
        chain: &str,
        matches: impl Fn(&Rule) -> bool,
    ) -> u64 {
        let out = self.exec(vm, &format!("iptables -t {table} -L {chain} -v -n -x"));
        let hits: Vec<u64> = out
            .lines()
            .filter_map(Rule::parse)
            .filter(|rule| matches(rule))
            .map(|rule| rule.packets)
            .collect();
        assert_eq!(
            hits.len(),
            1,
            "expected one matching {chain} rule on {vm}:\n{out}"
        );
        hits[0]
    }

    fn save_logs(&self) -> PathBuf {
        let dest = repo_root()
            .join("target/examples")
            .join(self.example)
            .join("check-logs");
        let _ = fs::remove_dir_all(&dest);
        fs::create_dir_all(&dest).expect("log directory");
        for vm in self.vms() {
            for name in ["console.log", "qemu.log"] {
                let src = self.state_dir.join(&vm).join(name);
                if src.exists() {
                    let _ = fs::copy(&src, dest.join(format!("{vm}-{name}")));
                }
            }
        }
        // The switches' logs, and each one's previous run's.
        for entry in fs::read_dir(self.state_dir.join(".net"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = entry.file_name();
            let _ = fs::copy(
                entry.path(),
                dest.join(format!("switch-{}", name.to_string_lossy())),
            );
        }
        dest
    }
}

/// A running `pontoon shell` on a pseudo-terminal the test types on.
pub struct Shell {
    shown: String,
    pid: u32,
    keyboard: fs::File,
    finished: mpsc::Receiver<io::Result<Output>>,
}

impl Shell {
    /// Type `keys` at the shell's terminal.
    ///
    /// # Panics
    /// The terminal does not take them.
    pub fn type_in(&mut self, keys: &str) {
        self.keyboard
            .write_all(keys.as_bytes())
            .unwrap_or_else(|error| panic!("typing at {}: {error}", self.shown));
    }

    /// Wait for pontoon to exit, and return its status and what it printed on stdout.
    ///
    /// # Panics
    /// It outlives [`COMMAND_TIMEOUT`], or a signal ended it.
    pub fn finish(self) -> (i32, String) {
        let Ok(output) = self.finished.recv_timeout(COMMAND_TIMEOUT) else {
            // SAFETY: kill(2) on the pid of a child not yet reaped by its waiter.
            unsafe {
                libc::kill(
                    libc::pid_t::try_from(self.pid).expect("pid fits"),
                    libc::SIGKILL,
                );
            }
            panic!(
                "{} still running after {}s",
                self.shown,
                COMMAND_TIMEOUT.as_secs()
            );
        };
        let output = output.unwrap_or_else(|error| panic!("waiting on {}: {error}", self.shown));
        let status = output.status.code().unwrap_or_else(|| {
            panic!(
                "{} ended {}: {}",
                self.shown,
                output.status,
                text(&output.stderr)
            )
        });
        (status, text(&output.stdout))
    }
}

impl Drop for Range {
    fn drop(&mut self) {
        if self.cfg.is_null() {
            return;
        }
        let logs = self.save_logs();
        let down = self.command(&["down"], &[], COMMAND_TIMEOUT);
        if !down.status.success() {
            eprintln!(
                "{}: `pontoon down` failed:\n{}",
                self.example,
                text(&down.stderr)
            );
        }
        println!("{}: VM logs kept in {}", self.example, logs.display());
    }
}

/// One rule of `iptables -L -v -n -x`: its counter and columns.
#[derive(Debug)]
pub struct Rule {
    pub packets: u64,
    pub target: String,
    pub prot: String,
    pub inbound: String,
    pub outbound: String,
    pub source: String,
    pub destination: String,
    /// Everything after the destination: matches, ports, NAT targets.
    pub extra: String,
}

impl Rule {
    fn parse(line: &str) -> Option<Self> {
        let words: Vec<&str> = line.split_whitespace().collect();
        let packets = words.first()?.parse().ok()?;
        words.get(1)?.parse::<u64>().ok()?;
        // pkts bytes target prot opt in out source destination [extra...]
        if words.len() < 9 {
            return None;
        }
        Some(Self {
            packets,
            target: words[2].to_owned(),
            prot: words[3].to_owned(),
            inbound: words[5].to_owned(),
            outbound: words[6].to_owned(),
            source: words[7].to_owned(),
            destination: words[8].to_owned(),
            extra: words[9..].join(" "),
        })
    }
}

/// A TCP server on every host address, answering HTTP with a token, until dropped.
pub struct HostListener {
    pub port: u16,
    pub token: String,
    /// (host address the connection reached, peer address) of each connection taken.
    pub accepted: Arc<Mutex<Vec<(Ipv4Addr, Ipv4Addr)>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl HostListener {
    pub fn start() -> Self {
        let token = token::<16>();
        let listener = TcpListener::bind("0.0.0.0:0").expect("host listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("address").port();
        let accepted = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (accepted, stop, token) = (Arc::clone(&accepted), Arc::clone(&stop), token.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut conn, peer)) => {
                            let local = conn.local_addr().expect("local address");
                            if let (SocketAddr::V4(local), SocketAddr::V4(peer)) = (local, peer) {
                                accepted
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .push((*local.ip(), *peer.ip()));
                            }
                            let _ = write!(
                                conn,
                                "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{token}",
                                token.len()
                            );
                        }
                        Err(_) => thread::sleep(Duration::from_millis(50)),
                    }
                }
            })
        };
        Self {
            port,
            token,
            accepted,
            stop,
            thread: Some(thread),
        }
    }

    pub fn accepted(&self) -> Vec<(Ipv4Addr, Ipv4Addr)> {
        self.accepted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for HostListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Seconds since the epoch at which host process `pid` started, from /proc (clock-tick resolution).
pub fn process_started_at(pid: i32) -> f64 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).expect("process stat");
    // The command name in field 2 may hold spaces; the fields after it do not.
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .expect("stat comm")
        .1
        .split_whitespace()
        .collect();
    let start_ticks: f64 = fields[19].parse().expect("starttime");
    // SAFETY: sysconf reads a constant.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    booted_at() + start_ticks / f64::from(i32::try_from(ticks).expect("clock ticks per second"))
}

/// Seconds since the epoch at which the host booted. /proc/stat's `btime` drops the
/// fraction, which would date a process up to a second before it started.
fn booted_at() -> f64 {
    let mut uptime = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `uptime` is a timespec the call may write to.
    let status = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut uptime) };
    assert_eq!(status, 0, "CLOCK_BOOTTIME: {}", io::Error::last_os_error());
    let uptime = Duration::new(
        u64::try_from(uptime.tv_sec).expect("uptime seconds"),
        u32::try_from(uptime.tv_nsec).expect("uptime nanoseconds"),
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock past the epoch");
    now.checked_sub(uptime)
        .expect("a boot past the epoch")
        .as_secs_f64()
}

/// Seconds since the epoch of a UTC civil time.
pub fn epoch(year: i32, month: i32, day: i32, hms: (i32, i32, f64)) -> f64 {
    // Howard Hinnant's days_from_civil.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    f64::from(days) * 86_400.0 + f64::from(hms.0 * 3_600 + hms.1 * 60) + hms.2
}

/// `HH:MM:SS.fff` as (hours, minutes, seconds).
pub fn parse_hms(text: &str) -> Option<(i32, i32, f64)> {
    let mut parts = text.split(':');
    let hours = parts.next()?.parse().ok()?;
    let minutes = parts.next()?.parse().ok()?;
    let seconds = parts.next()?.parse().ok()?;
    parts.next().is_none().then_some((hours, minutes, seconds))
}

#[test]
fn epoch_matches_known_instants() {
    assert!((epoch(1970, 1, 1, (0, 0, 0.0))).abs() < f64::EPSILON);
    assert!((epoch(2026, 10, 15, (12, 34, 56.5)) - 1_792_067_696.5).abs() < 1e-6);
    assert!((epoch(2024, 2, 29, (0, 0, 0.0)) - 1_709_164_800.0).abs() < 1e-6);
}
