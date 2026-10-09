//! `pontoon build` and `pontoon build-kernel` with a fake `docker` on PATH and the real find, cpio and gzip.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Records each run's arguments; exports what the real build would from the context it is given.
const FAKE_DOCKER: &str = r#"#!/bin/sh
echo "$*" >> "$FAKE_DOCKER_DIR/log"
[ -n "$FAKE_DOCKER_FAIL" ] && exit 1
for arg; do
  case $arg in type=local,dest=*) dest=${arg#type=local,dest=} ;; esac
  ctx=$arg
done
mkdir -p "$dest"
if [ -f "$ctx/Cargo.toml" ]; then
  (cd "$ctx" && find . -type f -exec stat -c '%a %n' {} + | sort) > "$FAKE_DOCKER_DIR/agent-context"
  printf agent > "$dest/pontoon-agent"
elif grep -q tinyconfig "$ctx/Dockerfile"; then
  printf 'new kernel' > "$dest/vmlinuz"
  echo CONFIG_NF_CONNTRACK=y > "$dest/kernel.config"
else
  cp -r "$ctx/." "$dest/"
  chmod 700 "$dest"
fi
"#;

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new(compose: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("fakebin");
        fs::create_dir(&bin).unwrap();
        write_exec(&bin.join("docker"), FAKE_DOCKER);
        fs::create_dir(dir.path().join("docker")).unwrap();
        let project = dir.path().join("proj");
        fs::create_dir(&project).unwrap();
        fs::write(project.join("pontoon.yml"), compose).unwrap();
        Self { dir }
    }

    fn project(&self) -> PathBuf {
        self.dir.path().join("proj")
    }

    fn file(&self, rel: &str, text: &str) {
        let path = self.project().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn pontoon(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let path = format!(
            "{}:{}",
            self.dir.path().join("fakebin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        Command::new(env!("CARGO_BIN_EXE_pontoon"))
            .args(["-p", "demo"])
            .args(args)
            .current_dir(self.dir.path())
            .env("PATH", path)
            .env("FAKE_DOCKER_DIR", self.dir.path().join("docker"))
            .env_remove("FAKE_DOCKER_FAIL")
            .env_remove("WALLHACK_BINARY")
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .envs(env.iter().copied())
            .output()
            .unwrap()
    }

    fn build(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let compose = self.project().join("pontoon.yml");
        let mut all = vec!["-f", compose.to_str().unwrap()];
        all.extend_from_slice(args);
        self.pontoon(&all, env)
    }

    fn docker_log(&self) -> String {
        fs::read_to_string(self.dir.path().join("docker/log")).unwrap_or_default()
    }

    fn build_dir(&self) -> PathBuf {
        self.project().join("vm/build")
    }
}

fn write_exec(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// `cpio -itv` of a gzip initrd: one line per entry.
fn initrd_listing(initrd: &Path) -> String {
    let output = Command::new("sh")
        .arg("-c")
        .arg("gzip -dc \"$1\" | cpio -itv --quiet")
        .arg("sh")
        .arg(initrd)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    String::from_utf8(output.stdout).unwrap()
}

const ONE_VM: &str = "\
build:
  env:
    TOOL_BINARY: ../tool
networks:
  net: {subnet: 10.10.0.0/24}
services:
  vm:
    layers: [ssh-hardened, app]
    networks: {net: {ipv4_address: 10.10.0.10}}
";

const APP_LAYER: &str = "\
packages: [zsh, curl]
run: [echo built]
configs: [etc/app.conf]
binary: ${TOOL_BINARY} -> /usr/local/bin/tool
start: |
  tool &
";

fn one_vm() -> Fixture {
    let fixture = Fixture::new(ONE_VM);
    fixture.file("layers/app/layer.yml", APP_LAYER);
    fixture.file("layers/app/etc/app.conf", "setting=1\n");
    write_exec(&fixture.dir.path().join("tool"), "#!/bin/sh\n");
    fixture
}

#[test]
fn build_packs_every_layer_into_a_root_owned_initrd() {
    let fixture = one_vm();
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(output.stdout.is_empty(), "status goes to stderr");
    assert!(stderr(&output).contains("build: [vm] layers ssh-hardened, app"));

    let dockerfile = fs::read_to_string(fixture.build_dir().join("ctx-vm/Dockerfile")).unwrap();
    assert_eq!(
        dockerfile,
        "FROM alpine:3.21
RUN mkdir -p /mnt/share /svc && adduser -D pontoon
RUN --mount=type=cache,target=/var/cache/apk,sharing=locked \\
        apk add --cache-dir=/var/cache/apk \\
        curl \\
        openssh \\
        zsh
RUN echo built
COPY configs/app/etc/app.conf /etc/app.conf
COPY configs/ssh-hardened/etc/ssh/sshd_config /etc/ssh/sshd_config
COPY --chmod=755 services/app/start.sh /svc/app/start.sh
COPY --chmod=755 services/ssh-hardened/start.sh /svc/ssh-hardened/start.sh
COPY --chmod=755 init /init
COPY --chmod=755 pontoon-agent /sbin/pontoon-agent
COPY --chmod=755 binaries/app/tool /usr/local/bin/tool
"
    );
    let listing = initrd_listing(&fixture.build_dir().join("initrd-vm.gz"));
    for entry in [
        "init",
        "pontoon-agent",
        "binaries/app/tool",
        "configs/ssh-hardened/etc/ssh/sshd_config",
    ] {
        let line = listing
            .lines()
            .find(|line| line.ends_with(&format!(" {entry}")))
            .unwrap_or_else(|| panic!("{entry} not in the initrd:\n{listing}"));
        assert!(line.contains(" root "), "{line}");
    }
    let rootfs = fixture.build_dir().join("rootfs-vm");
    assert_eq!(
        fs::metadata(&rootfs).unwrap().permissions().mode() & 0o777,
        0o755
    );
    let start =
        fs::read_to_string(fixture.build_dir().join("ctx-vm/services/app/start.sh")).unwrap();
    assert_eq!(start, "#!/bin/sh\ntool &\n");
}

#[test]
fn the_agent_builds_once_from_its_embedded_source_with_stable_modes() {
    let fixture = Fixture::new(
        "networks:\n  net: {subnet: 10.10.0.0/24}\nservices:\n  a:\n    layers: [base]\n    networks: {net: {ipv4_address: 10.10.0.10}}\n  b:\n    layers: [base]\n    networks: {net: {ipv4_address: 10.10.0.11}}\n",
    );
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let log = fixture.docker_log();
    assert_eq!(
        log.lines().filter(|line| line.contains("-q")).count(),
        1,
        "{log}"
    );
    assert_eq!(log.lines().count(), 3, "{log}");
    let context = fs::read_to_string(fixture.dir.path().join("docker/agent-context")).unwrap();
    for line in [
        "644 ./Cargo.lock",
        "644 ./Cargo.toml",
        "644 ./Dockerfile",
        "644 ./src/main.rs",
    ] {
        assert!(
            context.lines().any(|got| got == line),
            "{line} missing:\n{context}"
        );
    }
    assert_eq!(
        fs::read(fixture.build_dir().join("pontoon-agent")).unwrap(),
        b"agent"
    );
    assert!(
        fs::read_dir(fixture.build_dir())
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.')),
        "no work directory is left behind"
    );
}

#[test]
fn naming_vms_builds_only_those() {
    let fixture = Fixture::new(
        "networks:\n  net: {subnet: 10.10.0.0/24}\nservices:\n  a:\n    layers: [base]\n    networks: {net: {ipv4_address: 10.10.0.10}}\n  b:\n    layers: [base]\n    networks: {net: {ipv4_address: 10.10.0.11}}\n",
    );
    let output = fixture.build(&["build", "b"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(fixture.build_dir().join("initrd-b.gz").exists());
    assert!(!fixture.build_dir().join("initrd-a.gz").exists());
    let output = fixture.build(&["build", "c"], &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("unknown VM 'c'"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn binary_resolves_against_the_compose_directory_and_the_shell_overrides_build_env() {
    let fixture = one_vm();
    let shell_tool = fixture.project().join("bin/other");
    fs::create_dir_all(shell_tool.parent().unwrap()).unwrap();
    write_exec(&shell_tool, "#!/bin/sh\necho other\n");
    let output = fixture.build(&["build"], &[("TOOL_BINARY", "bin/other")]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        fixture
            .build_dir()
            .join("ctx-vm/binaries/app/other")
            .is_file()
    );
}

#[test]
fn layer_problems_are_reported_before_docker_runs() {
    let cases: [(&str, &str); 5] = [
        (
            "binary: ${NOPE} -> /bin/x\n",
            "${NOPE} is not set; set it in the shell or under build.env",
        ),
        ("binary: ./missing -> /bin/x\n", "proj/missing not found"),
        (
            "binary: ./tool\n",
            "binary must be `HOST_PATH -> /GUEST/PATH`",
        ),
        ("packges: [curl]\n", "unknown key 'packges'"),
        (
            "configs: [../escape]\n",
            "must be a relative path inside the layer directory",
        ),
    ];
    for (layer, want) in cases {
        let fixture = one_vm();
        fixture.file("layers/app/layer.yml", layer);
        let output = fixture.build(&["build"], &[]);
        assert_eq!(output.status.code(), Some(1), "{layer}");
        assert!(
            stderr(&output).contains(want),
            "{layer}: {}",
            stderr(&output)
        );
        assert_eq!(fixture.docker_log(), "", "{layer}");
    }
    let fixture = one_vm();
    fixture.file(
        "pontoon.yml",
        &ONE_VM.replace("[ssh-hardened, app]", "[nosuch]"),
    );
    let output = fixture.build(&["build"], &[]);
    assert!(
        stderr(&output).contains("layer 'nosuch': no directory"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_failed_pack_leaves_no_initrd() {
    let fixture = one_vm();
    write_exec(
        &fixture.dir.path().join("fakebin/gzip"),
        "#!/bin/sh\ncat >/dev/null\nexit 3\n",
    );
    let output = fixture.build(&["build"], &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("gzip failed"),
        "{}",
        stderr(&output)
    );
    assert!(!fixture.build_dir().join("initrd-vm.gz").exists());
    assert!(fs::read_dir(fixture.build_dir()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with('.')
    }));
}

#[test]
fn project_init_replaces_the_stdlib_init() {
    let fixture = one_vm();
    fixture.file("init.sh", "#!/bin/sh\necho project\n");
    assert!(fixture.build(&["build"], &[]).status.success());
    let init = fixture.build_dir().join("ctx-vm/init");
    assert_eq!(
        fs::read_to_string(&init).unwrap(),
        "#!/bin/sh\necho project\n"
    );
    fixture.file("vm/init.sh", "#!/bin/sh\necho vm\n");
    assert!(fixture.build(&["build"], &[]).status.success());
    assert_eq!(fs::read_to_string(&init).unwrap(), "#!/bin/sh\necho vm\n");
}

const KERNEL_ONLY: &str = "defaults:\n  kernel: ../shared/vmlinuz\nnetworks:\n  net: {subnet: 10.10.0.0/24}\nservices:\n  vm:\n    layers: [base]\n    networks: {net: {ipv4_address: 10.10.0.10}}\n";

#[test]
fn build_kernel_writes_where_defaults_kernel_points_and_keeps_it() {
    let fixture = Fixture::new(KERNEL_ONLY);
    let shared = fixture.dir.path().join("shared");
    let output = fixture.build(&["build-kernel"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fs::read(shared.join("vmlinuz")).unwrap(), b"new kernel");
    assert_eq!(
        fs::read_to_string(shared.join("vmlinuz.config")).unwrap(),
        "CONFIG_NF_CONNTRACK=y\n"
    );
    let mut names: Vec<String> = fs::read_dir(&shared)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["vmlinuz", "vmlinuz.config"]);

    fs::write(shared.join("vmlinuz"), "old kernel").unwrap();
    let output = fixture.build(&["build-kernel"], &[]);
    assert!(stderr(&output).contains("--no-cache"));
    assert_eq!(fs::read(shared.join("vmlinuz")).unwrap(), b"old kernel");
    assert_eq!(fixture.docker_log().lines().count(), 1);

    let output = fixture.build(
        &["build-kernel", "--no-cache"],
        &[("FAKE_DOCKER_FAIL", "1")],
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read(shared.join("vmlinuz")).unwrap(), b"old kernel");
    assert_eq!(fs::read_dir(&shared).unwrap().count(), 2);

    let output = fixture.build(&["build-kernel", "--no-cache"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fs::read(shared.join("vmlinuz")).unwrap(), b"new kernel");
}

#[test]
fn build_kernel_without_defaults_kernel_writes_beside_pontoon_yml() {
    let fixture =
        Fixture::new(&KERNEL_ONLY.replace("defaults:\n  kernel: ../shared/vmlinuz\n", ""));
    let output = fixture.build(&["build-kernel"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        fs::read(fixture.build_dir().join("vmlinuz")).unwrap(),
        b"new kernel"
    );
}

#[test]
fn build_options_are_checked() {
    let fixture = Fixture::new(KERNEL_ONLY);
    assert_eq!(
        fixture.build(&["build", "--no-cache"], &[]).status.code(),
        Some(2)
    );
    assert_eq!(
        fixture.build(&["build-kernel", "vm"], &[]).status.code(),
        Some(2)
    );
    assert_eq!(fixture.docker_log(), "");
}
