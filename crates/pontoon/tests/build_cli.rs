//! `pontoon build` and `pontoon build-kernel` with a fake `docker` on PATH and the real tar, cpio and gzip.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Records each run's arguments; exports what the real build would from the context it is given.
///
/// An image exports as a PAX tar of its context, owned by root but for
/// /home/pontoon (1000:1000), with a hard link, a symlink, a hard link to
/// the symlink and a long name.
const FAKE_DOCKER: &str = r#"#!/bin/sh
if [ "$1 $2 $3" = "buildx imagetools inspect" ]; then
  eval "image=\${$#}"
  echo "$image" >> "$FAKE_DOCKER_DIR/resolved"
  echo "{\"mediaType\": \"application/vnd.oci.image.index.v1+json\", \"digest\": \"${FAKE_DIGEST:-sha256:abababababababababababababababababababababababababababababababab}\"}"
  exit
fi
echo "$*" >> "$FAKE_DOCKER_DIR/log"
[ -n "$FAKE_DOCKER_FAIL" ] && exit 1
for arg; do
  case $arg in
    type=local,dest=*) dest=${arg#type=local,dest=} ;;
    type=tar,dest=*) tar=${arg#type=tar,dest=} ;;
  esac
  ctx=$arg
done
if [ -n "$tar" ]; then
  image=$(mktemp -d)
  cp -r "$ctx/." "$image/"
  mkdir -p "$image/home/pontoon" "$image/$LONG_DIR"
  echo long > "$image/$LONG_DIR/file"
  ln "$image/init" "$image/init-link"
  ln -s /init "$image/init-symlink"
  ln -P "$image/init-symlink" "$image/init-symlink-link"
  chmod 2755 "$image/home/pontoon"
  set -- --format=pax --numeric-owner -f "$tar" -C "$image"
  tar "$@" --owner=0 --group=0 --exclude=./home/pontoon -c .
  tar "$@" --owner=1000 --group=1000 -r ./home/pontoon
  rm -rf "$image"
  exit
fi
mkdir -p "$dest"
if grep -qs '^name = "pontoon-proxy"' "$ctx/Cargo.toml"; then
  printf proxy > "$dest/pontoon-proxy"
elif [ -f "$ctx/Cargo.toml" ]; then
  (cd "$ctx" && find . -type f -exec stat -c '%a %n' {} + | sort) > "$FAKE_DOCKER_DIR/agent-context"
  printf agent > "$dest/pontoon-agent"
elif grep -q tinyconfig "$ctx/Dockerfile"; then
  printf 'new kernel' > "$dest/vmlinuz"
  echo CONFIG_NF_CONNTRACK=y > "$dest/kernel.config"
fi
"#;

/// A directory path past ustar's 100-byte name field.
const LONG_DIR: &str = "deep/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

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

    fn command(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
        let path = format!(
            "{}:{}",
            self.dir.path().join("fakebin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut command = Command::new(env!("CARGO_BIN_EXE_pontoon"));
        command
            .args(["-p", "demo"])
            .args(args)
            .current_dir(self.dir.path())
            .env("PATH", path)
            .env("FAKE_DOCKER_DIR", self.dir.path().join("docker"))
            .env("LONG_DIR", LONG_DIR)
            .env_remove("FAKE_DOCKER_FAIL")
            .env_remove("WALLHACK_BINARY")
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .env("XDG_CACHE_HOME", self.dir.path().join("cache"))
            .envs(env.iter().copied());
        command
    }

    fn pontoon(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        self.command(args, env).output().unwrap()
    }

    /// The VMs of `vms` whose initrd `up` would build first.
    fn unbuilt(&self, vms: &[&str]) -> Vec<String> {
        let mut env = pontoon::environ::Environ::default();
        env.set(
            "XDG_CACHE_HOME",
            self.dir.path().join("cache").display().to_string(),
        );
        let compose = pontoon::compose::Compose::load(
            &self.project().join("pontoon.yml"),
            &env,
            &mut Vec::new(),
        )
        .unwrap();
        let vms: Vec<String> = vms.iter().map(|&vm| vm.to_owned()).collect();
        pontoon::initrd::unbuilt(&compose, &vms, &env).unwrap()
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

/// The digest the fake docker resolves every base image to.
const DIGEST: &str = "sha256:abababababababababababababababababababababababababababababababab";

/// `dockerfile` with the refresh time its package step records as `N`.
fn timeless(dockerfile: &str) -> String {
    let mut out = String::new();
    let mut rest = dockerfile;
    while let Some(at) = rest.find("echo ") {
        out.push_str(&rest[..at + 5]);
        rest = &rest[at + 5..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && rest[digits..].starts_with(" > /etc/pontoon-refreshed") {
            out.push('N');
            rest = &rest[digits..];
        }
    }
    out.push_str(rest);
    out
}

fn write_exec(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// `cpio -itv` of a gzip initrd, owners as numbers: one line per entry.
fn initrd_listing(initrd: &Path) -> String {
    let output = Command::new("sh")
        .arg("-c")
        .arg("gzip -dc \"$1\" | cpio -itv --quiet --numeric-uid-gid")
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
fn build_packs_every_layer_into_an_initrd() {
    let fixture = one_vm();
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(output.stdout.is_empty(), "status goes to stderr");
    assert!(stderr(&output).contains("build: [vm] layers ssh-hardened, app"));

    let dockerfile = fs::read_to_string(fixture.build_dir().join("ctx-vm/Dockerfile")).unwrap();
    assert_eq!(
        timeless(&dockerfile),
        format!(
            "FROM alpine:3.21@{DIGEST}
RUN mkdir -p /mnt/share /svc && adduser -D pontoon
RUN --mount=type=cache,target=/var/cache/apk,sharing=locked \\
        ln -s /var/cache/apk /etc/apk/cache && \\
        apk -U upgrade && \\
        apk add \\
        curl \\
        openssh \\
        zsh && \\
        rm /etc/apk/cache && \\
        echo N > /etc/pontoon-refreshed
RUN echo built
COPY configs/app/etc/app.conf /etc/app.conf
COPY configs/ssh-hardened/etc/ssh/sshd_config /etc/ssh/sshd_config
COPY --chmod=755 services/app/start.sh /svc/app/start.sh
COPY --chmod=755 services/ssh-hardened/start.sh /svc/ssh-hardened/start.sh
COPY --chmod=755 init /init
COPY --chmod=755 pontoon-agent /sbin/pontoon-agent
COPY --chmod=755 binaries/app/tool /usr/local/bin/tool
"
        )
    );
    let initrd = fixture.build_dir().join("initrd-vm.gz");
    // Whole pages, so QEMU's PVH boot cannot load it over the ACPI tables.
    assert_eq!(fs::metadata(&initrd).unwrap().len() % 4096, 0);
    let listing = initrd_listing(&initrd);
    for entry in [
        "init",
        "pontoon-agent",
        "binaries/app/tool",
        "configs/ssh-hardened/etc/ssh/sshd_config",
    ] {
        let line = entry_line(&listing, entry);
        assert!(line.contains(" 0        0 "), "{line}");
    }
    let start =
        fs::read_to_string(fixture.build_dir().join("ctx-vm/services/app/start.sh")).unwrap();
    assert_eq!(start, "#!/bin/sh\ntool &\n");
}

fn entry_line<'a>(listing: &'a str, entry: &str) -> &'a str {
    listing
        .lines()
        .find(|line| line.ends_with(&format!(" {entry}")))
        .unwrap_or_else(|| panic!("{entry} not in the initrd:\n{listing}"))
}

#[test]
fn the_initrd_keeps_the_images_owners_modes_and_links() {
    let fixture = one_vm();
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let initrd = fixture.build_dir().join("initrd-vm.gz");
    let listing = initrd_listing(&initrd);
    let root = listing.lines().next().unwrap();
    assert!(
        root.starts_with("drwxr-xr-x ")
            && root.ends_with(" 0        0               0 Jan  1  1970 ."),
        "the root is first, 0755 and root's: {root}"
    );
    let home = entry_line(&listing, "home/pontoon");
    assert!(
        home.starts_with("drwxr-sr-x ") && home.contains(" 1000     1000 "),
        "{home}"
    );
    assert!(entry_line(&listing, "home").contains(" 0        0 "));
    assert!(entry_line(&listing, "init-symlink -> /init").starts_with("lrwxrwxrwx"));
    // The kernel links regular files only, so a hard link to a symlink is a symlink like it.
    assert!(entry_line(&listing, "init-symlink-link -> /init").starts_with("lrwxrwxrwx"));

    let unpacked = tempfile::tempdir().unwrap();
    let output = Command::new("sh")
        .arg("-c")
        .arg("gzip -dc \"$1\" | cpio -id --quiet --no-preserve-owner")
        .arg("sh")
        .arg(&initrd)
        .current_dir(unpacked.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let init = fs::read(fixture.build_dir().join("ctx-vm/init")).unwrap();
    for name in ["init", "init-link"] {
        let path = unpacked.path().join(name);
        assert_eq!(fs::read(&path).unwrap(), init, "{name}");
        assert_eq!(
            std::os::unix::fs::MetadataExt::nlink(&fs::metadata(&path).unwrap()),
            2
        );
    }
    assert_eq!(
        fs::read_to_string(unpacked.path().join(LONG_DIR).join("file")).unwrap(),
        "long\n"
    );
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
fn build_kernel_without_defaults_kernel_fills_the_shared_cache_for_its_definition() {
    let fixture =
        Fixture::new(&KERNEL_ONLY.replace("defaults:\n  kernel: ../shared/vmlinuz\n", ""));
    let output = fixture.build(&["build-kernel"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let cached = fixture
        .dir
        .path()
        .join("cache/pontoon/kernel")
        .join(pontoon::kernel::definition_key());
    assert_eq!(fs::read(cached.join("vmlinuz")).unwrap(), b"new kernel");
    assert!(cached.join("vmlinuz.config").exists());
    assert!(
        !fixture.build_dir().join("vmlinuz").exists(),
        "no kernel in the project's folder"
    );
}

#[test]
fn building_the_shared_kernel_keeps_one_older_definition_and_removes_the_rest() {
    let fixture =
        Fixture::new(&KERNEL_ONLY.replace("defaults:\n  kernel: ../shared/vmlinuz\n", ""));
    let cache = fixture.dir.path().join("cache/pontoon/kernel");
    for (key, age) in [
        ("0000000000000001", 300),
        ("0000000000000002", 100),
        ("0000000000000003", 200),
    ] {
        fs::create_dir_all(cache.join(key)).unwrap();
        let file = cache.join(key).join("vmlinuz");
        fs::write(&file, key).unwrap();
        let built = std::time::SystemTime::now() - std::time::Duration::from_secs(age);
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(built)
            .unwrap();
    }
    let output = fixture.build(&["build-kernel"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let mut left: Vec<String> = fs::read_dir(&cache)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    let mut expected = vec![
        "0000000000000002".to_owned(),
        pontoon::kernel::definition_key(),
    ];
    expected.sort();
    assert_eq!(
        left, expected,
        "the current and the most recently built other"
    );

    // A definition another pontoon is building a kernel for is left to it.
    let building = cache.join("0000000000000004");
    fs::create_dir_all(building.join(".build-kernel-0123456789ab")).unwrap();
    let lock = fs::File::create(building.join("build.lock")).unwrap();
    // SAFETY: flock on a descriptor this test owns.
    assert_eq!(
        unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&lock), libc::LOCK_EX) },
        0
    );
    let output = fixture.build(&["build-kernel", "--no-cache"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(building.join(".build-kernel-0123456789ab").is_dir());
    drop(lock);

    // A kernel named in defaults.kernel prunes nothing.
    let named = Fixture::new(KERNEL_ONLY);
    let other = named
        .dir
        .path()
        .join("cache/pontoon/kernel/0000000000000009");
    fs::create_dir_all(&other).unwrap();
    let output = named.build(&["build-kernel"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(other.exists());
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

#[test]
fn a_service_with_boot_windows_gets_tmux() {
    let fixture = Fixture::new(&format!("{ONE_VM}    boot: [claude]\n"));
    fixture.file("layers/app/layer.yml", APP_LAYER);
    fixture.file("layers/app/etc/app.conf", "setting=1\n");
    write_exec(&fixture.dir.path().join("tool"), "#!/bin/sh\n");
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let dockerfile = fs::read_to_string(fixture.build_dir().join("ctx-vm/Dockerfile")).unwrap();
    assert!(
        dockerfile.contains("        tmux \\\n") || dockerfile.contains("        tmux\n"),
        "{dockerfile}"
    );
}

/// Build `compose` with the app layer `layer`: the output, and `vm`'s Dockerfile if one was written.
fn built_from(compose: &str, layer: &str) -> (Output, Option<String>) {
    let fixture = Fixture::new(compose);
    fixture.file("layers/app/layer.yml", layer);
    let output = fixture.build(&["build"], &[]);
    let dockerfile = fs::read_to_string(fixture.build_dir().join("ctx-vm/Dockerfile")).ok();
    (output, dockerfile)
}

const APP_VM: &str = "\
services:
  vm:
    layers: [app]
";

#[test]
fn a_vm_builds_on_the_alpine_its_layer_service_or_defaults_name() {
    let cases = [
        (APP_VM.to_owned(), "packages: [curl]\n", "FROM alpine:3.21@"),
        (
            format!("defaults: {{alpine: 3.20}}\n{APP_VM}"),
            "packages: [curl]\n",
            "FROM alpine:3.20@",
        ),
        (
            format!("defaults: {{alpine: 3.20}}\n{APP_VM}    alpine: 3.10\n"),
            "packages: [curl]\n",
            "FROM alpine:3.10@",
        ),
        (
            format!("defaults: {{alpine: 3.20}}\n{APP_VM}"),
            "alpine: 3.15\npackages: [curl]\n",
            "FROM alpine:3.15@",
        ),
        (
            format!("{APP_VM}    alpine: \"3.15\"\n"),
            "alpine: 3.15\n",
            "FROM alpine:3.15@",
        ),
    ];
    for (compose, layer, want) in cases {
        let (output, dockerfile) = built_from(&compose, layer);
        assert!(
            output.status.success(),
            "{compose}{layer}: {}",
            stderr(&output)
        );
        let dockerfile = dockerfile.unwrap();
        assert!(
            dockerfile.starts_with(want),
            "{compose}{layer}: {dockerfile}"
        );
    }
}

/// Every Alpine fetches current indexes and upgrades the base's packages
/// before adding its own, the old apk that installs only from fetched
/// indexes among them; with nothing named, it still upgrades. apk finds
/// its cache through the /etc/apk/cache link, as Alpine 3.1's apk, which
/// has no --cache-dir, does too.
#[test]
fn an_alpine_upgrades_from_fresh_indexes_before_it_adds() {
    let (output, dockerfile) = built_from(APP_VM, "alpine: 3.1\npackages: [curl]\n");
    assert!(output.status.success(), "{}", stderr(&output));
    let dockerfile = timeless(&dockerfile.unwrap());
    assert!(
        dockerfile.contains(
            "RUN --mount=type=cache,target=/var/cache/apk,sharing=locked \\\n        \
             ln -s /var/cache/apk /etc/apk/cache && \\\n        \
             apk -U upgrade && \\\n        \
             apk add \\\n        curl && \\\n        \
             rm /etc/apk/cache && \\\n        \
             echo N > /etc/pontoon-refreshed\n"
        ),
        "{dockerfile}"
    );
    assert!(!dockerfile.contains("--cache-dir"), "{dockerfile}");
    let (_, dockerfile) = built_from(APP_VM, "{}\n");
    let dockerfile = dockerfile.unwrap();
    assert!(dockerfile.contains("apk -U upgrade"), "{dockerfile}");
    assert!(!dockerfile.contains("apk add"), "{dockerfile}");
}

#[test]
fn a_vm_builds_on_the_debian_its_layer_service_or_defaults_name() {
    let cases = [
        (
            format!("defaults: {{debian: trixie}}\n{APP_VM}"),
            "packages: [curl]\n",
        ),
        (
            format!("defaults: {{alpine: 3.20}}\n{APP_VM}    debian: trixie\n"),
            "packages: [curl]\n",
        ),
        (
            format!("defaults: {{alpine: 3.20}}\n{APP_VM}"),
            "debian: trixie\npackages: [curl]\n",
        ),
    ];
    for (compose, layer) in cases {
        let (output, dockerfile) = built_from(&compose, layer);
        assert!(
            output.status.success(),
            "{compose}{layer}: {}",
            stderr(&output)
        );
        assert!(
            timeless(&dockerfile.unwrap()).starts_with(&format!(
                "FROM debian:trixie-slim@{DIGEST}
RUN mkdir -p /mnt/share /svc && useradd -m -u 1000 -U -s /bin/sh pontoon
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \\
        --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \\
        rm -f /etc/apt/apt.conf.d/docker-clean && apt-get update && \\
        DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y --no-install-recommends && \\
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
        curl && \\
        echo N > /etc/pontoon-refreshed
"
            )),
            "{compose}{layer}"
        );
    }
    // A release YAML reads as a number is the text written. With no
    // packages named the base is upgraded and nothing installed: the stdlib
    // init runs on the image's own userland, and no busybox comes with it.
    let (output, dockerfile) = built_from(&format!("{APP_VM}    debian: 13\n"), "{}\n");
    assert!(output.status.success(), "{}", stderr(&output));
    let dockerfile = dockerfile.unwrap();
    assert!(
        dockerfile.starts_with(&format!("FROM debian:13-slim@{DIGEST}\n")),
        "{dockerfile}"
    );
    assert!(dockerfile.contains("apt-get dist-upgrade"), "{dockerfile}");
    assert!(!dockerfile.contains("apt-get install"), "{dockerfile}");
    assert!(!dockerfile.contains("busybox"), "{dockerfile}");
}

#[test]
fn a_vm_is_built_on_one_base() {
    let fixture = Fixture::new("services:\n  vm:\n    layers: [app, deb]\n");
    fixture.file("layers/app/layer.yml", "alpine: 3.21\n");
    fixture.file("layers/deb/layer.yml", "debian: trixie\n");
    let output = fixture.build(&["build"], &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains(
            "vm: layer deb builds on Debian trixie, but layer app on Alpine 3.21; a VM is built \
             on one base, so they need separate VMs"
        ),
        "{}",
        stderr(&output)
    );
    assert_eq!(fixture.docker_log(), "");

    let cases = [
        (
            format!("{APP_VM}    alpine: 3.21\n"),
            "debian: trixie\n",
            "vm: alpine is 3.21, but its layer app builds on Debian trixie",
        ),
        (
            format!("{APP_VM}    alpine: 3.21\n    debian: trixie\n"),
            "{}\n",
            "vm: alpine and debian both name a base; a VM is built on one",
        ),
        (
            "defaults: {alpine: 3.21, debian: trixie}\nservices:\n  vm: {layers: [app]}\n"
                .to_owned(),
            "{}\n",
            "defaults.alpine and debian both name a base",
        ),
        (
            APP_VM.to_owned(),
            "alpine: 3.21\ndebian: trixie\n",
            "alpine and debian both name a base; a layer builds on one",
        ),
        (
            format!("{APP_VM}    debian: \"trixie AS x\"\n"),
            "{}\n",
            "must be a Debian release such as trixie or 13, got 'trixie AS x'",
        ),
    ];
    for (compose, layer, want) in cases {
        let (output, _) = built_from(&compose, layer);
        assert_eq!(output.status.code(), Some(1), "{compose}{layer}");
        assert!(
            stderr(&output).contains(want),
            "{compose}{layer}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn alpine_releases_that_disagree_or_cannot_be_one_are_refused() {
    let fixture = Fixture::new("services:\n  vm:\n    layers: [app, old]\n");
    fixture.file("layers/app/layer.yml", "alpine: 3.21\n");
    fixture.file("layers/old/layer.yml", "alpine: 3.1\n");
    let output = fixture.build(&["build"], &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains(
            "vm: layer old builds on Alpine 3.1, but layer app on Alpine 3.21; a VM is built on \
             one base, so they need separate VMs"
        ),
        "{}",
        stderr(&output)
    );
    assert_eq!(fixture.docker_log(), "");

    let cases = [
        (
            format!("{APP_VM}    alpine: 3.20\n"),
            "alpine: 3.1\n",
            "vm: alpine is 3.20, but its layer app builds on Alpine 3.1",
        ),
        (
            format!("{APP_VM}    alpine: \"3.21 AS x\"\n"),
            "packages: [curl]\n",
            "must be an Alpine release such as 3.21 or edge, got '3.21 AS x'",
        ),
        (
            "defaults: {alpine: [3]}\nservices:\n  vm: {layers: [app]}\n".to_owned(),
            "packages: [curl]\n",
            "defaults.alpine must be an Alpine release",
        ),
        (
            APP_VM.to_owned(),
            "alpine: \"3.21\\nRUN x\"\n",
            "must be an Alpine release such as 3.21 or edge",
        ),
    ];
    for (compose, layer, want) in cases {
        let (output, _) = built_from(&compose, layer);
        assert_eq!(output.status.code(), Some(1), "{compose}{layer}");
        assert!(
            stderr(&output).contains(want),
            "{compose}{layer}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn a_layers_run_commands_read_its_sources_which_the_image_does_not_get() {
    let fixture = Fixture::new(APP_VM);
    fixture.file(
        "layers/app/layer.yml",
        "sources: [src/main.go, go.mod]\nrun: [cd /layer && go build -o /usr/local/bin/app ./src]\n",
    );
    fixture.file("layers/app/src/main.go", "package main\n");
    fixture.file("layers/app/go.mod", "module app\n");
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let ctx = fixture.build_dir().join("ctx-vm");
    let dockerfile = fs::read_to_string(ctx.join("Dockerfile")).unwrap();
    assert!(
        dockerfile.contains(
            "RUN --mount=type=bind,source=sources/app,target=/layer,rw \
             cd /layer && go build -o /usr/local/bin/app ./src\n"
        ),
        "{dockerfile}"
    );
    assert!(!dockerfile.contains("COPY sources/"), "{dockerfile}");
    assert_eq!(
        fs::read_to_string(ctx.join("sources/app/src/main.go")).unwrap(),
        "package main\n"
    );

    for (layer, want) in [
        (
            "sources: [go.mod]\n",
            "sources are read only by run commands",
        ),
        (
            "sources: [/etc/passwd]\nrun: [true]\n",
            "must be a relative path",
        ),
        (
            "sources: [nope.go]\nrun: [true]\n",
            "vm: layer app: source ",
        ),
    ] {
        let (output, _) = built_from(APP_VM, layer);
        assert_eq!(output.status.code(), Some(1), "{layer}");
        assert!(
            stderr(&output).contains(want),
            "{layer}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn an_initrd_is_out_of_date_once_its_context_changes() {
    let fixture = one_vm();
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let unbuilt = || fixture.unbuilt(&["vm"]);
    assert_eq!(unbuilt(), Vec::<String>::new());

    fixture.file("layers/app/etc/app.conf", "setting=2\n");
    assert_eq!(unbuilt(), ["vm"]);
    fixture.file("layers/app/etc/app.conf", "setting=1\n");
    assert_eq!(unbuilt(), Vec::<String>::new());

    // A config's mode is the image's file's, so a change of it alone counts.
    let conf = fixture.project().join("layers/app/etc/app.conf");
    fs::set_permissions(&conf, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(unbuilt(), ["vm"]);
    fs::set_permissions(&conf, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(unbuilt(), Vec::<String>::new());

    // Its context gone, an initrd is taken as current.
    fs::remove_dir_all(fixture.build_dir().join("ctx-vm")).unwrap();
    fixture.file("layers/app/etc/app.conf", "setting=3\n");
    assert_eq!(unbuilt(), Vec::<String>::new());
}

/// A build pins each base image to the digest it resolves and reuses the
/// pin; `--refresh` resolves it again with a new time, which changes the
/// package step, and each VM's record says what it was built from.
#[test]
fn build_pins_base_images_and_refresh_moves_the_pin() {
    let fixture = one_vm();
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let lock = fixture.build_dir().join("bases.lock.json");
    let pinned: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&lock).unwrap()).unwrap();
    assert_eq!(pinned["alpine:3.21"]["digest"], DIGEST);
    let refreshed = pinned["alpine:3.21"]["refreshed"].as_u64().unwrap();
    let record: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(fixture.build_dir().join("image-vm.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(record["base"], "alpine:3.21");
    assert_eq!(record["digest"], DIGEST);
    let dockerfile = || fs::read_to_string(fixture.build_dir().join("ctx-vm/Dockerfile")).unwrap();
    let first = dockerfile();

    // A plain build asks the registry nothing and writes the same context.
    fs::remove_file(fixture.dir.path().join("docker/resolved")).unwrap();
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!fixture.dir.path().join("docker/resolved").exists());
    assert_eq!(dockerfile(), first);

    std::thread::sleep(std::time::Duration::from_millis(1100));
    let newer = "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    let output = fixture.build(&["build", "--refresh"], &[("FAKE_DIGEST", newer)]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("build: alpine:3.21 is cdcdcdcdcdcd"),
        "{}",
        stderr(&output)
    );
    let pinned: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&lock).unwrap()).unwrap();
    assert_eq!(pinned["alpine:3.21"]["digest"], newer);
    assert!(pinned["alpine:3.21"]["refreshed"].as_u64().unwrap() > refreshed);
    let after = dockerfile();
    assert!(
        after.starts_with(&format!("FROM alpine:3.21@{newer}\n")),
        "{after}"
    );
    assert_eq!(timeless(&after).replace(newer, DIGEST), timeless(&first));
    assert_ne!(
        after.replace(newer, DIGEST),
        first,
        "the package step's time moved"
    );
}

/// A base whose digest cannot be resolved builds unpinned with a warning,
/// but a refresh that cannot resolve fails.
#[test]
fn an_unresolvable_base_builds_unpinned_but_fails_a_refresh() {
    let fixture = one_vm();
    let output = fixture.build(&["build"], &[("FAKE_DIGEST", "none")]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("building from the unpinned alpine:3.21"),
        "{}",
        stderr(&output)
    );
    let dockerfile = fs::read_to_string(fixture.build_dir().join("ctx-vm/Dockerfile")).unwrap();
    assert!(dockerfile.starts_with("FROM alpine:3.21\n"), "{dockerfile}");
    assert!(!dockerfile.contains("pontoon-refreshed"), "{dockerfile}");
    let output = fixture.build(&["build", "--refresh"], &[("FAKE_DIGEST", "none")]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("cannot resolve alpine:3.21"),
        "{}",
        stderr(&output)
    );
}

/// A build that fails after its context is written leaves the VM out of
/// date, so the next `up` builds it rather than boot the initrd of the
/// layers as they were.
#[test]
fn a_failed_build_leaves_its_initrd_out_of_date() {
    let fixture = one_vm();
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let initrd = fs::read(fixture.build_dir().join("initrd-vm.gz")).unwrap();

    fixture.file("layers/app/etc/app.conf", "setting=2\n");
    write_exec(
        &fixture.dir.path().join("fakebin/gzip"),
        "#!/bin/sh\ncat >/dev/null\nexit 3\n",
    );
    let output = fixture.build(&["build"], &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        fs::read(fixture.build_dir().join("initrd-vm.gz")).unwrap(),
        initrd
    );
    assert_eq!(fixture.unbuilt(&["vm"]), ["vm"]);

    fs::remove_file(fixture.dir.path().join("fakebin/gzip")).unwrap();
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fixture.unbuilt(&["vm"]), Vec::<String>::new());
    assert_eq!(
        fs::read_to_string(fixture.build_dir().join("ctx-vm/configs/app/etc/app.conf")).unwrap(),
        "setting=2\n"
    );
}

/// A build cut short after the initrd is in place but before its context
/// is leaves the VM out of date: the context being built is still there.
#[test]
fn an_initrd_whose_build_never_finished_is_out_of_date() {
    let fixture = one_vm();
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    fs::create_dir(fixture.build_dir().join("ctx-vm.building")).unwrap();
    assert_eq!(fixture.unbuilt(&["vm"]), ["vm"]);
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!fixture.build_dir().join("ctx-vm.building").exists());
    assert_eq!(fixture.unbuilt(&["vm"]), Vec::<String>::new());
}

/// A second build of a project waits for the first, saying so, rather than
/// write the same contexts and initrds at once.
#[test]
fn a_build_waits_for_another_of_the_same_project() {
    use std::io::BufRead as _;
    use std::os::fd::AsRawFd as _;

    let fixture = one_vm();
    fs::create_dir_all(fixture.build_dir()).unwrap();
    let lock = fs::File::create(fixture.build_dir().join("build.lock")).unwrap();
    // SAFETY: flock on a descriptor this test owns.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);

    let compose = fixture.project().join("pontoon.yml");
    let mut child = fixture
        .command(&["-f", compose.to_str().unwrap(), "build"], &[])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = std::io::BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    said.read_line(&mut line).unwrap();
    assert!(
        line.starts_with("build: another pontoon is building in "),
        "{line}"
    );
    assert_eq!(fixture.docker_log(), "");

    drop(lock);
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut said, &mut rest).unwrap();
    assert!(child.wait().unwrap().success(), "{rest}");
    assert!(fixture.build_dir().join("initrd-vm.gz").is_file());
}

/// An initrd holds the guest agent, and the proxy when a layer names it,
/// built from the sources this pontoon embeds: one whose context records
/// other sources, as an earlier pontoon's does, is out of date.
#[test]
fn an_initrd_is_out_of_date_once_pontoons_own_sources_change() {
    let fixture = Fixture::new(
        "\
services:
  plain: {layers: [base]}
  proxied: {layers: [base, http-proxy]}
",
    );
    let output = fixture.build(&["build"], &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let agent = pontoon::assets::digest(pontoon::assets::AGENT_CONTEXT);
    let proxy = pontoon::assets::digest(pontoon::assets::PROXY_CONTEXT);
    let recorded = |vm: &str| {
        fs::read_to_string(
            fixture
                .build_dir()
                .join(format!("ctx-{vm}/embedded-sources")),
        )
    };
    assert_eq!(
        recorded("plain").unwrap(),
        format!("pontoon-agent {agent}\n")
    );
    assert_eq!(
        recorded("proxied").unwrap(),
        format!("pontoon-agent {agent}\npontoon-proxy {proxy}\n")
    );
    assert_eq!(fixture.unbuilt(&["plain", "proxied"]), Vec::<String>::new());

    fs::write(
        fixture.build_dir().join("ctx-plain/embedded-sources"),
        "pontoon-agent 0123456789abcdef\n",
    )
    .unwrap();
    assert_eq!(fixture.unbuilt(&["plain", "proxied"]), ["plain"]);
}
