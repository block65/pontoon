//! `pontoon cp`: what crosses the 9p share, and that the host never follows what the guest leaves there.

#[path = "support/fake_agent.rs"]
mod fake_agent;

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fake_agent::{FakeAgent, exit, frame};
use pontoon::agent_proto::{EXIT_CODE, STDERR};
use pontoon::cp::{Transfer, copy};
use pontoon::guest::{Guest, Timeouts};
use pontoon::share;

struct Vm {
    _dir: tempfile::TempDir,
    guest: Guest,
    sent: Arc<Mutex<Vec<String>>>,
    _agent: FakeAgent,
}

/// The staged entry a guest command names.
fn staged_in(share: &Path, command: &str) -> PathBuf {
    let at = command.find("/mnt/share/.pontoon-cp-").unwrap() + "/mnt/share/".len();
    let name = &command[at..at + ".pontoon-cp-".len() + 16];
    assert!(
        name["pontoon-cp-".len() + 1..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    );
    share.join(name)
}

/// A VM whose guest side runs `act(staged path, command)` and exits `status` with `stderr`.
fn vm(act: impl Fn(&Path, &str) + Send + 'static, status: i32, stderr: &'static [u8]) -> Vm {
    let dir = tempfile::Builder::new()
        .prefix("cp-")
        .tempdir_in("/tmp")
        .unwrap();
    let guest = Guest {
        name: "vm".to_owned(),
        dir: dir.path().to_path_buf(),
    };
    fs::create_dir(guest.share_dir()).unwrap();
    let share = guest.share_dir();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let agent = {
        let sent = Arc::clone(&sent);
        FakeAgent::start(
            &guest.agent_sock(),
            Box::new(move |conn, request, _| {
                let command = String::from_utf8(request.command.clone()).unwrap();
                assert_eq!(request.user, b"root");
                act(&staged_in(&share, &command), &command);
                sent.lock().unwrap().push(command);
                let mut reply = frame(STDERR, stderr);
                reply.extend(exit(EXIT_CODE, status, b""));
                conn.write_all(&reply).unwrap();
            }),
        )
    };
    Vm {
        _dir: dir,
        guest,
        sent,
        _agent: agent,
    }
}

impl Vm {
    fn copy(&self, transfer: &Transfer) -> anyhow::Result<()> {
        let timeouts = Timeouts {
            hello: Duration::from_secs(1),
            ..Timeouts::default()
        };
        copy(&self.guest, transfer, None, &timeouts)
    }

    fn sent(&self) -> Vec<String> {
        self.sent.lock().unwrap().clone()
    }

    fn share_is_empty(&self) -> bool {
        fs::read_dir(self.guest.share_dir())
            .unwrap()
            .next()
            .is_none()
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn cp_to_a_vm_stages_the_file_and_copies_it_with_its_mode() {
    let host = tempfile::tempdir().unwrap();
    let src = host.path().join("app.conf");
    fs::write(&src, "conf").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o750)).unwrap();
    let seen = Arc::new(Mutex::new(None));
    let vm = vm(
        {
            let seen = Arc::clone(&seen);
            move |staged, _| {
                *seen.lock().unwrap() = Some((fs::read_to_string(staged).unwrap(), mode(staged)));
            }
        },
        0,
        b"",
    );

    vm.copy(&Transfer::Into {
        src: src.clone(),
        dest: b"/etc/my app.conf".to_vec(),
    })
    .unwrap();

    let (data, staged_mode) = seen.lock().unwrap().clone().unwrap();
    assert_eq!(data, "conf");
    assert_eq!(staged_mode & 0o700, 0o700);
    let [command] = vm.sent().try_into().unwrap();
    assert!(command.starts_with("d='/etc/my app.conf'; "), "{command}");
    assert!(command.contains("d=\"$d\"/app.conf;"), "{command}");
    assert!(
        command.contains("; cp -- /mnt/share/.pontoon-cp-"),
        "{command}"
    );
    assert!(command.ends_with("chmod -- 750 \"$d\""), "{command}");
    assert!(vm.share_is_empty());
}

#[test]
fn staging_into_the_share_replaces_a_link_the_guest_planted_rather_than_writing_through_it() {
    let host = tempfile::tempdir().unwrap();
    let secret = host.path().join("secret");
    fs::write(&secret, "host secret").unwrap();
    let src = host.path().join("src");
    fs::write(&src, "data").unwrap();
    let share = host.path().join("share");
    fs::create_dir(&share).unwrap();
    let staged = share.join(".pontoon-cp-0000000000000000");
    symlink(&secret, &staged).unwrap();

    share::copy_into(&src, &staged, None).unwrap();

    assert!(!staged.is_symlink());
    assert_eq!(fs::read_to_string(&staged).unwrap(), "data");
    assert_eq!(fs::read_to_string(&secret).unwrap(), "host secret");
}

#[test]
fn cp_to_a_vm_refuses_a_source_that_is_not_a_regular_file() {
    let host = tempfile::tempdir().unwrap();
    let vm = vm(|_, _| panic!("guest reached"), 0, b"");
    let error = vm
        .copy(&Transfer::Into {
            src: host.path().to_path_buf(),
            dest: b"/tmp/".to_vec(),
        })
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("not a regular file"),
        "{error:#}"
    );
    assert_eq!(vm.sent(), Vec::<String>::new());
    assert!(vm.share_is_empty());
}

#[test]
fn cp_from_a_vm_writes_into_a_host_directory_with_the_guest_mode() {
    let vm = vm(
        |staged, _| {
            fs::write(staged, "guest data").unwrap();
            fs::set_permissions(staged, fs::Permissions::from_mode(0o640)).unwrap();
        },
        0,
        b"",
    );
    let host = tempfile::tempdir().unwrap();

    vm.copy(&Transfer::OutOf {
        src: b"/etc/hosts".to_vec(),
        dest: host.path().to_path_buf(),
    })
    .unwrap();

    let [command] = vm.sent().try_into().unwrap();
    assert!(
        command.starts_with("cp -- /etc/hosts /mnt/share/.pontoon-cp-"),
        "{command}"
    );
    let out = host.path().join("hosts");
    assert_eq!(fs::read_to_string(&out).unwrap(), "guest data");
    assert_eq!(mode(&out), 0o640);
    assert!(vm.share_is_empty());
}

#[test]
fn cp_from_a_vm_refuses_a_link_the_guest_left_in_the_share() {
    let host = tempfile::tempdir().unwrap();
    let secret = host.path().join("secret");
    fs::write(&secret, "host secret").unwrap();
    let target = secret.clone();
    let vm = vm(move |staged, _| symlink(&target, staged).unwrap(), 0, b"");
    let dest = host.path().join("dest");

    let error = vm
        .copy(&Transfer::OutOf {
            src: b"/etc/hosts".to_vec(),
            dest: dest.clone(),
        })
        .unwrap_err();

    assert!(format!("{error:#}").contains("symbolic link"), "{error:#}");
    assert!(!dest.exists());
    assert!(vm.share_is_empty());
    assert_eq!(fs::read_to_string(&secret).unwrap(), "host secret");
}

#[test]
fn cp_from_a_vm_refuses_a_fifo_or_directory_the_guest_left_in_the_share() {
    for plant in [
        |staged: &Path| {
            let path = std::ffi::CString::new(staged.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: path is a valid NUL-terminated string.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        },
        |staged: &Path| fs::create_dir_all(staged.join("inner")).unwrap(),
    ] {
        let vm = vm(move |staged, _| plant(staged), 0, b"");
        let host = tempfile::tempdir().unwrap();
        let dest = host.path().join("dest");
        let error = vm
            .copy(&Transfer::OutOf {
                src: b"/etc/hosts".to_vec(),
                dest: dest.clone(),
            })
            .unwrap_err();
        assert!(format!("{error:#}").contains("regular file"), "{error:#}");
        assert!(!dest.exists());
        assert!(vm.share_is_empty());
    }
}

#[test]
fn cp_fails_with_the_guest_error_when_the_guest_copy_fails() {
    let vm = vm(|_, _| {}, 1, b"cp: can't stat '/missing'\x1b]0;t\x07\n");
    let host = tempfile::tempdir().unwrap();
    let dest = host.path().join("dest");
    let error = vm
        .copy(&Transfer::OutOf {
            src: b"/missing".to_vec(),
            dest: dest.clone(),
        })
        .unwrap_err();
    let error = format!("{error:#}");
    assert_eq!(
        error,
        "cp in vm exited 1: cp: can't stat '/missing'\\x1b]0;t\\x07"
    );
    assert!(!dest.exists());
}
