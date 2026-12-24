//! `pontoon __capture` as a process: the records QEMU's filter-dump writes
//! down the pipe it was handed land in the pcap under the wall-clock time they
//! arrived, with their kept bytes and wire length as dumped, and the process
//! ends when QEMU closes the pipe.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WAIT: Duration = Duration::from_secs(5);

/// The pcap header filter-dump writes as it opens its file, in its own byte order.
fn dump_header(snaplen: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(0xa1b2_c3d4_u32.to_ne_bytes());
    out.extend(2_u16.to_ne_bytes());
    out.extend(4_u16.to_ne_bytes());
    out.extend([0; 8]);
    out.extend(snaplen.to_ne_bytes());
    out.extend(1_u32.to_ne_bytes());
    out
}

/// A record as filter-dump writes it: a virtual-clock stamp, the kept bytes and the wire length.
fn dumped(kept: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(1_000_000_i32.to_ne_bytes());
    out.extend(5_i32.to_ne_bytes());
    out.extend(u32::try_from(kept.len()).unwrap().to_ne_bytes());
    out.extend(u32::try_from(length).unwrap().to_ne_bytes());
    out.extend(kept);
    out
}

/// A named pipe at `path`, its reading end open as the launch opens it.
fn pipe(path: &Path) -> File {
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: name is a NUL-terminated string that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .unwrap()
}

/// QEMU's end: the pipe opened for writing, blocking, as filter-dump opens it.
fn writer(path: &Path) -> File {
    OpenOptions::new().write(true).open(path).unwrap()
}

/// Start a capture of the interfaces in `targets`: each one's pipe, pcap and snaplen.
fn start(targets: &[(&File, &Path, u32)]) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pontoon"));
    command.arg("__capture");
    let fds: Vec<i32> = targets.iter().map(|(pipe, ..)| pipe.as_raw_fd()).collect();
    for (pipe, pcap, snaplen) in targets {
        command
            .arg(pipe.as_raw_fd().to_string())
            .arg(pcap)
            .arg(snaplen.to_string());
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: fcntl on descriptors this process holds, in the child before exec.
    unsafe {
        command.pre_exec(move || {
            for &fd in &fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    command.spawn().unwrap()
}

fn exit_status(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "the capture did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn u32_le(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

#[test]
fn dumped_frames_land_in_the_pcap_under_the_wall_clock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cap0.pipe");
    let pcap = dir.path().join("lan.pcap");
    let reader = pipe(&path);
    let mut child = start(&[(&reader, &pcap, 64)]);
    drop(reader);
    let mut qemu = writer(&path);
    let before = SystemTime::now();
    let short = b"a short frame".to_vec();
    let long = vec![0x5a; 64];
    qemu.write_all(&dump_header(64)).unwrap();
    qemu.write_all(&dumped(&short, short.len())).unwrap();
    qemu.write_all(&dumped(&long, 200)).unwrap();
    drop(qemu);
    assert!(exit_status(&mut child).success());
    let after = SystemTime::now();

    let data = std::fs::read(&pcap).unwrap();
    assert_eq!(&data[..4], &[0xd4, 0xc3, 0xb2, 0xa1], "little-endian pcap");
    assert_eq!(u32_le(&data, 16), 64, "snaplen");
    assert_eq!(u32_le(&data, 20), 1, "Ethernet");
    let mut at = 24;
    let mut frames = Vec::new();
    while at < data.len() {
        let seconds = u64::from(u32_le(&data, at));
        let micros = u64::from(u32_le(&data, at + 4));
        let stamp = UNIX_EPOCH + Duration::from_secs(seconds) + Duration::from_micros(micros);
        let caplen = u32_le(&data, at + 8) as usize;
        let len = u32_le(&data, at + 12) as usize;
        let window = before.duration_since(UNIX_EPOCH).unwrap().as_micros()
            ..=after.duration_since(UNIX_EPOCH).unwrap().as_micros();
        assert!(
            window.contains(&stamp.duration_since(UNIX_EPOCH).unwrap().as_micros()),
            "stamp {stamp:?} outside {before:?}..={after:?}"
        );
        frames.push((len, data[at + 16..at + 16 + caplen].to_vec()));
        at += 16 + caplen;
    }
    assert_eq!(frames, vec![(short.len(), short), (200, long)]);
}

#[test]
fn every_interface_is_read_whatever_the_order_qemu_opens_in() {
    let dir = tempfile::tempdir().unwrap();
    let first = pipe(&dir.path().join("cap0.pipe"));
    let second = pipe(&dir.path().join("cap1.pipe"));
    let mut child = start(&[
        (&first, &dir.path().join("a.pcap"), 65536),
        (&second, &dir.path().join("b.pcap"), 65536),
    ]);
    drop((first, second));
    let mut b = writer(&dir.path().join("cap1.pipe"));
    b.write_all(&dump_header(65536)).unwrap();
    b.write_all(&dumped(b"to b", 4)).unwrap();
    let mut a = writer(&dir.path().join("cap0.pipe"));
    a.write_all(&dump_header(65536)).unwrap();
    a.write_all(&dumped(b"to a", 4)).unwrap();
    drop(a);
    // a's pipe closing does not end the capture while b's is open.
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        child.try_wait().unwrap().is_none(),
        "exited with b still open"
    );
    drop(b);
    assert!(exit_status(&mut child).success());
    let a = std::fs::read(dir.path().join("a.pcap")).unwrap();
    let b = std::fs::read(dir.path().join("b.pcap")).unwrap();
    assert_eq!(&a[40..], b"to a");
    assert_eq!(&b[40..], b"to b");
}

/// The disk is a pipe nobody reads yet, so writing the pcap blocks.
#[test]
fn a_disk_that_takes_nothing_does_not_hold_qemu_up() {
    const FRAMES: usize = 40_000;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cap0.pipe");
    let pcap = dir.path().join("lan.pcap");
    let mut disk = pipe(&pcap);
    let reader = pipe(&path);
    let mut child = start(&[(&reader, &pcap, 128)]);
    drop(reader);
    let mut qemu = writer(&path);
    let (sent, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        qemu.write_all(&dump_header(128)).unwrap();
        let record = dumped(&[0x5a; 128], 1342);
        for _ in 0..FRAMES {
            qemu.write_all(&record).unwrap();
        }
        drop(qemu);
        sent.send(()).unwrap();
    });
    let taken = done.recv_timeout(WAIT);
    if taken.is_err() {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    taken.expect("QEMU's writes waited for the disk");

    // Once the disk takes writes again every queued frame reaches it.
    // SAFETY: fcntl on a descriptor this process holds.
    assert_eq!(
        unsafe { libc::fcntl(disk.as_raw_fd(), libc::F_SETFL, 0) },
        0
    );
    let mut data = Vec::new();
    disk.read_to_end(&mut data).unwrap();
    assert_eq!(data.len(), 24 + FRAMES * (16 + 128));
    assert!(exit_status(&mut child).success());
}

#[test]
fn a_descriptor_that_is_no_pipe_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_pontoon"))
        .arg("__capture")
        .arg("0")
        .arg(dir.path().join("x.pcap"))
        .arg("65536")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
}
