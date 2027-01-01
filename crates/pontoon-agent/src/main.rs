//! pontoon's guest exec agent. Started by the guest init, it serves one host
//! connection at a time on the `pontoon.agent` virtio-serial port, running each
//! requested command and streaming its output as frames (see proto.rs),
//! serves a terminal on each `pontoon.term*` port (see term.rs), and relays
//! the VM's published ports to the host over vsock (see forward.rs).
//! `pontoon-agent net`, run once by the init before any of that, configures
//! the guest's network from the kernel cmdline (see net.rs), and
//! `pontoon-agent as USER COMMAND` runs a command as a user in the caller's
//! session (see session.rs). Run as `/init`, PID 1 of a disk-root VM's boot
//! initramfs, it mounts the VM's root and runs the image's init (see root.rs).

mod forward;
mod net;
mod port;
mod proto;
mod root;
mod session;
mod term;
#[cfg(test)]
mod testdir;
mod vsock;

use std::process::ExitCode;
use std::thread::sleep;
use std::time::{Duration, Instant};

use port::{EXEC_PORT_NAME, Port, poll_one, read_fd};
use proto::{EXEC, ExecRequest, HELLO, MAX_NONCE, VERSION, push_frame, take_frame};

const HELLO_TIMEOUT: Duration = Duration::from_secs(5);

fn serve(port: &Port) -> std::io::Result<()> {
    let mut inbuf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; proto::MAX_CHUNK];
    // EXEC is only taken from a host that has said HELLO on this connection.
    let mut greeted = false;
    loop {
        if port.wait_for_host()? {
            // The host that sent what is held, or said HELLO, has gone; the
            // one connected now starts over.
            inbuf.clear();
            greeted = false;
        }
        let revents = poll_one(port.raw(), libc::POLLIN, -1)?;
        if revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            // Whatever is still queued was sent by a host that has gone.
            inbuf.clear();
            greeted = false;
            continue;
        }
        if revents & libc::POLLIN == 0 {
            continue;
        }
        match read_fd(port.raw(), &mut chunk)? {
            Some(0) => {
                inbuf.clear();
                greeted = false;
                continue;
            }
            Some(n) => inbuf.extend_from_slice(&chunk[..n]),
            None => continue,
        }
        while let Some(frame) = take_frame(&mut inbuf) {
            let Ok((kind, payload)) = frame else {
                inbuf.clear();
                greeted = false;
                break;
            };
            let replied = match kind {
                HELLO if payload.len() <= MAX_NONCE => {
                    greeted = true;
                    let mut reply = Vec::new();
                    push_frame(&mut reply, HELLO, &[VERSION, &payload].concat());
                    port.write_all(&reply, Instant::now() + HELLO_TIMEOUT)
                }
                EXEC if greeted => {
                    greeted = false;
                    match ExecRequest::parse(&payload) {
                        Some(req) => session::run(port, &req),
                        None => Ok(()),
                    }
                }
                _ => Ok(()),
            };
            if replied.is_err() {
                inbuf.clear();
                greeted = false;
                break;
            }
        }
    }
}

fn main() -> ExitCode {
    if std::process::id() == 1
        && std::env::args_os()
            .next()
            .is_some_and(|arg0| arg0 == "/init")
    {
        return root::main();
    }
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    match args.first().and_then(|arg| arg.to_str()) {
        Some("net") => return net::main(),
        Some("as") if args.len() == 3 => return session::exec_as(&args[1], &args[2]),
        Some("as") => {
            eprintln!("usage: pontoon-agent as USER COMMAND");
            return ExitCode::from(2);
        }
        _ => {}
    }
    // The port exists from boot when QEMU was given it; a VM launched without it never gets one.
    let mut path = None;
    for _ in 0..5 {
        path = Port::find(EXEC_PORT_NAME);
        if path.is_some() {
            break;
        }
        sleep(Duration::from_millis(200));
    }
    let Some(path) = path else {
        return ExitCode::SUCCESS;
    };
    let result = Port::open(&path).and_then(|port| {
        forward::spawn();
        term::spawn();
        serve(&port)
    });
    if let Err(err) = result {
        eprintln!("pontoon-agent: {path}: {err}");
    }
    ExitCode::FAILURE
}
