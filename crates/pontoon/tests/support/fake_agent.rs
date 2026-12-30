//! A stand-in for a VM's exec agent: a Unix socket at its agent port that
//! greets as the agent does and hands each EXEC to a test's script, or, at a
//! terminal port, each terminal a host opens.

// REASON: shared by several test crates, each using only part of it.
#![allow(dead_code)]

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use pontoon::agent_proto::{
    EXEC, EXIT, ExecRequest, HELLO, TERM_OPEN, TermRequest, VERSION, push_frame,
};

/// Plays the agent's side of one exec after the greeting; the flag is set when the test ends.
pub type Script = Box<dyn FnMut(&mut UnixStream, &ExecRequest, &AtomicBool) + Send>;

/// One frame as the agent sends it.
pub fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_frame(&mut out, kind, payload);
    out
}

/// An EXIT frame.
pub fn exit(kind: u8, value: i32, message: &[u8]) -> Vec<u8> {
    let mut payload = vec![kind];
    payload.extend_from_slice(&value.to_be_bytes());
    payload.extend_from_slice(message);
    frame(EXIT, &payload)
}

/// The next frame the host sends.
pub fn read_frame(conn: &mut UnixStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut header = [0_u8; 5];
    conn.read_exact(&mut header)?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let mut payload = vec![0; usize::try_from(len).unwrap()];
    conn.read_exact(&mut payload)?;
    Ok((header[0], payload))
}

/// How the fake greets.
#[derive(Default)]
pub struct Greeting {
    /// Never answer the greeting.
    pub silent: bool,
    /// Bytes sent before the greeting, as an earlier connection may have left queued.
    pub preamble: Vec<u8>,
}

pub struct FakeAgent {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// Every request the fake has taken, in order.
    pub requests: Arc<Mutex<Vec<ExecRequest>>>,
}

impl FakeAgent {
    pub fn start(path: &Path, script: Script) -> Self {
        Self::start_with(path, Greeting::default(), script)
    }

    pub fn start_with(path: &Path, greeting: Greeting, mut script: Script) -> Self {
        let listener = UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let thread = {
            let stop = Arc::clone(&stop);
            let requests = Arc::clone(&requests);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let Ok((mut conn, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    conn.set_nonblocking(false).unwrap();
                    let Ok((HELLO, nonce)) = read_frame(&mut conn) else {
                        continue;
                    };
                    if greeting.silent {
                        while !stop.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        return;
                    }
                    let mut reply = greeting.preamble.clone();
                    reply.extend(frame(HELLO, &[VERSION, &nonce].concat()));
                    if conn.write_all(&reply).is_err() {
                        continue;
                    }
                    let Ok((EXEC, payload)) = read_frame(&mut conn) else {
                        continue;
                    };
                    let request = ExecRequest::parse(&payload).unwrap();
                    requests.lock().unwrap().push(request.clone());
                    script(&mut conn, &request, &stop);
                }
            })
        };
        Self {
            stop,
            thread: Some(thread),
            requests,
        }
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Plays the agent's side of one terminal after its request; the flag is set when the test ends.
pub type TermScript = Box<dyn FnMut(&mut UnixStream, &TermRequest, &AtomicBool) + Send>;

/// A stand-in for one terminal port of a VM's agent.
pub struct FakeTerminal {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// Every terminal request the fake has taken, in order.
    pub requests: Arc<Mutex<Vec<TermRequest>>>,
}

impl FakeTerminal {
    pub fn start(path: &Path, mut script: TermScript) -> Self {
        let listener = UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let thread = {
            let stop = Arc::clone(&stop);
            let requests = Arc::clone(&requests);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let Ok((mut conn, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    conn.set_nonblocking(false).unwrap();
                    let Ok((HELLO, nonce)) = read_frame(&mut conn) else {
                        continue;
                    };
                    if conn
                        .write_all(&frame(HELLO, &[VERSION, &nonce].concat()))
                        .is_err()
                    {
                        continue;
                    }
                    let Ok((TERM_OPEN, payload)) = read_frame(&mut conn) else {
                        continue;
                    };
                    let request = TermRequest::parse(&payload).unwrap();
                    requests.lock().unwrap().push(request.clone());
                    script(&mut conn, &request, &stop);
                }
            })
        };
        Self {
            stop,
            thread: Some(thread),
            requests,
        }
    }
}

impl Drop for FakeTerminal {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
