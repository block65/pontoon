//! The load tests' server on the host's loopback, which the VMs reach
//! through the gateway's redirect hook: HTTP over TCP and a DNS responder
//! over UDP on one port number, so one redirect carries both.
//!
//! - `GET /len/N`: N bytes with a `Content-Length`;
//! - `GET /close/N`: the same bytes as HTTP/1.0 with no length, ended by
//!   the connection's close;
//! - `GET /paced/N/RATE`: `/len/N`, sent at RATE bytes a second, so the
//!   reader is the faster end and its window stays open;
//! - `GET /fast/N`: N bytes of a repeating block, for throughput;
//! - a connection that sends nothing is held until its peer closes it;
//! - a DNS query for an A record is answered at once with `192.0.2.1`.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};

/// What `/fast` repeats.
const BLOCK: usize = 1 << 20;
/// Connections the kernel holds until they are accepted.
const BACKLOG: libc::c_int = 4096;
/// A connection's thread holds little: its request and a few frames.
const STACK: usize = 128 << 10;

type Bodies = Arc<Mutex<HashMap<usize, Arc<Vec<u8>>>>>;

pub struct Server {
    pub port: u16,
    /// TCP connections open now, and the most that were open at once
    /// since [`Server::reset_peak`].
    open: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    /// DNS queries answered.
    pub answered: Arc<AtomicUsize>,
    bodies: Bodies,
    stop: Arc<AtomicBool>,
    /// The threads that hold the two sockets.
    threads: Vec<JoinHandle<()>>,
}

/// The body of `/len/N` and `/close/N`: 16-byte records, each its own
/// offset in hex, so no part of it repeats and a misplaced byte shows.
fn records(length: usize) -> Vec<u8> {
    let mut body = Vec::with_capacity(length + 16);
    let mut offset = 0;
    while body.len() < length {
        writeln!(body, "{offset:015x}").expect("a write to memory");
        offset += 16;
    }
    body.truncate(length);
    body
}

fn hex(digest: &[u8]) -> String {
    digest
        .iter()
        .fold(String::new(), |hex, byte| format!("{hex}{byte:02x}"))
}

impl Server {
    /// Serve on 127.0.0.1 at `port`, TCP and UDP; 0 takes a free one.
    pub fn start(port: u16) -> Self {
        // A free TCP port may be taken for UDP, and a fixed port may still
        // be closing behind the test before: try again for a few seconds.
        let (listener, dns) = (0..50)
            .find_map(|_| {
                let bound = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
                    .and_then(|listener| {
                        let port = listener.local_addr()?.port();
                        Ok((listener, UdpSocket::bind((Ipv4Addr::LOCALHOST, port))?))
                    })
                    .ok();
                if bound.is_none() {
                    thread::sleep(Duration::from_millis(100));
                }
                bound
            })
            .unwrap_or_else(|| panic!("127.0.0.1:{port} is not free for TCP and UDP"));
        let port = listener.local_addr().expect("its address").port();
        raise_descriptor_limit();
        // A thousand connections arrive at once: with the queue the standard
        // library asks for, the kernel completes some for the far end alone.
        // SAFETY: listen(2) on this listener's own descriptor.
        let listening = unsafe { libc::listen(listener.as_raw_fd(), BACKLOG) };
        assert_eq!(listening, 0, "a longer accept queue");
        let mut server = Self {
            port,
            open: Arc::default(),
            peak: Arc::default(),
            answered: Arc::default(),
            bodies: Arc::default(),
            stop: Arc::default(),
            threads: Vec::new(),
        };
        let (open, peak, bodies, stop) = (
            Arc::clone(&server.open),
            Arc::clone(&server.peak),
            Arc::clone(&server.bodies),
            Arc::clone(&server.stop),
        );
        let accepting = thread::spawn(move || {
            for connection in listener.incoming() {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(connection) = connection else {
                    continue;
                };
                let (open, peak, bodies) =
                    (Arc::clone(&open), Arc::clone(&peak), Arc::clone(&bodies));
                let spawned = thread::Builder::new().stack_size(STACK).spawn(move || {
                    peak.fetch_max(open.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    serve(connection, &bodies);
                    open.fetch_sub(1, Ordering::SeqCst);
                });
                assert!(spawned.is_ok(), "a thread for a connection");
            }
        });
        let (answered, stop) = (Arc::clone(&server.answered), Arc::clone(&server.stop));
        dns.set_read_timeout(Some(Duration::from_millis(200)))
            .expect("a read timeout");
        let answering = thread::spawn(move || {
            let mut query = [0_u8; 512];
            while !stop.load(Ordering::Relaxed) {
                let Ok((length, peer)) = dns.recv_from(&mut query) else {
                    continue;
                };
                if let Some(reply) = answer(&query[..length])
                    && dns.send_to(&reply, peer).is_ok()
                {
                    answered.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        server.threads = vec![accepting, answering];
        server
    }

    /// The body of `/len/N` and `/close/N` for N = `length`, and its sha256 in hex.
    pub fn body(&self, length: usize) -> (Arc<Vec<u8>>, String) {
        let body = body(&self.bodies, length);
        let digest = hex(&Sha256::digest(&*body));
        (body, digest)
    }

    pub fn open(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }

    /// The most connections open at once since the last call.
    pub fn take_peak(&self) -> usize {
        self.peak.swap(self.open(), Ordering::SeqCst)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Wake the accept loop, and wait until both sockets are closed:
        // the next test may want the same port.
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// Raise the soft limit on open descriptors to the hard one: a thousand
/// connections are held at once, and the usual soft limit is 1024.
fn raise_descriptor_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is a valid rlimit for getrlimit to fill, and for
    // setrlimit to read; a refusal leaves the limit as it was.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit);
        }
    }
}

fn body(bodies: &Bodies, length: usize) -> Arc<Vec<u8>> {
    Arc::clone(
        bodies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(length)
            .or_insert_with(|| Arc::new(records(length))),
    )
}

/// One connection: its request answered, or held until the peer closes.
fn serve(mut connection: TcpStream, bodies: &Bodies) {
    let mut request = Vec::new();
    let mut byte = [0_u8; 1];
    while !request.ends_with(b"\r\n\r\n") {
        match connection.read(&mut byte) {
            Ok(1) if request.len() < 4096 => request.push(byte[0]),
            // Closed with nothing asked, or not a request.
            _ => return,
        }
    }
    let request = String::from_utf8_lossy(&request);
    let path = request.split_whitespace().nth(1).unwrap_or_default();
    let mut parts = path.trim_start_matches('/').split('/');
    let kind = parts.next().unwrap_or_default();
    let mut number = || parts.next().and_then(|number| number.parse::<usize>().ok());
    let (length, rate) = (number(), number());
    let sized = |length: usize| {
        format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n")
    };
    // A failed write is the peer going: the test sees what it received.
    let _ = match (kind, length) {
        ("len", Some(length)) => connection
            .write_all(sized(length).as_bytes())
            .and_then(|()| connection.write_all(&body(bodies, length))),
        ("paced", Some(length)) => {
            let body = body(bodies, length);
            let rate = rate.unwrap_or(1).max(1);
            let started = Instant::now();
            let mut sent = connection.write_all(sized(length).as_bytes());
            // A tenth of a second's worth at a time, each when it is due.
            for (index, part) in body.chunks((rate / 10).max(1)).enumerate() {
                if sent.is_err() {
                    break;
                }
                let due = Duration::from_millis(100) * u32::try_from(index).unwrap_or(u32::MAX);
                thread::sleep(due.saturating_sub(started.elapsed()));
                sent = connection.write_all(part);
            }
            sent
        }
        ("close", Some(length)) => connection
            .write_all(b"HTTP/1.0 200 OK\r\n\r\n")
            .and_then(|()| connection.write_all(&body(bodies, length))),
        ("fast", Some(length)) => {
            let block = body(bodies, BLOCK);
            let mut left = length;
            let mut sent = connection.write_all(sized(length).as_bytes());
            while sent.is_ok() && left > 0 {
                let part = left.min(BLOCK);
                sent = connection.write_all(&block[..part]);
                left -= part;
            }
            sent
        }
        _ => connection.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
    };
    // The end of the answer, then the peer's own close: closing with its
    // bytes unread would reset the connection.
    let _ = connection.shutdown(Shutdown::Write);
    let mut rest = [0_u8; 512];
    while connection.read(&mut rest).is_ok_and(|read| read > 0) {}
}

/// The answer to a DNS query with one question: `192.0.2.1` for an A
/// record, an empty answer for another type; `None` for anything else.
fn answer(query: &[u8]) -> Option<Vec<u8>> {
    let flags = u16::from_be_bytes([*query.get(2)?, *query.get(3)?]);
    if flags & 0x8000 != 0 || query.get(4..6)? != [0, 1] {
        return None;
    }
    let mut end = 12;
    while *query.get(end)? != 0 {
        end += 1 + usize::from(query[end]);
    }
    let question = query.get(12..end + 5)?;
    let address = question[question.len() - 4..question.len() - 2] == [0, 1];
    let mut reply = query[..2].to_vec();
    // A response, authoritative, recursion as asked and available; no error.
    reply.extend((0x8400 | (flags & 0x0100) | 0x0080).to_be_bytes());
    reply.extend([0, 1, 0, u8::from(address), 0, 0, 0, 0]);
    reply.extend(question);
    if address {
        reply.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1]);
    }
    Some(reply)
}

#[test]
fn answers_an_address_query_and_only_a_query() {
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend(b"\x02n0\x04load\x04test\x00\x00\x01\x00\x01");
    let reply = answer(&query).expect("an answer");
    assert_eq!(reply[..8], [0x12, 0x34, 0x85, 0x80, 0, 1, 0, 1]);
    assert_eq!(reply[reply.len() - 4..], [192, 0, 2, 1]);
    assert_eq!(answer(&reply), None, "a response is not answered");
    assert_eq!(answer(&[0; 1200]), None, "nor is a datagram of zeros");
    assert_eq!(records(40), b"000000000000000\n000000000000010\n00000000");
}
