//! Wire format between the guest agent and the host, compiled into both
//! (the host crate includes this file).
//!
//! Every frame is `kind: u8, len: u32 BE, payload[len]`, in both directions.

// REASON: each side uses its own half; the agent never encodes a request, the host never parses one.
#![allow(dead_code)]

/// Host → agent: a nonce to echo. Agent → host: `VERSION` then the nonce.
pub const HELLO: u8 = 1;
/// Host → agent: an [`ExecRequest`].
pub const EXEC: u8 = 2;
/// Agent → host: a chunk of the command's stdout.
pub const STDOUT: u8 = 3;
/// Agent → host: a chunk of the command's stderr.
pub const STDERR: u8 = 4;
/// Agent → host: `kind: u8, value: i32 BE, message`; the last frame of an
/// exec or a terminal.
pub const EXIT: u8 = 5;
/// Host → agent, on a terminal port: a [`TermRequest`].
pub const TERM_OPEN: u8 = 6;
/// Host → agent: bytes typed at the terminal.
pub const TERM_IN: u8 = 7;
/// Host → agent: the terminal's new size, as [`encode_size`] writes it.
pub const TERM_RESIZE: u8 = 8;
/// Agent → host: a chunk of what the terminal printed.
pub const TERM_OUT: u8 = 9;

/// EXIT kinds: the command exited with a status, was killed by a signal,
/// was killed at its timeout, or never started (the message says why).
pub const EXIT_CODE: u8 = 0;
pub const EXIT_SIGNAL: u8 = 1;
pub const EXIT_TIMEOUT: u8 = 2;
pub const EXIT_FAILED: u8 = 3;

pub const VERSION: &[u8] = b"pontoon-agent/1";
pub const HEADER_LEN: usize = 5;
/// Largest frame the agent accepts; anything bigger is discarded as garbage.
pub const MAX_REQUEST: usize = 128 * 1024;
/// Largest output payload the agent sends; the host rejects frames much past this.
pub const MAX_CHUNK: usize = 16 * 1024;
/// Largest frame the host accepts from the agent: `MAX_CHUNK` with room to spare.
pub const MAX_REPLY: usize = 64 * 1024;
pub const MAX_NONCE: usize = 64;

/// The vsock port the agent relays published ports on (`ports:`). The host
/// connects, sends the guest TCP port as a `u16` BE, and reads one status
/// byte, [`FORWARD_OK`] or [`FORWARD_REFUSED`]; after `FORWARD_OK` the
/// connection carries the TCP connection's bytes both ways.
pub const FORWARD_PORT: u32 = 9300;
pub const FORWARD_OK: u8 = 0;
pub const FORWARD_REFUSED: u8 = 1;
/// The kernel command-line key listing the guest ports the agent relays,
/// comma-separated; it refuses any other, as any host user may connect.
pub const PORTS_ARG: &str = "pontoon.ports";

/// The `name=` of a VM's terminal ports is this and the port's number, from
/// 0 to [`TERM_PORTS`]: each carries one terminal at a time.
pub const TERM_PORT_PREFIX: &str = "pontoon.term";
/// How many terminal ports a VM has, so how many terminals may be open in it at once.
pub const TERM_PORTS: usize = 8;
/// The most rows or columns a terminal is given.
pub const MAX_TERM_SIDE: u16 = 1000;

/// Frame kinds the agent takes from the host on its exec port.
pub const REQUEST_KINDS: &[u8] = &[HELLO, EXEC];
/// Frame kinds the host takes from the agent once it has greeted.
pub const REPLY_KINDS: &[u8] = &[STDOUT, STDERR, EXIT];
/// Frame kinds the agent takes from the host on a terminal port.
pub const TERM_REQUEST_KINDS: &[u8] = &[HELLO, TERM_OPEN, TERM_IN, TERM_RESIZE];
/// Frame kinds the host takes from a terminal port once it has greeted.
pub const TERM_REPLY_KINDS: &[u8] = &[TERM_OUT, EXIT];

/// Append one frame to `out`.
pub fn push_frame(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    out.push(kind);
    // INVARIANT: payloads are bounded by MAX_REQUEST or MAX_CHUNK, far below u32::MAX.
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
}

/// A frame header that cannot start a frame: an unexpected kind or an oversized length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadFrame {
    pub kind: u8,
    pub len: usize,
}

/// Split one whole frame the agent accepts off the front of `buf`; see [`take_frame_of`].
pub fn take_frame(buf: &mut Vec<u8>) -> Option<Result<(u8, Vec<u8>), BadFrame>> {
    take_frame_of(buf, REQUEST_KINDS, MAX_REQUEST)
}

/// Split one whole frame off the front of `buf`: `Some(Ok((kind, payload)))`,
/// `None` when more bytes are needed, `Some(Err(_))` as soon as the header shows
/// a kind outside `kinds` or a length past `max_len`, before any payload is buffered.
pub fn take_frame_of(
    buf: &mut Vec<u8>,
    kinds: &[u8],
    max_len: usize,
) -> Option<Result<(u8, Vec<u8>), BadFrame>> {
    if buf.len() < HEADER_LEN {
        return None;
    }
    let kind = buf[0];
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if !kinds.contains(&kind) || len > max_len {
        return Some(Err(BadFrame { kind, len }));
    }
    if buf.len() < HEADER_LEN + len {
        return None;
    }
    let payload = buf[HEADER_LEN..HEADER_LEN + len].to_vec();
    buf.drain(..HEADER_LEN + len);
    Some(Ok((kind, payload)))
}

/// A command to run: `timeout_ms: u32, user, command, env_count: u32, env...`,
/// each string a `u32 BE` length and its bytes.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExecRequest {
    pub timeout_ms: u32,
    pub user: Vec<u8>,
    pub command: Vec<u8>,
    /// `NAME=value` entries set on top of the agent's own environment.
    pub env: Vec<Vec<u8>>,
}

fn push_bytes(out: &mut Vec<u8>, field: &[u8]) {
    // INVARIANT: callers bound requests by MAX_REQUEST, far below u32::MAX.
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

fn push_list(out: &mut Vec<u8>, entries: &[Vec<u8>]) {
    // INVARIANT: callers bound requests by MAX_REQUEST, far below u32::MAX.
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for entry in entries {
        push_bytes(out, entry);
    }
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.rest.split_at_checked(4)?;
        self.rest = rest;
        Some(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        let (head, rest) = self.rest.split_at_checked(len)?;
        self.rest = rest;
        Some(head)
    }

    /// A count and that many strings.
    fn list(&mut self) -> Option<Vec<Vec<u8>>> {
        let count = self.u32()?;
        let mut entries = Vec::new();
        for _ in 0..count {
            entries.push(self.bytes()?.to_vec());
        }
        Some(entries)
    }
}

impl ExecRequest {
    /// The EXEC payload for this request.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.timeout_ms.to_be_bytes().to_vec();
        push_bytes(&mut out, &self.user);
        push_bytes(&mut out, &self.command);
        push_list(&mut out, &self.env);
        out
    }

    /// The request in an EXEC payload, or `None` when the payload is not exactly one.
    #[must_use]
    pub fn parse(payload: &[u8]) -> Option<Self> {
        let mut reader = Reader { rest: payload };
        let timeout_ms = reader.u32()?;
        let user = reader.bytes()?.to_vec();
        let command = reader.bytes()?.to_vec();
        let env = reader.list()?;
        reader.rest.is_empty().then_some(Self {
            timeout_ms,
            user,
            command,
            env,
        })
    }
}

/// A terminal to open: `rows: u16, cols: u16, user, cwd, command, env_count:
/// u32, env...`, each string a `u32 BE` length and its bytes.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TermRequest {
    pub rows: u16,
    pub cols: u16,
    pub user: Vec<u8>,
    /// Where the command starts; empty for the user's home.
    pub cwd: Vec<u8>,
    /// A shell command line; empty for the user's login shell.
    pub command: Vec<u8>,
    /// `NAME=value` entries set on top of the agent's own environment.
    pub env: Vec<Vec<u8>>,
}

impl TermRequest {
    /// The `TERM_OPEN` payload for this request.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_size(self.rows, self.cols).to_vec();
        push_bytes(&mut out, &self.user);
        push_bytes(&mut out, &self.cwd);
        push_bytes(&mut out, &self.command);
        push_list(&mut out, &self.env);
        out
    }

    /// The request in a `TERM_OPEN` payload, its size clamped as [`parse_size`]
    /// does, or `None` when the payload is not exactly one.
    #[must_use]
    pub fn parse(payload: &[u8]) -> Option<Self> {
        let (size, rest) = payload.split_at_checked(4)?;
        let (rows, cols) = parse_size(size)?;
        let mut reader = Reader { rest };
        let user = reader.bytes()?.to_vec();
        let cwd = reader.bytes()?.to_vec();
        let command = reader.bytes()?.to_vec();
        let env = reader.list()?;
        reader.rest.is_empty().then_some(Self {
            rows,
            cols,
            user,
            cwd,
            command,
            env,
        })
    }
}

/// A terminal size as `TERM_RESIZE` and the head of `TERM_OPEN` carry it: `rows: u16 BE, cols: u16 BE`.
#[must_use]
pub fn encode_size(rows: u16, cols: u16) -> [u8; 4] {
    let (rows, cols) = (rows.to_be_bytes(), cols.to_be_bytes());
    [rows[0], rows[1], cols[0], cols[1]]
}

/// The rows and columns in a `TERM_RESIZE` payload, each brought within 1 to
/// [`MAX_TERM_SIDE`], or `None` when the payload is not exactly a size.
#[must_use]
pub fn parse_size(payload: &[u8]) -> Option<(u16, u16)> {
    let &[r0, r1, c0, c1] = payload else {
        return None;
    };
    let side = |bytes| u16::from_be_bytes(bytes).clamp(1, MAX_TERM_SIDE);
    Some((side([r0, r1]), side([c0, c1])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_request_round_trips() {
        let req = ExecRequest {
            timeout_ms: 5000,
            user: b"pontoon".to_vec(),
            command: b"echo 'a b'".to_vec(),
            env: vec![b"PAGER=cat".to_vec(), b"TERM=dumb".to_vec()],
        };
        assert_eq!(ExecRequest::parse(&req.encode()), Some(req));
    }

    #[test]
    fn exec_request_rejects_lengths_past_the_payload() {
        let mut bytes = ExecRequest {
            user: b"root".to_vec(),
            ..Default::default()
        }
        .encode();
        bytes[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(ExecRequest::parse(&bytes), None);
        assert_eq!(ExecRequest::parse(&bytes[..6]), None);
    }

    #[test]
    fn exec_request_rejects_trailing_bytes() {
        let mut bytes = ExecRequest::default().encode();
        bytes.push(0);
        assert_eq!(ExecRequest::parse(&bytes), None);
    }

    #[test]
    fn term_request_round_trips() {
        let req = TermRequest {
            rows: 50,
            cols: 132,
            user: b"pontoon".to_vec(),
            cwd: b"/srv/app".to_vec(),
            command: b"exec htop".to_vec(),
            env: vec![b"TERM=xterm-256color".to_vec()],
        };
        assert_eq!(TermRequest::parse(&req.encode()), Some(req));
        let login_shell = TermRequest {
            rows: 1,
            cols: 1,
            ..Default::default()
        };
        assert_eq!(TermRequest::parse(&login_shell.encode()), Some(login_shell));
    }

    #[test]
    fn term_request_rejects_short_long_and_overrunning_payloads() {
        let mut bytes = TermRequest {
            rows: 24,
            cols: 80,
            user: b"root".to_vec(),
            ..Default::default()
        }
        .encode();
        assert_eq!(TermRequest::parse(&bytes[..3]), None);
        assert_eq!(TermRequest::parse(&bytes[..bytes.len() - 1]), None);
        bytes.push(0);
        assert_eq!(TermRequest::parse(&bytes), None);
        bytes.pop();
        // The user's length, past the size.
        bytes[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(TermRequest::parse(&bytes), None);
    }

    #[test]
    fn a_terminal_size_is_exactly_four_bytes_and_clamped() {
        assert_eq!(parse_size(&encode_size(24, 80)), Some((24, 80)));
        assert_eq!(parse_size(&encode_size(0, u16::MAX)), Some((1, 1000)));
        assert_eq!(parse_size(&[0, 24, 0]), None);
        assert_eq!(parse_size(&[0, 24, 0, 80, 0]), None);
        let unsized_request = TermRequest::default().encode();
        assert_eq!(
            TermRequest::parse(&unsized_request).map(|req| (req.rows, req.cols)),
            Some((1, 1))
        );
    }

    #[test]
    fn terminal_frames_are_taken_by_kind_and_size() {
        let mut buf = Vec::new();
        push_frame(&mut buf, TERM_IN, b"ls\r");
        push_frame(&mut buf, TERM_RESIZE, &encode_size(30, 100));
        push_frame(&mut buf, EXEC, b"");
        assert_eq!(
            take_frame_of(&mut buf, TERM_REQUEST_KINDS, MAX_CHUNK),
            Some(Ok((TERM_IN, b"ls\r".to_vec())))
        );
        assert_eq!(
            take_frame_of(&mut buf, TERM_REQUEST_KINDS, MAX_CHUNK),
            Some(Ok((TERM_RESIZE, vec![0, 30, 0, 100])))
        );
        assert_eq!(
            take_frame_of(&mut buf, TERM_REQUEST_KINDS, MAX_CHUNK),
            Some(Err(BadFrame { kind: EXEC, len: 0 }))
        );

        let mut oversized = vec![TERM_IN];
        oversized.extend_from_slice(&u32::try_from(MAX_CHUNK + 1).unwrap().to_be_bytes());
        assert_eq!(
            take_frame_of(&mut oversized, TERM_REQUEST_KINDS, MAX_CHUNK),
            Some(Err(BadFrame {
                kind: TERM_IN,
                len: MAX_CHUNK + 1
            }))
        );
        let mut output = Vec::new();
        push_frame(&mut output, TERM_OUT, b"$ ");
        push_frame(&mut output, STDOUT, b"");
        assert_eq!(
            take_frame_of(&mut output, TERM_REPLY_KINDS, MAX_REPLY),
            Some(Ok((TERM_OUT, b"$ ".to_vec())))
        );
        assert!(matches!(
            take_frame_of(&mut output, TERM_REPLY_KINDS, MAX_REPLY),
            Some(Err(BadFrame { kind: STDOUT, .. }))
        ));
    }

    #[test]
    fn take_frame_waits_for_a_whole_frame_and_rejects_garbage() {
        let mut buf = Vec::new();
        push_frame(&mut buf, HELLO, b"nonce");
        let mut partial = buf[..7].to_vec();
        assert_eq!(take_frame(&mut partial), None);
        assert_eq!(take_frame(&mut buf), Some(Ok((HELLO, b"nonce".to_vec()))));
        assert_eq!(buf, b"");

        let mut oversized = vec![EXEC];
        oversized.extend_from_slice(&(u32::try_from(MAX_REQUEST + 1).unwrap()).to_be_bytes());
        assert_eq!(
            take_frame(&mut oversized),
            Some(Err(BadFrame {
                kind: EXEC,
                len: MAX_REQUEST + 1
            }))
        );
        let mut unknown = vec![STDOUT, 0, 0, 0, 0];
        assert_eq!(
            take_frame(&mut unknown),
            Some(Err(BadFrame {
                kind: STDOUT,
                len: 0
            }))
        );
    }

    #[test]
    fn take_frame_of_takes_the_kinds_and_sizes_it_is_given() {
        let mut buf = Vec::new();
        push_frame(&mut buf, STDOUT, b"out");
        push_frame(&mut buf, HELLO, b"");
        assert_eq!(
            take_frame_of(&mut buf, REPLY_KINDS, MAX_REPLY),
            Some(Ok((STDOUT, b"out".to_vec())))
        );
        assert_eq!(
            take_frame_of(&mut buf, REPLY_KINDS, MAX_REPLY),
            Some(Err(BadFrame {
                kind: HELLO,
                len: 0
            }))
        );
        let mut huge = vec![STDERR];
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            take_frame_of(&mut huge, REPLY_KINDS, MAX_REPLY),
            Some(Err(BadFrame { kind: STDERR, .. }))
        ));
    }
}
