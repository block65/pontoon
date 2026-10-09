//! Wire format shared with pontoon/agent_client.py.
//!
//! Every frame is `kind: u8, len: u32 BE, payload[len]`, in both directions.

/// Host → agent: a nonce to echo. Agent → host: `VERSION` then the nonce.
pub const HELLO: u8 = 1;
/// Host → agent: an [`ExecRequest`].
pub const EXEC: u8 = 2;
/// Agent → host: a chunk of the command's stdout.
pub const STDOUT: u8 = 3;
/// Agent → host: a chunk of the command's stderr.
pub const STDERR: u8 = 4;
/// Agent → host: `kind: u8, value: i32 BE, message`; the last frame of an exec.
pub const EXIT: u8 = 5;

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
pub const MAX_NONCE: usize = 64;

/// Append one frame to `out`.
pub fn push_frame(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    out.push(kind);
    // INVARIANT: payloads are bounded by MAX_REQUEST or MAX_CHUNK, far below u32::MAX.
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Split one whole frame off the front of `buf`: `Some(Ok((kind, payload)))`,
/// `None` when more bytes are needed, `Some(Err(()))` when the bytes cannot be a frame.
pub fn take_frame(buf: &mut Vec<u8>) -> Option<Result<(u8, Vec<u8>), ()>> {
    if buf.len() < HEADER_LEN {
        return None;
    }
    let kind = buf[0];
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if !matches!(kind, HELLO | EXEC) || len > MAX_REQUEST {
        return Some(Err(()));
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
#[derive(Debug, Default, PartialEq)]
pub struct ExecRequest {
    pub timeout_ms: u32,
    pub user: Vec<u8>,
    pub command: Vec<u8>,
    /// `NAME=value` entries set on top of the agent's own environment.
    pub env: Vec<Vec<u8>>,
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
}

impl ExecRequest {
    pub fn parse(payload: &[u8]) -> Option<Self> {
        let mut reader = Reader { rest: payload };
        let timeout_ms = reader.u32()?;
        let user = reader.bytes()?.to_vec();
        let command = reader.bytes()?.to_vec();
        let count = reader.u32()? as usize;
        let mut env = Vec::new();
        for _ in 0..count {
            env.push(reader.bytes()?.to_vec());
        }
        reader.rest.is_empty().then_some(Self {
            timeout_ms,
            user,
            command,
            env,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(req: &ExecRequest) -> Vec<u8> {
        let mut out = req.timeout_ms.to_be_bytes().to_vec();
        for field in [&req.user, &req.command] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&(req.env.len() as u32).to_be_bytes());
        for entry in &req.env {
            out.extend_from_slice(&(entry.len() as u32).to_be_bytes());
            out.extend_from_slice(entry);
        }
        out
    }

    #[test]
    fn exec_request_round_trips() {
        let req = ExecRequest {
            timeout_ms: 5000,
            user: b"pontoon".to_vec(),
            command: b"echo 'a b'".to_vec(),
            env: vec![b"PAGER=cat".to_vec(), b"TERM=dumb".to_vec()],
        };
        assert_eq!(ExecRequest::parse(&encode(&req)), Some(req));
    }

    #[test]
    fn exec_request_rejects_lengths_past_the_payload() {
        let mut bytes = encode(&ExecRequest {
            user: b"root".to_vec(),
            ..Default::default()
        });
        bytes[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(ExecRequest::parse(&bytes), None);
        assert_eq!(ExecRequest::parse(&bytes[..6]), None);
    }

    #[test]
    fn exec_request_rejects_trailing_bytes() {
        let mut bytes = encode(&ExecRequest::default());
        bytes.push(0);
        assert_eq!(ExecRequest::parse(&bytes), None);
    }

    #[test]
    fn take_frame_waits_for_a_whole_frame_and_rejects_garbage() {
        let mut buf = Vec::new();
        push_frame(&mut buf, HELLO, b"nonce");
        let mut partial = buf[..7].to_vec();
        assert_eq!(take_frame(&mut partial), None);
        assert_eq!(take_frame(&mut buf), Some(Ok((HELLO, b"nonce".to_vec()))));
        assert!(buf.is_empty());

        let mut oversized = vec![EXEC];
        oversized.extend_from_slice(&((MAX_REQUEST + 1) as u32).to_be_bytes());
        assert_eq!(take_frame(&mut oversized), Some(Err(())));
        let mut unknown = vec![STDOUT, 0, 0, 0, 0];
        assert_eq!(take_frame(&mut unknown), Some(Err(())));
    }
}
