//! Guest output made safe for the host's terminal.
//!
//! Each control character a terminal would act on is shown as a `\xNN`
//! escape: C0 controls but newline and tab, DEL, and C1 controls. CRLF becomes
//! LF. Bytes that are not UTF-8 are escaped the same way, so nothing the
//! guest sends reaches the terminal unescaped.

use std::fmt::Write as _;

/// `data` with every control character and non-UTF-8 byte escaped.
#[must_use]
pub fn printable(data: &[u8]) -> Vec<u8> {
    let mut escaper = Escaper::default();
    let mut out = escaper.feed(data);
    out.extend(escaper.finish());
    out
}

/// [`printable`] over a stream that arrives in pieces: a CRLF or a UTF-8
/// character split between two pieces is escaped as if it had arrived whole.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Escaper {
    pending: Vec<u8>,
}

impl Escaper {
    /// The escaped text of `data`, holding back a trailing CR or partial character for the next piece.
    #[must_use]
    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        let mut whole = std::mem::take(&mut self.pending);
        whole.extend_from_slice(data);
        let ready = whole.len() - unfinished_tail(&whole);
        self.pending = whole.split_off(ready);
        escape(&whole)
    }

    /// The escaped text of whatever was held back, at the end of the stream.
    #[must_use]
    pub fn finish(&mut self) -> Vec<u8> {
        escape(&std::mem::take(&mut self.pending))
    }
}

/// Length of the end of `data` that the next piece may complete: a CR, or the start of a UTF-8 character.
fn unfinished_tail(data: &[u8]) -> usize {
    if data.last() == Some(&b'\r') {
        return 1;
    }
    for back in 1..=data.len().min(3) {
        let byte = data[data.len() - back];
        if byte & 0xC0 == 0x80 {
            continue;
        }
        let needed = match byte {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return 0,
        };
        return if back < needed { back } else { 0 };
    }
    0
}

fn is_control(c: char) -> bool {
    (c < ' ' && c != '\n' && c != '\t') || ('\u{7f}'..='\u{9f}').contains(&c)
}

fn escape(data: &[u8]) -> Vec<u8> {
    let mut out = String::with_capacity(data.len());
    for chunk in data.utf8_chunks() {
        let mut chars = chunk.valid().chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\r' && chars.peek() == Some(&'\n') {
                continue;
            }
            if is_control(c) {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            } else {
                out.push(c);
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytewise(data: &[u8]) -> Vec<u8> {
        let mut escaper = Escaper::default();
        let mut out: Vec<u8> = data
            .iter()
            .flat_map(|byte| escaper.feed(&[*byte]))
            .collect();
        out.extend(escaper.finish());
        out
    }

    #[test]
    fn printable_escapes_controls_but_keeps_lines_and_tabs() {
        let text = "ok\tcol\r\nnext\x1b[2J\x1b]0;t\x07\rspoof\u{9b}31m\x7f\n";
        let expected = "ok\tcol\nnext\\x1b[2J\\x1b]0;t\\x07\\x0dspoof\\x9b31m\\x7f\n";
        assert_eq!(
            String::from_utf8_lossy(&printable(text.as_bytes())),
            expected
        );
        assert_eq!(
            String::from_utf8_lossy(&bytewise(text.as_bytes())),
            expected
        );
    }

    #[test]
    fn printable_keeps_unicode_text() {
        let text = "café → ✓ 🦀\n";
        assert_eq!(printable(text.as_bytes()), text.as_bytes());
        assert_eq!(bytewise(text.as_bytes()), text.as_bytes());
    }

    #[test]
    fn printable_escapes_bytes_that_are_not_utf8() {
        assert_eq!(printable(b"a\x9bb\xff\xe2\x86"), b"a\\x9bb\\xff\\xe2\\x86");
        assert_eq!(bytewise(b"a\x9bb\xff\xe2\x86"), b"a\\x9bb\\xff\\xe2\\x86");
    }

    #[test]
    fn a_lone_cr_at_the_end_is_escaped() {
        assert_eq!(printable(b"x\r"), b"x\\x0d");
    }
}
