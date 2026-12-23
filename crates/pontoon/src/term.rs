//! Guest output made safe for the host's terminal, and colour for pontoon's own reports.
//!
//! Output that is read, not interacted with, shows each control character a
//! terminal would act on as a `\xNN` escape: C0 controls but newline and tab,
//! DEL, and C1 controls. CRLF becomes LF. Bytes that are not UTF-8 are
//! escaped the same way, so nothing the guest sends reaches the terminal
//! unescaped. An interactive console instead passes escapes through and drops
//! only control strings ([`ConsoleFilter`]).

use std::fmt::Write as _;
use std::sync::OnceLock;

/// The local time of day at `at`, seconds since the Unix epoch, as HH:MM:SS.
#[must_use]
// REASON: libc deprecates the alias ahead of widening it on 32-bit musl; localtime_r takes it at either width.
#[allow(deprecated)]
pub fn time_of_day(at: libc::time_t) -> String {
    // SAFETY: tm is plain data that localtime_r fills in from `at`.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&raw const at, &raw mut tm).is_null() {
            return "??:??:??".to_owned();
        }
        tm
    };
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

/// `text` with CRLF made LF and every control character escaped.
#[must_use]
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    push_printable(text, &mut out);
    out
}

/// Bytes a guest wrote, made [`printable`], with each byte that is not UTF-8 escaped too.
#[must_use]
pub fn printable_bytes(data: &[u8]) -> String {
    let mut escaper = Escaper::default();
    let mut out = escaper.feed(data);
    out.push_str(&escaper.finish());
    out
}

/// [`printable_bytes`] over a stream that arrives in pieces: a CRLF or a UTF-8
/// character split between two pieces is escaped as if it had arrived whole.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Escaper {
    pending: Vec<u8>,
}

impl Escaper {
    /// The escaped text of `data`, holding back a trailing CR or partial character for the next piece.
    #[must_use]
    pub fn feed(&mut self, data: &[u8]) -> String {
        let mut whole = std::mem::take(&mut self.pending);
        whole.extend_from_slice(data);
        let ready = whole.len() - unfinished_tail(&whole);
        self.pending = whole.split_off(ready);
        escape(&whole)
    }

    /// The escaped text of whatever was held back, at the end of the stream.
    #[must_use]
    pub fn finish(&mut self) -> String {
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

fn push_printable(text: &str, out: &mut String) {
    let mut chars = text.chars().peekable();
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
}

fn escape(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    for chunk in data.utf8_chunks() {
        push_printable(chunk.valid(), &mut out);
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

const ESC: u8 = 0x1b;
/// The first byte of every C1 control's UTF-8 form.
const C1_LEAD: u8 = 0xc2;
/// The second byte of ST's UTF-8 form.
const C1_ST: u8 = 0x9c;
/// The second bytes of the UTF-8 forms of DCS, SOS, OSC, PM and APC.
const C1_STRING_OPENERS: [u8; 5] = [0x90, 0x98, 0x9d, 0x9e, 0x9f];

/// Where [`ConsoleFilter`] is in the stream.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ConsoleState {
    #[default]
    Text,
    /// After a [`C1_LEAD`] in text, held back until the next byte tells what it starts.
    TextLead,
    AfterEsc,
    String,
    StringEsc,
    /// After a [`C1_LEAD`] in a string.
    StringLead,
}

/// Drops control strings from an interactive console's output, across reads.
///
/// OSC, DCS, SOS, PM and APC strings set the title or clipboard, query the
/// terminal, or pass through it, so none reaches the host's terminal, opened
/// by ESC and a letter or by the one C1 character a UTF-8 terminal takes for
/// the pair. A string ends at BEL, ST (ESC \\ or its C1 character), CAN or
/// SUB, or at an ESC that starts another escape. CSI sequences and other
/// escapes pass, so line editing, colours, cursor position reports
/// (ESC [ 6 n) and full-screen programs in the guest still work.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ConsoleFilter {
    state: ConsoleState,
}

impl ConsoleFilter {
    /// `data` with control strings removed, keeping state for the next read.
    #[must_use]
    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        if self.state == ConsoleState::Text && !data.iter().any(|b| matches!(*b, ESC | C1_LEAD)) {
            return data.to_vec();
        }
        let mut out = Vec::with_capacity(data.len() + 1);
        for &byte in data {
            // The byte after an ESC or a C1 lead inside a string, or after a
            // C1 lead in text, first settles what that one was.
            match self.state {
                ConsoleState::StringEsc if byte == b'\\' => {
                    self.state = ConsoleState::Text;
                    continue;
                }
                // Any other byte after the ESC starts a new escape.
                ConsoleState::StringEsc => self.state = ConsoleState::AfterEsc,
                ConsoleState::StringLead if byte == C1_ST => {
                    self.state = ConsoleState::Text;
                    continue;
                }
                ConsoleState::StringLead => self.state = ConsoleState::String,
                ConsoleState::TextLead if C1_STRING_OPENERS.contains(&byte) => {
                    self.state = ConsoleState::String;
                    continue;
                }
                ConsoleState::TextLead => {
                    out.push(C1_LEAD);
                    self.state = ConsoleState::Text;
                }
                _ => {}
            }
            match self.state {
                ConsoleState::Text if byte == ESC => self.state = ConsoleState::AfterEsc,
                ConsoleState::Text if byte == C1_LEAD => self.state = ConsoleState::TextLead,
                ConsoleState::Text => out.push(byte),
                // OSC, DCS, SOS, PM and APC.
                ConsoleState::AfterEsc if b"]PX^_".contains(&byte) => {
                    self.state = ConsoleState::String;
                }
                ConsoleState::AfterEsc if byte == ESC => out.push(ESC),
                ConsoleState::AfterEsc if byte == C1_LEAD => {
                    out.push(ESC);
                    self.state = ConsoleState::TextLead;
                }
                ConsoleState::AfterEsc => {
                    out.extend_from_slice(&[ESC, byte]);
                    self.state = ConsoleState::Text;
                }
                ConsoleState::String if byte == ESC => self.state = ConsoleState::StringEsc,
                ConsoleState::String if byte == C1_LEAD => self.state = ConsoleState::StringLead,
                // BEL ends an OSC; CAN and SUB abort any string.
                ConsoleState::String if matches!(byte, 0x07 | 0x18 | 0x1a) => {
                    self.state = ConsoleState::Text;
                }
                ConsoleState::String
                | ConsoleState::StringEsc
                | ConsoleState::StringLead
                | ConsoleState::TextLead => {}
            }
        }
        out
    }
}

/// SGR colours pontoon marks its reports with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Colour {
    /// Healthy: running, ok.
    Good,
    /// Needs a look: missing, orphaned, a warning.
    Warn,
    /// Failed or stopped.
    Err,
    /// A name to pick out.
    Hi,
    /// A heading.
    Bold,
}

impl Colour {
    const fn code(self) -> &'static str {
        match self {
            Self::Good => "32",
            Self::Warn => "33",
            Self::Err => "31",
            Self::Hi => "36",
            Self::Bold => "1",
        }
    }

    /// `text` in this colour when stdout is a terminal, else as is.
    #[must_use]
    pub fn paint(self, text: &str) -> String {
        if stdout_is_tty() {
            format!("\x1b[{}m{text}\x1b[0m", self.code())
        } else {
            text.to_owned()
        }
    }
}

fn stdout_is_tty() -> bool {
    static TTY: OnceLock<bool> = OnceLock::new();
    // SAFETY: isatty only inspects the descriptor.
    *TTY.get_or_init(|| unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytewise(data: &[u8]) -> String {
        let mut escaper = Escaper::default();
        let mut out: String = data.iter().map(|byte| escaper.feed(&[*byte])).collect();
        out.push_str(&escaper.finish());
        out
    }

    #[test]
    fn printable_escapes_controls_but_keeps_lines_and_tabs() {
        let text = "ok\tcol\r\nnext\x1b[2J\x1b]0;t\x07\rspoof\u{9b}31m\x7f\n";
        let expected = "ok\tcol\nnext\\x1b[2J\\x1b]0;t\\x07\\x0dspoof\\x9b31m\\x7f\n";
        assert_eq!(printable(text), expected);
        assert_eq!(printable_bytes(text.as_bytes()), expected);
        assert_eq!(bytewise(text.as_bytes()), expected);
    }

    #[test]
    fn printable_keeps_unicode_text() {
        let text = "café → ✓ 🦀\n";
        assert_eq!(printable_bytes(text.as_bytes()), text);
        assert_eq!(bytewise(text.as_bytes()), text);
    }

    #[test]
    fn printable_escapes_bytes_that_are_not_utf8() {
        assert_eq!(
            printable_bytes(b"a\x9bb\xff\xe2\x86"),
            "a\\x9bb\\xff\\xe2\\x86"
        );
        assert_eq!(bytewise(b"a\x9bb\xff\xe2\x86"), "a\\x9bb\\xff\\xe2\\x86");
    }

    #[test]
    fn a_lone_cr_at_the_end_is_escaped() {
        assert_eq!(printable_bytes(b"x\r"), "x\\x0d");
    }

    fn console_whole(data: &[u8]) -> Vec<u8> {
        ConsoleFilter::default().feed(data)
    }

    fn console_bytewise(data: &[u8]) -> Vec<u8> {
        let mut filter = ConsoleFilter::default();
        data.iter().flat_map(|byte| filter.feed(&[*byte])).collect()
    }

    /// `data` filtered whole, byte by byte, and split at every point, each of which must agree.
    fn console(data: &[u8]) -> Vec<u8> {
        let whole = console_whole(data);
        assert_eq!(console_bytewise(data), whole, "byte by byte: {data:?}");
        for split in 0..=data.len() {
            let mut filter = ConsoleFilter::default();
            let mut out = filter.feed(&data[..split]);
            out.extend(filter.feed(&data[split..]));
            assert_eq!(out, whole, "split at {split}: {data:?}");
        }
        whole
    }

    #[test]
    fn console_passes_other_escapes() {
        let text = b"\x1b7\x1b8\x1bc\x1b(B\x1b=\x1bM";
        assert_eq!(console(text), text);
    }

    #[test]
    fn console_drops_an_osc_ended_by_bel_or_st() {
        assert_eq!(console(b"a\x1b]0;title\x07b"), b"ab");
        assert_eq!(console(b"a\x1b]52;c;cGF3bmVk\x1b\\b"), b"ab");
    }

    #[test]
    fn console_drops_dcs_sos_pm_and_apc() {
        for opener in *b"PX^_" {
            let mut data = b"a\x1b".to_vec();
            data.push(opener);
            data.extend_from_slice(b"+q544e\x1b\\b");
            assert_eq!(console(&data), b"ab", "opener {}", char::from(opener));
        }
    }

    #[test]
    fn console_can_and_sub_abort_a_string() {
        assert_eq!(console(b"a\x1b]0;t\x18b"), b"ab");
        assert_eq!(console(b"a\x1bPq\x1ab"), b"ab");
    }

    #[test]
    fn console_new_escape_ends_a_string_and_passes() {
        assert_eq!(console(b"a\x1b]0;t\x1b[6nb"), b"a\x1b[6nb");
        assert_eq!(console(b"\x1b]0;t\x1b]0;u\x07x"), b"x");
    }

    #[test]
    fn console_an_unended_string_drops_everything_after_it() {
        let mut filter = ConsoleFilter::default();
        assert_eq!(filter.feed(b"a\x1b]0;tit"), b"a");
        assert_eq!(filter.feed(b"le\r\nmore"), b"");
        assert_eq!(filter.feed(b"\x07z"), b"z");
    }

    #[test]
    fn console_drops_strings_opened_by_a_c1_character() {
        for opener in ['\u{90}', '\u{98}', '\u{9d}', '\u{9e}', '\u{9f}'] {
            for end in ["\u{9c}", "\x1b\\", "\x18"] {
                let text = format!("a{opener}52;c;cGF3bmVk{end}b");
                assert_eq!(console(text.as_bytes()), b"ab", "{text:?}");
            }
        }
        assert_eq!(console("a\u{9d}0;title\x07b".as_bytes()), b"ab");
        assert_eq!(console("a\x1b]0;title\u{9c}b".as_bytes()), b"ab");
        assert_eq!(console("a\u{9d}0;t\x1b[6nb".as_bytes()), b"a\x1b[6nb");
        assert_eq!(console("a\u{9d}0;é©\u{9d}t\u{9c}b".as_bytes()), b"ab");
    }

    #[test]
    fn console_passes_text_and_other_controls_that_share_the_c1_lead_byte() {
        for text in [
            "caf\u{e9} \u{a9} \u{a0}\u{bf} \u{9b}31m \u{9c} ok",
            "\x1b\u{a9}\x1b[0m",
            "\u{a9}\x1b[0m\u{a9}\u{a9}",
        ] {
            assert_eq!(console(text.as_bytes()), text.as_bytes(), "{text:?}");
        }
        assert_eq!(console(b"a\xc2\xc2\x9d0;t\x07b\xc2z"), b"a\xc2b\xc2z");
        assert_eq!(console("\x1b\u{9d}0;t\x07x".as_bytes()), b"\x1bx");
    }

    #[test]
    fn console_doubled_esc_passes_one_and_keeps_the_next() {
        assert_eq!(console(b"\x1b\x1b[A"), b"\x1b\x1b[A");
        assert_eq!(console(b"\x1b\x1b]0;t\x07x"), b"\x1bx");
    }
}
