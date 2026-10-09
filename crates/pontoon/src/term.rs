//! Guest output made safe for the host's terminal, and colour for pontoon's own reports.

use std::fmt::Write as _;
use std::sync::OnceLock;

/// `text` with CRLF made LF and each control character a terminal would act on
/// shown as a `\xNN` escape: C0 controls but newline and tab, DEL, and C1 controls.
#[must_use]
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' && chars.peek() == Some(&'\n') {
            continue;
        }
        let code = u32::from(c);
        if matches!(code, 0x00..=0x08 | 0x0b..=0x1f | 0x7f..=0x9f) {
            let _ = write!(out, "\\x{code:02x}");
        } else {
            out.push(c);
        }
    }
    out
}

/// Bytes a guest wrote, decoded as UTF-8 with each invalid sequence replaced, then made [`printable`].
#[must_use]
pub fn printable_bytes(bytes: &[u8]) -> String {
    printable(&String::from_utf8_lossy(bytes))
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
