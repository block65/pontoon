//! Compose's dotenv format, for `.env` and `env_file`.

use anyhow::{Result, anyhow, bail};

use crate::interpolate::{Lookup, interpolate};
use crate::yaml::repr_str;

/// Variables in the order a dotenv file first sets them.
pub type Vars = Vec<(String, String)>;

/// Set `key` in `vars`: in place when present, appended otherwise.
pub fn set_var(vars: &mut Vars, key: &str, value: String) {
    match vars.iter_mut().find(|(k, _)| k == key) {
        Some(entry) => entry.1 = value,
        None => vars.push((key.to_owned(), value)),
    }
}

/// Parse compose's dotenv format.
///
/// `KEY=VALUE` per line, an optional `export ` prefix, `#` comments (inline
/// only after whitespace when unquoted). Single quotes are literal; double
/// quotes take `\n \r \t \\ \" \$` escapes; both may span lines. Unquoted
/// and double-quoted values are interpolated against the keys above them,
/// then `lookup`. A bare `KEY` takes its value from `lookup` and is skipped if
/// that has none.
///
/// # Errors
/// A line that is not `KEY=VALUE`, an unterminated quote, text after a
/// closing quote, or a value that fails to interpolate; each names `source` and the line.
pub fn parse_dotenv(text: &str, lookup: Lookup<'_>, source: &str) -> Result<Vars> {
    let lines = split_lines(text);
    let mut values: Vars = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let lineno = i + 1;
        let mut line = lines[i].trim();
        i += 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("export ")
            .or_else(|| line.strip_prefix("export\t"))
        {
            line = rest.trim_start();
        }
        let (key, rest) = match line.split_once('=') {
            Some((key, rest)) => (key.trim(), Some(rest)),
            None => (line.trim(), None),
        };
        if key.is_empty() || key.chars().any(char::is_whitespace) {
            bail!(
                "{source}:{lineno}: expected KEY=VALUE, got {}",
                repr_str(lines[lineno - 1])
            );
        }
        let Some(rest) = rest else {
            if let Some(inherited) = lookup(key) {
                set_var(&mut values, key, inherited);
            }
            continue;
        };
        let rest = rest.trim_start();
        let resolve = |name: &str| {
            values
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .or_else(|| lookup(name))
        };
        let value = match rest.chars().next() {
            Some(quote @ ('\'' | '"')) => {
                let mut body = rest[1..].to_owned();
                let end = loop {
                    let end = closing_quote(&body, quote);
                    if end.is_some() || i >= lines.len() {
                        break end;
                    }
                    body.push('\n');
                    body.push_str(lines[i]);
                    i += 1;
                };
                let Some(end) = end else {
                    bail!("{source}:{lineno}: unterminated {quote} quote");
                };
                let trailing = body[end + 1..].trim();
                if !trailing.is_empty() && !trailing.starts_with('#') {
                    bail!(
                        "{source}:{lineno}: unexpected {} after closing quote",
                        repr_str(trailing)
                    );
                }
                let raw = &body[..end];
                if quote == '\'' {
                    Ok(raw.to_owned())
                } else {
                    interpolate(&unescape_double(raw), &resolve, None)
                }
            }
            _ => interpolate(strip_comment(rest).trim_end(), &resolve, None),
        };
        let value = value.map_err(|error| {
            let message = error.to_string();
            if message.starts_with(source) {
                anyhow!(message)
            } else {
                anyhow!("{source}:{lineno}: {message}")
            }
        })?;
        set_var(&mut values, key, value);
    }
    Ok(values)
}

/// `text` split into lines at `\n`, `\r\n`, `\r` and the other Unicode line breaks, which are dropped.
fn split_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let is_break = matches!(
            c,
            '\n' | '\r'
                | '\x0b'
                | '\x0c'
                | '\x1c'
                | '\x1d'
                | '\x1e'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if !is_break {
            continue;
        }
        lines.push(&text[start..i]);
        start = i + c.len_utf8();
        if c == '\r' && chars.peek().is_some_and(|&(_, next)| next == '\n') {
            chars.next();
            start += 1;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// An unquoted value up to a `#` that follows whitespace.
fn strip_comment(value: &str) -> &str {
    let mut previous_space = false;
    for (i, c) in value.char_indices() {
        if c == '#' && previous_space {
            // The whitespace before the `#` goes too.
            let space = value[..i].chars().next_back().map_or(0, char::len_utf8);
            return &value[..i - space];
        }
        previous_space = c.is_whitespace();
    }
    value
}

/// Byte index of the quote closing `body`; in double quotes a backslash escapes the next character.
fn closing_quote(body: &str, quote: char) -> Option<usize> {
    let mut chars = body.char_indices();
    while let Some((i, c)) = chars.next() {
        if quote == '"' && c == '\\' {
            chars.next();
            continue;
        }
        if c == quote {
            return Some(i);
        }
    }
    None
}

/// Resolve backslash escapes, leaving `\$` as `$$` so interpolation keeps it literal.
fn unescape_double(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let escaped = match chars.peek() {
                Some('n') => Some("\n"),
                Some('r') => Some("\r"),
                Some('t') => Some("\t"),
                Some('\\') => Some("\\"),
                Some('"') => Some("\""),
                Some('$') => Some("$$"),
                _ => None,
            };
            if let Some(escaped) = escaped {
                out.push_str(escaped);
                chars.next();
                continue;
            }
        }
        out.push(c);
    }
    out
}
