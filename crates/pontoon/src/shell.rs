//! Words made safe to pass through a POSIX shell.

/// `word` as one POSIX shell word: as is when it holds only characters no shell
/// treats specially, else single-quoted, as Python's `shlex.quote` does.
#[must_use]
pub fn shell_quote(word: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c);
    if !word.is_empty() && word.chars().all(safe) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r#"'"'"'"#))
    }
}

#[cfg(test)]
mod tests {
    use super::shell_quote;

    #[test]
    fn quotes_only_what_the_shell_would_read_specially() {
        assert_eq!(
            shell_quote("http://127.0.0.1:80/a-b_c"),
            "http://127.0.0.1:80/a-b_c"
        );
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("$HOME"), "'$HOME'");
        assert_eq!(shell_quote("it's"), r#"'it'"'"'s'"#);
    }
}
