//! POSIX shell quoting for command lines run in the guest, as Python's `shlex`.

use std::borrow::Cow;

fn is_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&byte)
}

/// `word` as one shell word: unchanged when it holds only characters no shell
/// treats specially, otherwise in single quotes.
#[must_use]
pub fn quote(word: &[u8]) -> Cow<'_, [u8]> {
    if !word.is_empty() && word.iter().copied().all(is_safe) {
        return Cow::Borrowed(word);
    }
    let mut out = Vec::with_capacity(word.len() + 2);
    out.push(b'\'');
    for &byte in word {
        if byte == b'\'' {
            out.extend_from_slice(b"'\"'\"'");
        } else {
            out.push(byte);
        }
    }
    out.push(b'\'');
    Cow::Owned(out)
}

/// `words` quoted apart and joined by spaces.
#[must_use]
pub fn join<'a>(words: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, word) in words.into_iter().enumerate() {
        if index > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(&quote(word));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_leaves_safe_words_and_quotes_the_rest() {
        assert_eq!(&*quote(b"/etc/app.conf"), b"/etc/app.conf");
        assert_eq!(
            &*quote(b"http://127.0.0.1:80/a-b_c"),
            b"http://127.0.0.1:80/a-b_c"
        );
        assert_eq!(&*quote(b""), b"''");
        assert_eq!(&*quote(b"a b"), b"'a b'");
        assert_eq!(&*quote(b"it's"), b"'it'\"'\"'s'");
        assert_eq!(&*quote(b"$HOME"), b"'$HOME'");
        assert_eq!(&*quote("café".as_bytes()), "'café'".as_bytes());
    }

    #[test]
    fn join_quotes_each_word() {
        let words: [&[u8]; 4] = [b"printf", b"%s\n", b"a b", b"$HOME"];
        assert_eq!(join(words), b"printf '%s\n' 'a b' '$HOME'");
    }
}
