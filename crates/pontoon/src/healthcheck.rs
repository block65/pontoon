//! Healthchecks: a guest command and how often, how long and how many times to try it.

use anyhow::{Result, bail};

use crate::shell;
use crate::yaml::{Kind, Map, Node, Scalar};

/// Seconds in a duration: `5s`, `1m`, `1m30s`, or a plain number of seconds; never negative.
#[must_use]
pub fn parse_duration(value: &Node) -> Option<f64> {
    let Node::Scalar(scalar) = value else {
        return None;
    };
    let seconds = match scalar.kind {
        // REASON: durations are seconds; any i64 a person writes fits an f64 exactly enough.
        #[allow(clippy::cast_precision_loss)]
        Kind::Int(seconds) => seconds as f64,
        Kind::Float(seconds) => seconds,
        Kind::Bool(_) | Kind::Null => return None,
        Kind::Str => {
            let text = scalar.text.trim().to_lowercase();
            match minutes_seconds(&text) {
                Some(seconds) => seconds,
                None if text.bytes().all(|b| b.is_ascii_digit() || b == b'.') => {
                    text.parse().ok()?
                }
                None => return None,
            }
        }
    };
    (seconds.is_finite() && seconds >= 0.0).then_some(seconds)
}

/// `(\d+m)?(\d+s)?` with at least one part.
fn minutes_seconds(text: &str) -> Option<f64> {
    let (minutes, rest) = match text.split_once('m') {
        Some((minutes, rest)) => (Some(minutes), rest),
        None => (None, text),
    };
    let seconds = match rest {
        "" => None,
        _ => Some(rest.strip_suffix('s')?),
    };
    if minutes.is_none() && seconds.is_none() {
        return None;
    }
    let number = |digits: Option<&str>| -> Option<f64> {
        match digits {
            None => Some(0.0),
            Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
                digits.parse().ok()
            }
            Some(_) => None,
        }
    };
    Some(number(minutes)? * 60.0 + number(seconds)?)
}

/// A whole number: an integer, a float truncated toward zero, a boolean as 0 or 1, or a
/// string of digits with surrounding whitespace.
fn parse_count(value: &Node) -> Option<i64> {
    let Node::Scalar(scalar) = value else {
        return None;
    };
    match scalar.kind {
        Kind::Int(count) => Some(count),
        // REASON: a fractional count drops its fraction, toward zero.
        #[allow(clippy::cast_possible_truncation)]
        Kind::Float(count) if count.is_finite() => Some(count.trunc() as i64),
        Kind::Bool(flag) => Some(i64::from(flag)),
        Kind::Str => scalar.text.trim().parse().ok(),
        _ => None,
    }
}

/// The shell command a healthcheck's `test` runs, as compose reads it, or `None` for `["NONE"]`.
///
/// A string and `["CMD-SHELL", command]` run through the guest's shell as written;
/// `["CMD", program, args...]` runs that argv, so its words are quoted for the shell.
fn test_command(vm: &str, test: &Node) -> Result<Option<String>> {
    let malformed = || {
        anyhow::anyhow!(
            "{vm}: healthcheck test must be a shell command, [\"CMD\", program, args...], \
             [\"CMD-SHELL\", command] or [\"NONE\"], got {}",
            test.repr()
        )
    };
    match test {
        Node::Scalar(Scalar { kind, text }) if *kind != Kind::Null => Ok(Some(text.clone())),
        Node::Seq(words) => {
            let words = words
                .iter()
                .map(Node::scalar_text)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(malformed)?;
            match words.split_first() {
                // Quoting valid UTF-8 adds only ASCII, so the lossy decode loses nothing.
                Some((&"CMD", argv)) if !argv.is_empty() => Ok(Some(
                    String::from_utf8_lossy(&shell::join(argv.iter().map(|word| word.as_bytes())))
                        .into_owned(),
                )),
                Some((&"CMD-SHELL", [command])) => Ok(Some((*command).to_owned())),
                Some((&"NONE", [])) => Ok(None),
                _ => Err(malformed()),
            }
        }
        _ => Err(malformed()),
    }
}

/// `hc[key]`, or `default` when it is absent, as seconds.
fn set_duration(vm: &str, hc: &mut Map, key: &str, default: &str) -> Result<()> {
    let value = hc
        .get(key)
        .cloned()
        .unwrap_or_else(|| Node::string(default));
    let Some(seconds) = parse_duration(&value) else {
        bail!(
            "{vm}: healthcheck {key} {} is not a duration like 30s, 2m or 1m30s",
            value.repr()
        );
    };
    hc.set(key, Node::number(seconds));
    Ok(())
}

/// Normalise every healthcheck: `test` to one command, durations to seconds, defaults filled in.
///
/// # Errors
/// A healthcheck without `test`, a duration or retry count that does not
/// parse, or fewer than one retry.
pub fn normalize_healthchecks(services: &mut Map) -> Result<()> {
    for (vm, svc) in services.iter_mut() {
        let vm = vm.to_text();
        let Some(svc) = svc.as_map_mut() else {
            continue;
        };
        let Some(hc) = svc.get_mut("healthcheck") else {
            continue;
        };
        if hc.is_null() {
            continue;
        }
        let Some(hc) = hc.as_map_mut() else {
            bail!("{vm}: healthcheck must be a mapping, got {}", hc.repr());
        };
        let Some(test) = hc.get("test") else {
            bail!("{vm}: healthcheck requires 'test'");
        };
        let Some(test) = test_command(&vm, test)? else {
            // ["NONE"] disables the healthcheck, as in compose.
            svc.remove("healthcheck");
            continue;
        };
        hc.set("test", Node::string(test));
        for (key, default) in [("interval", "10s"), ("timeout", "5s")] {
            set_duration(&vm, hc, key, default)?;
        }
        let retries = match hc.get("retries") {
            None => 3,
            Some(retries) => parse_count(retries).ok_or_else(|| {
                anyhow::anyhow!(
                    "{vm}: healthcheck retries must be a whole number, got {}",
                    retries.repr()
                )
            })?,
        };
        if retries < 1 {
            bail!("{vm}: healthcheck retries must be at least 1, got {retries}");
        }
        hc.set("retries", Node::int(retries));
        set_duration(&vm, hc, "start_period", "0s")?;
    }
    Ok(())
}
