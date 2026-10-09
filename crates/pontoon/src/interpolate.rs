//! Compose-style `${VAR}` interpolation.

use std::collections::BTreeSet;

use anyhow::{Result, bail};

use crate::yaml::{Kind, Map, Node, py_repr_str};

/// Where interpolation reads variables from.
pub type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Expand `$VAR`, `${VAR}` and the compose modifiers in `text`; `$$` is a literal `$`.
///
/// `${VAR:-d}` / `${VAR-d}` default when unset or empty / unset, `${VAR:?m}` /
/// `${VAR?m}` fail likewise, `${VAR:+r}` / `${VAR+r}` replace when set and
/// non-empty / set. Defaults and replacements may hold further `${...}`. A
/// variable with no value and no modifier becomes an empty string and its
/// name is added to `unset`, which compose reports as a warning.
///
/// # Errors
/// A `$` that starts no variable, an unterminated `${`, or a `?` variable without a value.
pub fn interpolate(
    text: &str,
    lookup: Lookup<'_>,
    unset: Option<&mut BTreeSet<String>>,
) -> Result<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut expander = Expander {
        text,
        chars: &chars,
        lookup,
    };
    let (out, _) = expander.expand(0, unset, false)?;
    Ok(out)
}

struct Expander<'a> {
    text: &'a str,
    chars: &'a [char],
    lookup: Lookup<'a>,
}

fn is_name_start(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic()
}

fn is_name_char(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}

impl Expander<'_> {
    fn name_at(&self, i: usize) -> Option<(String, usize)> {
        if !self.chars.get(i).is_some_and(|&c| is_name_start(c)) {
            return None;
        }
        let end = i + self.chars[i..]
            .iter()
            .take_while(|&&c| is_name_char(c))
            .count();
        Some((self.chars[i..end].iter().collect(), end))
    }

    fn get(&self, name: &str, unset: Option<&mut BTreeSet<String>>) -> String {
        if let Some(value) = (self.lookup)(name) {
            value
        } else {
            if let Some(unset) = unset {
                unset.insert(name.to_owned());
            }
            String::new()
        }
    }

    /// Expand from `i` to the end, or to the `}` closing an enclosing `${` when `braced`.
    fn expand(
        &mut self,
        mut i: usize,
        mut unset: Option<&mut BTreeSet<String>>,
        braced: bool,
    ) -> Result<(String, usize)> {
        let mut out = String::new();
        while i < self.chars.len() {
            let c = self.chars[i];
            if braced && c == '}' {
                return Ok((out, i + 1));
            }
            if c != '$' {
                out.push(c);
                i += 1;
                continue;
            }
            match self.chars.get(i + 1) {
                Some('$') => {
                    out.push('$');
                    i += 2;
                }
                Some('{') => {
                    let (value, next) = self.braced(i + 2, unset.as_deref_mut())?;
                    out.push_str(&value);
                    i = next;
                }
                _ => {
                    let Some((name, end)) = self.name_at(i + 1) else {
                        bail!(
                            "invalid interpolation format in {}: escape a literal $ as $$",
                            py_repr_str(self.text)
                        );
                    };
                    out.push_str(&self.get(&name, unset.as_deref_mut()));
                    i = end;
                }
            }
        }
        if braced {
            bail!("unterminated ${{ in {}", py_repr_str(self.text));
        }
        Ok((out, i))
    }

    fn braced(
        &mut self,
        i: usize,
        unset: Option<&mut BTreeSet<String>>,
    ) -> Result<(String, usize)> {
        let Some((name, i)) = self.name_at(i) else {
            bail!(
                "invalid interpolation format in {}: bad variable name after ${{",
                py_repr_str(self.text)
            );
        };
        if self.chars.get(i) == Some(&'}') {
            return Ok((self.get(&name, unset), i + 1));
        }
        let rest: String = self.chars[i..self.chars.len().min(i + 2)].iter().collect();
        let Some(op) = [":-", ":?", ":+", "-", "?", "+"]
            .into_iter()
            .find(|op| rest.starts_with(op))
        else {
            let unexpected: String = self.chars.get(i).map(char::to_string).unwrap_or_default();
            bail!(
                "invalid interpolation format in {}: unexpected {} in ${{{name}",
                py_repr_str(self.text),
                py_repr_str(&unexpected)
            );
        };
        // The operand is expanded whichever branch is taken, so a malformed one is
        // an error even while unused; its unset variables count only if it is used.
        let mut operand_unset = BTreeSet::new();
        let (operand, end) = self.expand(i + op.len(), Some(&mut operand_unset), true)?;
        let value = (self.lookup)(&name);
        let present = value
            .as_ref()
            .is_some_and(|value| !value.is_empty() || !op.starts_with(':'));
        let used = (op.ends_with('-') && !present) || (op.ends_with('+') && present);
        if used && let Some(unset) = unset {
            unset.extend(operand_unset);
        }
        let result = match (op.chars().last(), value) {
            (Some('-'), Some(value)) if present => value,
            (Some('-'), _) => operand,
            (Some('?'), Some(value)) if present => value,
            (Some('?'), _) => bail!("required variable {name} is missing a value: {operand}"),
            _ if present => operand,
            _ => String::new(),
        };
        Ok((result, end))
    }
}

/// Interpolate every string in a parsed YAML tree; keys are left as written, as compose does.
///
/// # Errors
/// The first string that fails to interpolate, prefixed with its place in the tree.
pub fn interpolate_tree(
    node: &mut Node,
    lookup: Lookup<'_>,
    unset: &mut BTreeSet<String>,
    place: &str,
) -> Result<()> {
    match node {
        Node::Map(map) => interpolate_map(map, lookup, unset, place)?,
        Node::Seq(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                interpolate_tree(item, lookup, unset, &format!("{place}[{i}]"))?;
            }
        }
        Node::Scalar(scalar) if scalar.kind == Kind::Str => {
            scalar.text = match interpolate(&scalar.text, lookup, Some(unset)) {
                Ok(text) => text,
                Err(error) => bail!("{place}: {error}"),
            };
        }
        Node::Scalar(_) => {}
    }
    Ok(())
}

/// [`interpolate_tree`] over a mapping's values.
///
/// # Errors
/// As [`interpolate_tree`].
pub fn interpolate_map(
    map: &mut Map,
    lookup: Lookup<'_>,
    unset: &mut BTreeSet<String>,
    place: &str,
) -> Result<()> {
    for (key, value) in map.iter_mut() {
        let key = key.py_str();
        let place = if place.is_empty() {
            key
        } else {
            format!("{place}.{key}")
        };
        interpolate_tree(value, lookup, unset, &place)?;
    }
    Ok(())
}

/// The warnings compose prints for variables interpolated as blank, in name order.
#[must_use]
pub fn unset_warnings(unset: &BTreeSet<String>) -> Vec<String> {
    unset
        .iter()
        .map(|name| format!("the \"{name}\" variable is not set, defaulting to a blank string"))
        .collect()
}
