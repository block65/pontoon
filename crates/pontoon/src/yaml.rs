//! YAML documents as an ordered tree.
//!
//! Scalars resolve by the YAML 1.2 core schema, so `yes` and `on` are strings,
//! and every scalar keeps its source text: a field pontoon reads as a string
//! (`alpine: 3.20`, an environment value) takes what was written, not the
//! number it would resolve to. Mapping order is the file's order: service
//! order numbers MACs, TAPs and vsock CIDs. A merge key (`<<`) brings in the
//! entries of the mappings it names; the mapping's own entries override them.

use std::collections::HashMap;
use std::fmt::Write as _;

use anyhow::{Result, anyhow, bail};
use saphyr_parser::{Event, Parser, ScalarStyle, Span, Tag};

/// What a scalar resolved to.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    /// `~`, `null`, or nothing at all.
    Null,
    /// `true` or `false`, in any of the core schema's spellings.
    Bool(bool),
    /// A decimal, octal (`0o`) or hex (`0x`) integer.
    Int(i64),
    /// A float, `.inf` or `.nan` included.
    Float(f64),
    /// Anything else, and every quoted or block scalar.
    Str,
}

/// A scalar: the text written for it and what that resolved to.
#[derive(Debug, Clone, PartialEq)]
pub struct Scalar {
    /// The scalar's content as written (after YAML unquoting and folding).
    pub text: String,
    /// What the text resolved to.
    pub kind: Kind,
}

/// A YAML node.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    /// A scalar.
    Scalar(Scalar),
    /// A sequence.
    Seq(Vec<Node>),
    /// A mapping.
    Map(Map),
}

/// A mapping in insertion order. Keys may be any node, as YAML allows.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Map {
    entries: Vec<(Node, Node)>,
}

impl Scalar {
    /// A string scalar.
    #[must_use]
    pub fn string(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind: Kind::Str,
        }
    }
}

impl Node {
    /// A string node.
    #[must_use]
    pub fn string(text: impl Into<String>) -> Self {
        Node::Scalar(Scalar::string(text))
    }

    /// A null node.
    #[must_use]
    pub fn null() -> Self {
        Node::Scalar(Scalar {
            text: String::new(),
            kind: Kind::Null,
        })
    }

    /// A boolean node.
    #[must_use]
    pub fn bool(value: bool) -> Self {
        Node::Scalar(Scalar {
            text: value.to_string(),
            kind: Kind::Bool(value),
        })
    }

    /// An integer node.
    #[must_use]
    pub fn int(value: i64) -> Self {
        Node::Scalar(Scalar {
            text: value.to_string(),
            kind: Kind::Int(value),
        })
    }

    /// A number node: an integer when whole, else a float.
    #[must_use]
    pub fn number(value: f64) -> Self {
        // REASON: whole values within i64 range convert exactly.
        #[allow(clippy::cast_possible_truncation)]
        if value.fract() == 0.0 && value.abs() < 9.0e15 {
            Node::int(value as i64)
        } else {
            Node::Scalar(Scalar {
                text: value.to_string(),
                kind: Kind::Float(value),
            })
        }
    }

    /// The string value, for a string scalar only.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Node::Scalar(Scalar {
                text,
                kind: Kind::Str,
            }) => Some(text),
            _ => None,
        }
    }

    /// The text written for any scalar.
    #[must_use]
    pub fn scalar_text(&self) -> Option<&str> {
        match self {
            Node::Scalar(scalar) => Some(&scalar.text),
            _ => None,
        }
    }

    /// The mapping, if this is one.
    #[must_use]
    pub fn as_map(&self) -> Option<&Map> {
        match self {
            Node::Map(map) => Some(map),
            _ => None,
        }
    }

    /// The mapping, mutably, if this is one.
    pub fn as_map_mut(&mut self) -> Option<&mut Map> {
        match self {
            Node::Map(map) => Some(map),
            _ => None,
        }
    }

    /// Whether this is a null scalar.
    #[must_use]
    pub fn is_null(&self) -> bool {
        matches!(
            self,
            Node::Scalar(Scalar {
                kind: Kind::Null,
                ..
            })
        )
    }

    /// The boolean value, for a boolean scalar only.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Node::Scalar(Scalar {
                kind: Kind::Bool(value),
                ..
            }) => Some(*value),
            _ => None,
        }
    }

    /// Whether the node counts as set: null, false, zero and empty are not.
    #[must_use]
    pub fn truthy(&self) -> bool {
        match self {
            Node::Scalar(scalar) => match scalar.kind {
                Kind::Null => false,
                Kind::Bool(value) => value,
                Kind::Int(value) => value != 0,
                Kind::Float(value) => value != 0.0,
                Kind::Str => !scalar.text.is_empty(),
            },
            Node::Seq(items) => !items.is_empty(),
            Node::Map(map) => !map.is_empty(),
        }
    }

    /// Whether two nodes are the same mapping key.
    #[must_use]
    pub fn same_key(&self, other: &Node) -> bool {
        match (self, other) {
            (Node::Scalar(left), Node::Scalar(right)) => match (left.kind, right.kind) {
                (Kind::Str, Kind::Str) => left.text == right.text,
                (Kind::Str, _) | (_, Kind::Str) => false,
                // REASON: two float keys are the same key only when exactly equal.
                #[allow(clippy::float_cmp)]
                (Kind::Float(left), Kind::Float(right)) => left == right,
                (left, right) => left == right,
            },
            _ => self == other,
        }
    }

    /// The node as text: a string as is, anything else as [`Node::repr`] shows it.
    #[must_use]
    pub fn to_text(&self) -> String {
        match self.as_str() {
            Some(text) => text.to_owned(),
            None => self.repr(),
        }
    }

    /// The node as messages quote it: strings quoted, `None`, `True` and `False` for null and
    /// booleans, `[...]` and `{...}` for collections.
    #[must_use]
    pub fn repr(&self) -> String {
        let mut out = String::new();
        self.write_repr(&mut out);
        out
    }

    fn write_repr(&self, out: &mut String) {
        match self {
            Node::Scalar(scalar) => match scalar.kind {
                Kind::Null => out.push_str("None"),
                Kind::Bool(true) => out.push_str("True"),
                Kind::Bool(false) => out.push_str("False"),
                Kind::Int(value) => {
                    let _ = write!(out, "{value}");
                }
                Kind::Float(value) => out.push_str(&repr_float(value)),
                Kind::Str => out.push_str(&repr_str(&scalar.text)),
            },
            Node::Seq(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    item.write_repr(out);
                }
                out.push(']');
            }
            Node::Map(map) => {
                out.push('{');
                for (i, (key, value)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    key.write_repr(out);
                    out.push_str(": ");
                    value.write_repr(out);
                }
                out.push('}');
            }
        }
    }

    /// The node as JSON, mapping keys as [`Map::to_json`] writes them.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        use serde_json::Value;
        match self {
            Node::Scalar(scalar) => match scalar.kind {
                Kind::Null => Value::Null,
                Kind::Bool(value) => Value::Bool(value),
                Kind::Int(value) => Value::from(value),
                Kind::Float(value) => {
                    serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number)
                }
                Kind::Str => Value::String(scalar.text.clone()),
            },
            Node::Seq(items) => Value::Array(items.iter().map(Node::to_json).collect()),
            Node::Map(map) => map.to_json(),
        }
    }

    /// The node as a mapping key's text, as [`Map::to_json`] writes it: a
    /// string as is, `null`, `true` and `false`, a number as [`Node::repr`]
    /// shows it, a collection quoted whole.
    #[must_use]
    pub fn key_text(&self) -> String {
        match self {
            Node::Scalar(scalar) => match scalar.kind {
                Kind::Null => "null".to_owned(),
                Kind::Bool(value) => value.to_string(),
                Kind::Int(value) => value.to_string(),
                Kind::Float(value) => repr_float(value),
                Kind::Str => scalar.text.clone(),
            },
            other => other.repr(),
        }
    }
}

impl Map {
    /// An empty mapping.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the mapping has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entries in order.
    pub fn iter(&self) -> impl Iterator<Item = (&Node, &Node)> {
        self.entries.iter().map(|(key, value)| (key, value))
    }

    /// Entries in order, values mutable.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&Node, &mut Node)> {
        self.entries.iter_mut().map(|(key, value)| (&*key, value))
    }

    /// Keys in order.
    pub fn keys(&self) -> impl Iterator<Item = &Node> {
        self.entries.iter().map(|(key, _)| key)
    }

    /// Keys that are strings, as strings, in order.
    pub fn str_keys(&self) -> impl Iterator<Item = &str> {
        self.keys().filter_map(Node::as_str)
    }

    /// The value under a string key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Node> {
        self.entries
            .iter()
            .find(|(k, _)| k.as_str() == Some(key))
            .map(|(_, value)| value)
    }

    /// The value under a string key, mutably.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Node> {
        self.entries
            .iter_mut()
            .find(|(k, _)| k.as_str() == Some(key))
            .map(|(_, value)| value)
    }

    /// Whether a string key is present.
    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Whether a key is present.
    #[must_use]
    pub fn contains_node(&self, key: &Node) -> bool {
        self.entries.iter().any(|(k, _)| k.same_key(key))
    }

    /// Position of a key.
    #[must_use]
    pub fn position(&self, key: &str) -> Option<usize> {
        self.entries
            .iter()
            .position(|(k, _)| k.as_str() == Some(key))
    }

    /// Set a key's value: in place when present, appended otherwise.
    pub fn insert(&mut self, key: Node, value: Node) {
        match self.entries.iter_mut().find(|(k, _)| k.same_key(&key)) {
            Some(entry) => entry.1 = value,
            None => self.entries.push((key, value)),
        }
    }

    /// Set a string key's value: in place when present, appended otherwise.
    pub fn set(&mut self, key: &str, value: Node) {
        self.insert(Node::string(key), value);
    }

    /// The mapping as a JSON object, each key as its [`Node::key_text`].
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::Value::Object(
            self.iter()
                .map(|(key, value)| (key.key_text(), value.to_json()))
                .collect(),
        )
    }

    /// Remove a string key, returning its value.
    pub fn remove(&mut self, key: &str) -> Option<Node> {
        let index = self.position(key)?;
        Some(self.entries.remove(index).1)
    }
}

impl FromIterator<(Node, Node)> for Map {
    fn from_iter<T: IntoIterator<Item = (Node, Node)>>(iter: T) -> Self {
        let mut map = Map::new();
        for (key, value) in iter {
            map.insert(key, value);
        }
        map
    }
}

/// A string quoted for a message: in single quotes, or double quotes when it holds a single
/// quote and no double one, with backslashes, the quote and control characters escaped.
#[must_use]
pub fn repr_str(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// A float for a message: whole values keep a `.0`, and `nan`, `inf` and `-inf` are spelled out.
fn repr_float(value: f64) -> String {
    if value.is_nan() {
        "nan".to_owned()
    } else if value.is_infinite() {
        if value > 0.0 { "inf" } else { "-inf" }.to_owned()
    } else if value.fract() == 0.0 && value.abs() < 1e16 {
        format!("{value:.1}")
    } else {
        value.to_string()
    }
}

/// Resolve a plain scalar by the YAML 1.2 core schema.
fn resolve_plain(text: &str) -> Kind {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Kind::Null,
        "true" | "True" | "TRUE" => return Kind::Bool(true),
        "false" | "False" | "FALSE" => return Kind::Bool(false),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return Kind::Float(f64::INFINITY);
        }
        "-.inf" | "-.Inf" | "-.INF" => return Kind::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return Kind::Float(f64::NAN),
        _ => {}
    }
    if let Some(int) = resolve_int(text) {
        return int;
    }
    if is_core_float(text)
        && let Ok(value) = text.parse::<f64>()
    {
        return Kind::Float(value);
    }
    Kind::Str
}

fn resolve_int(text: &str) -> Option<Kind> {
    let (radix, digits) = if let Some(octal) = text.strip_prefix("0o") {
        (8, octal)
    } else if let Some(hex) = text.strip_prefix("0x") {
        (16, hex)
    } else {
        let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
        if unsigned.is_empty() || !unsigned.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some(
            text.parse::<i64>()
                .map_or_else(|_| Kind::Float(text.parse().unwrap_or(f64::NAN)), Kind::Int),
        );
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    i64::from_str_radix(digits, radix).ok().map(Kind::Int)
}

/// `[-+]? ( \. [0-9]+ | [0-9]+ ( \. [0-9]* )? ) ( [eE] [-+]? [0-9]+ )?`
fn is_core_float(text: &str) -> bool {
    let bytes = text.strip_prefix(['-', '+']).unwrap_or(text).as_bytes();
    let digits = |from: usize| {
        bytes[from..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let mut i = digits(0);
    let whole = i;
    let mut fraction = 0;
    if bytes.get(i) == Some(&b'.') {
        fraction = digits(i + 1);
        i += 1 + fraction;
    }
    if whole == 0 && fraction == 0 {
        return false;
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'-' | b'+')) {
            i += 1;
        }
        let exponent = digits(i);
        if exponent == 0 {
            return false;
        }
        i += exponent;
    }
    i == bytes.len()
}

fn tagged_kind(tag: &Tag, text: &str) -> Result<Kind> {
    if !tag.is_yaml_core_schema() {
        bail!("unsupported tag {tag}");
    }
    let kind = match tag.suffix.as_str() {
        "str" => Kind::Str,
        "null" => Kind::Null,
        "bool" => match resolve_plain(text) {
            Kind::Bool(value) => Kind::Bool(value),
            _ => bail!("{} is not a !!bool", repr_str(text)),
        },
        "int" => match resolve_int(text) {
            Some(Kind::Int(value)) => Kind::Int(value),
            _ => bail!("{} is not an !!int", repr_str(text)),
        },
        "float" => match resolve_plain(text) {
            Kind::Float(value) => Kind::Float(value),
            Kind::Int(value) => {
                // REASON: a YAML int written under !!float is meant as that float.
                #[allow(clippy::cast_precision_loss)]
                Kind::Float(value as f64)
            }
            _ => bail!("{} is not a !!float", repr_str(text)),
        },
        other => bail!("unsupported tag !!{other} on a scalar"),
    };
    Ok(kind)
}

/// The most nodes a document's aliases may expand to. Each alias copies its
/// anchor's tree, so aliases of aliases multiply: a few hundred bytes can
/// name billions of nodes.
const MAX_ALIASED_NODES: usize = 100_000;

/// Builds the tree from parser events.
struct Loader<'input> {
    parser: Parser<'input, saphyr_parser::StrInput<'input>>,
    /// Each anchor's node and the number of nodes in it.
    anchors: HashMap<usize, (Node, usize)>,
    /// The nodes aliases have expanded to so far.
    aliased: usize,
}

/// The number of nodes in `node`'s tree, itself included.
fn count_nodes(node: &Node) -> usize {
    1 + match node {
        Node::Scalar(_) => 0,
        Node::Seq(items) => items.iter().map(count_nodes).sum(),
        Node::Map(map) => map
            .iter()
            .map(|(key, value)| count_nodes(key) + count_nodes(value))
            .sum(),
    }
}

/// What a node's first event says to build.
enum Start {
    Node(Node, usize),
    Seq(usize),
    Map(usize),
}

impl<'input> Loader<'input> {
    fn next(&mut self) -> Result<(Event<'input>, Span)> {
        match self.parser.next() {
            Some(Ok(event)) => Ok(event),
            Some(Err(error)) => {
                let mark = error.marker();
                Err(anyhow!(
                    "{}:{}: {}",
                    mark.line(),
                    mark.col() + 1,
                    error.info()
                ))
            }
            None => Err(anyhow!("unexpected end of input")),
        }
    }

    fn start(&mut self, event: Event<'input>) -> Result<Start> {
        Ok(match event {
            Event::Scalar(text, style, anchor, tag) => {
                let kind = match &tag {
                    Some(tag) => tagged_kind(tag, &text)?,
                    None if style == ScalarStyle::Plain => resolve_plain(&text),
                    None => Kind::Str,
                };
                Start::Node(
                    Node::Scalar(Scalar {
                        text: text.into_owned(),
                        kind,
                    }),
                    anchor,
                )
            }
            Event::Alias(id) => {
                let (node, nodes) = self
                    .anchors
                    .get(&id)
                    .ok_or_else(|| anyhow!("unknown anchor"))?;
                self.aliased = self.aliased.saturating_add(*nodes);
                if self.aliased > MAX_ALIASED_NODES {
                    bail!("aliases expand to more than {MAX_ALIASED_NODES} nodes");
                }
                Start::Node(node.clone(), 0)
            }
            Event::SequenceStart(anchor, tag) => {
                check_collection_tag(tag.as_deref(), "seq")?;
                Start::Seq(anchor)
            }
            Event::MappingStart(anchor, tag) => {
                check_collection_tag(tag.as_deref(), "map")?;
                Start::Map(anchor)
            }
            other => bail!("unexpected {other:?}"),
        })
    }

    /// The node an event begins, read to its end.
    fn node(&mut self, event: Event<'input>) -> Result<Node> {
        let (node, anchor) = match self.start(event)? {
            Start::Node(node, anchor) => (node, anchor),
            Start::Seq(anchor) => {
                let mut items = Vec::new();
                loop {
                    let (event, _) = self.next()?;
                    if matches!(event, Event::SequenceEnd) {
                        break;
                    }
                    items.push(self.node(event)?);
                }
                (Node::Seq(items), anchor)
            }
            Start::Map(anchor) => (Node::Map(self.mapping()?), anchor),
        };
        if anchor != 0 {
            self.anchors
                .insert(anchor, (node.clone(), count_nodes(&node)));
        }
        Ok(node)
    }

    /// A mapping's entries up to its end, with merge keys applied.
    fn mapping(&mut self) -> Result<Map> {
        let mut own: Vec<(Node, Node)> = Vec::new();
        let mut merges: Vec<Map> = Vec::new();
        loop {
            let (event, span) = self.next()?;
            if matches!(event, Event::MappingEnd) {
                break;
            }
            let is_merge =
                matches!(&event, Event::Scalar(text, ScalarStyle::Plain, _, None) if text == "<<");
            let key = self.node(event)?;
            let (event, _) = self.next()?;
            let value = self.node(event)?;
            if is_merge {
                if !merges.is_empty() {
                    bail!(
                        "{}:{}: duplicate key '<<'",
                        span.start.line(),
                        span.start.col() + 1
                    );
                }
                merges.extend(merge_sources(value)?);
                continue;
            }
            if own.iter().any(|(k, _)| k.same_key(&key)) {
                bail!(
                    "{}:{}: duplicate key {}",
                    span.start.line(),
                    span.start.col() + 1,
                    key.repr()
                );
            }
            own.push((key, value));
        }
        // Merged entries first, each source overriding the ones before it
        // (merge_sources orders them so the earliest written wins), then the
        // mapping's own.
        let mut map = Map::new();
        for source in merges {
            for (key, value) in source.entries {
                map.insert(key, value);
            }
        }
        for (key, value) in own {
            map.insert(key, value);
        }
        Ok(map)
    }
}

fn check_collection_tag(tag: Option<&Tag>, expected: &str) -> Result<()> {
    match tag {
        Some(tag) if !(tag.is_yaml_core_schema() && tag.suffix == expected) => {
            bail!("unsupported tag {tag}")
        }
        _ => Ok(()),
    }
}

/// The mappings a merge key's value names, in the order they take precedence.
fn merge_sources(value: Node) -> Result<Vec<Map>> {
    match value {
        Node::Map(map) => Ok(vec![map]),
        Node::Seq(items) => items
            .into_iter()
            .map(|item| match item {
                Node::Map(map) => Ok(map),
                _ => Err(anyhow!(
                    "a merge key (<<) takes a mapping or a list of mappings"
                )),
            })
            .collect::<Result<Vec<_>>>()
            .map(|mut maps| {
                // Earlier sources win, so they are applied last.
                maps.reverse();
                maps
            }),
        Node::Scalar(_) => bail!("a merge key (<<) takes a mapping or a list of mappings"),
    }
}

/// Parse a single YAML document; `None` for a stream with no document.
///
/// # Errors
/// Malformed YAML, a duplicate key, an unknown tag or alias, aliases that
/// expand past [`MAX_ALIASED_NODES`], or more than one document.
pub fn parse(text: &str) -> Result<Option<Node>> {
    let mut loader = Loader {
        parser: Parser::new_from_str(text),
        anchors: HashMap::new(),
        aliased: 0,
    };
    let mut document = None;
    loop {
        let (event, span) = loader.next()?;
        match event {
            Event::StreamStart | Event::DocumentEnd | Event::Nothing => {}
            Event::StreamEnd => return Ok(document),
            Event::DocumentStart(_) => {
                if document.is_some() {
                    bail!(
                        "{}:{}: expected a single document",
                        span.start.line(),
                        span.start.col() + 1
                    );
                }
                let (event, _) = loader.next()?;
                document = Some(match event {
                    Event::DocumentEnd => Node::null(),
                    event => loader.node(event)?,
                });
            }
            other => bail!("unexpected {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(text: &str) -> Node {
        match parse(text) {
            Ok(Some(node)) => node,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn plain_scalars_resolve_by_yaml_1_2() {
        let node = load(
            "a: yes\nb: 3.20\nc: 010\nd: 0x1f\ne: ~\nf: True\ng: 1e3\nh: .5\ni: '5'\nj: 1_000\n",
        );
        let map = node.as_map().unwrap();
        let kind = |key: &str| match map.get(key) {
            Some(Node::Scalar(scalar)) => (scalar.kind, scalar.text.clone()),
            other => panic!("{other:?}"),
        };
        assert_eq!(kind("a"), (Kind::Str, "yes".into()));
        assert_eq!(kind("b"), (Kind::Float(3.2), "3.20".into()));
        assert_eq!(kind("c"), (Kind::Int(10), "010".into()));
        assert_eq!(kind("d"), (Kind::Int(31), "0x1f".into()));
        assert_eq!(kind("e"), (Kind::Null, "~".into()));
        assert_eq!(kind("f"), (Kind::Bool(true), "True".into()));
        assert_eq!(kind("g"), (Kind::Float(1000.0), "1e3".into()));
        assert_eq!(kind("h"), (Kind::Float(0.5), ".5".into()));
        assert_eq!(kind("i"), (Kind::Str, "5".into()));
        assert_eq!(kind("j"), (Kind::Str, "1_000".into()));
    }

    #[test]
    fn merge_keys_put_merged_entries_first_and_let_own_entries_win() {
        let node =
            load("x: &x {a: 1, b: 2}\ny: &y {b: 3, c: 4}\nz:\n  <<: [*x, *y]\n  d: 5\n  a: 9\n");
        let z = node.as_map().unwrap().get("z").unwrap().to_json();
        assert_eq!(z.to_string(), r#"{"b":2,"c":4,"a":9,"d":5}"#);
    }

    #[test]
    fn duplicate_keys_are_an_error() {
        let err = parse("a: 1\nb: 2\na: 3\n").unwrap_err();
        assert_eq!(err.to_string(), "3:1: duplicate key 'a'");
    }

    #[test]
    fn a_second_merge_key_is_a_duplicate_key() {
        let err = parse("x: &x {a: 1}\ny: &y {b: 2}\nz:\n  <<: *x\n  <<: *y\n").unwrap_err();
        assert_eq!(err.to_string(), "5:3: duplicate key '<<'");
    }

    #[test]
    fn repr_quotes_strings_and_spells_out_constants() {
        assert_eq!(repr_str("it's"), "\"it's\"");
        assert_eq!(repr_str("web\n"), "'web\\n'");
        assert_eq!(
            load("{a: [1, 2.0, null, true, x]}").repr(),
            "{'a': [1, 2.0, None, True, 'x']}"
        );
    }

    #[test]
    fn aliases_expand_to_a_bounded_number_of_nodes() {
        let mut text = String::from("x-a0: &a0 [lol, lol, lol, lol, lol, lol, lol, lol, lol]\n");
        for level in 1..=6 {
            let aliases = vec![format!("*a{}", level - 1); 9].join(", ");
            let _ = writeln!(text, "x-a{level}: &a{level} [{aliases}]");
        }
        let started = std::time::Instant::now();
        let err = parse(&text).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("aliases expand to more than {MAX_ALIASED_NODES} nodes")
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        // Under the bound, an anchor is used as often as wanted.
        let mut shared = String::from("x-svc: &svc {layers: [base], memory: 1g}\nservices:\n");
        for index in 0..200 {
            let _ = writeln!(shared, "  vm{index}: *svc");
        }
        assert!(parse(&shared).is_ok());
    }

    #[test]
    fn empty_stream_is_none() {
        assert!(parse("").unwrap().is_none());
        assert!(parse("# only a comment\n").unwrap().is_none());
    }
}
