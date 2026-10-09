//! Layers: what a VM's started services declare about themselves.

use std::path::Path;

use anyhow::{Context, Result, anyhow};

use crate::validate::parse_memory;
use crate::yaml::{self, Map, Node};

include!(concat!(env!("OUT_DIR"), "/stdlib_layers.rs"));

/// The VM's layers whose start script its init runs, through `svc.pre` or `svc.start`, in `layers` order.
#[must_use]
pub fn started_layers(svc: &Map) -> Vec<String> {
    let kernel_args = svc.get("kernel_args").and_then(Node::as_map);
    let named: Vec<String> = ["svc.pre", "svc.start"]
        .iter()
        .filter_map(|key| kernel_args?.get(key))
        .flat_map(|value| {
            value
                .py_str()
                .split(',')
                .map(|name| name.trim().to_owned())
                .collect::<Vec<_>>()
        })
        .filter(|name| !name.is_empty())
        .collect();
    let Some(Node::Seq(layers)) = svc.get("layers") else {
        return Vec::new();
    };
    layers
        .iter()
        .map(Node::py_str)
        .filter(|layer| named.contains(layer))
        .collect()
}

/// Memory each started layer declares its service takes once running, beyond the image's own files.
///
/// A layer is the project's `layers/<name>` when that directory exists, else the stdlib's.
///
/// # Errors
/// A layer.yml that does not parse, or a `runtime_memory` that is not a size.
pub fn runtime_memory_mb(base: &Path, svc: &Map) -> Result<Vec<(String, u64)>> {
    let mut declared = Vec::new();
    for name in started_layers(svc) {
        let local = base.join("layers").join(&name);
        let (origin, text) = if local.is_dir() {
            let file = local.join("layer.yml");
            match std::fs::read_to_string(&file) {
                Ok(text) => (file.display().to_string(), text),
                Err(_) => continue,
            }
        } else if let Some((_, text)) = STDLIB_LAYERS.iter().find(|(stdlib, _)| *stdlib == name) {
            (format!("stdlib layer {name}"), (*text).to_owned())
        } else {
            continue;
        };
        let parsed = yaml::parse(&text).with_context(|| origin.clone())?;
        let Some(size) = parsed
            .as_ref()
            .and_then(Node::as_map)
            .and_then(|layer| layer.get("runtime_memory"))
        else {
            continue;
        };
        let mb = parse_memory(&size.py_str()).ok_or_else(|| {
            anyhow!(
                "{origin}: runtime_memory must be a size like 50m, got {}",
                size.py_repr()
            )
        })?;
        declared.push((name, mb));
    }
    Ok(declared)
}
