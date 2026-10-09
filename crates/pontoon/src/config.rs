//! `pontoon config`: the topology as pontoon reads it.

use serde_json::{Map, Value};

use crate::project::Project;

/// The resolved topology as JSON: the project name, then each section, normalised.
#[must_use]
pub fn config_json(project: &Project) -> Value {
    let compose = &project.compose;
    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(project.name.clone()));
    out.insert("defaults".to_owned(), compose.defaults.to_json());
    out.insert("networks".to_owned(), compose.networks.to_json());
    out.insert("services".to_owned(), compose.services.to_json());
    out.insert("build".to_owned(), compose.build.to_json());
    out.insert("vsock".to_owned(), compose.vsock.to_json());
    Value::Object(out)
}
