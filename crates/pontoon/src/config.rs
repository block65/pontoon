//! `pontoon config`: the topology as pontoon reads it.

use serde_json::{Map, Value, json};

use crate::global::Grants;
use crate::paths::resolve;
use crate::project::Project;
use crate::validate::Volume;

/// The resolved topology as JSON: the project name, the host profile whose
/// grants apply, the directory mapping that selected a global project (null
/// for a pontoon.yml), then each section, normalised.
///
/// # Errors
/// A profile is selected and the host's configuration cannot be read.
pub fn config_json(project: &Project) -> anyhow::Result<Value> {
    let compose = &project.compose;
    let grants = project.grants()?;
    let mut out = Map::new();
    out.insert("name".to_owned(), Value::String(project.name.clone()));
    out.insert("profile".to_owned(), json!(grants.profile));
    let mapping = compose.global.as_ref().map(|global| {
        json!({
            "config": compose.path,
            "project": global.project,
            "directory": global.directory,
        })
    });
    out.insert("mapping".to_owned(), json!(mapping));
    out.insert("defaults".to_owned(), compose.defaults.to_json());
    out.insert("networks".to_owned(), compose.networks.to_json());
    let mut services = compose.services.to_json();
    // Values set at launch show what they are taken from, never a value.
    for output in &compose.outputs {
        if let Some(environment) = services
            .get_mut(&output.vm)
            .and_then(Value::as_object_mut)
            .map(|svc| {
                svc.entry("environment")
                    .or_insert_with(|| Value::Object(Map::new()))
            })
            .and_then(Value::as_object_mut)
        {
            let mut reference = json!({"attachment": output.attachment, "output": output.output});
            if let Some(binding) = &output.binding {
                reference["binding"] = json!(binding);
            }
            if let Some(endpoint) = &output.endpoint {
                reference["endpoint"] = json!(endpoint);
            }
            environment.insert(output.variable.clone(), reference);
        }
    }
    out.insert("services".to_owned(), services);
    if !compose.volumes.is_empty() {
        out.insert("volumes".to_owned(), volumes_json(project));
    }
    out.insert("secrets".to_owned(), secrets_json(project, grants));
    if !compose.requests.is_empty() {
        out.insert("attachments".to_owned(), attachments_json(project, grants));
    }
    if !compose.exports.is_empty() {
        out.insert("exports".to_owned(), exports_json(project));
    }
    out.insert("build".to_owned(), compose.build.to_json());
    out.insert("vsock".to_owned(), compose.vsock.to_json());
    Ok(Value::Object(out))
}

/// Each volume's host directory, or for a disk its image and size in bytes;
/// the path is null when the project has no state directory.
fn volumes_json(project: &Project) -> Value {
    let dir = project
        .state_dir()
        .ok()
        .map(|dir| dir.join(crate::paths::VOLUMES_DIR));
    project
        .compose
        .volumes
        .iter()
        .map(|(name, volume)| {
            let entry = match volume {
                Volume::Directory => {
                    json!({ "path": dir.as_ref().map(|dir| resolve(&dir.join(name))) })
                }
                Volume::Disk { bytes } => json!({
                    "path": dir.as_ref().map(|dir| resolve(&dir.join(format!("{name}.img")))),
                    "disk": bytes,
                }),
            };
            (name.clone(), entry)
        })
        .collect::<Map<String, Value>>()
        .into()
}

/// Each attachment: the export asked for, and what the selected profile
/// grants for it (the secret bound to each credential), or null when it
/// grants nothing.
fn attachments_json(project: &Project, grants: &Grants) -> Value {
    let mut out = Map::new();
    for (name, request) in &project.compose.requests {
        let granted = grants
            .attachment(&request.grant_key())
            .map_or(Value::Null, |grant| {
                let bindings: Map<String, Value> = grant
                    .bindings
                    .iter()
                    .map(|(credential, granted)| {
                        (
                            credential.clone(),
                            json!({"secret": granted.secret, "source": granted.source.kind()}),
                        )
                    })
                    .collect();
                let access_log = match &grant.access_log {
                    crate::export::AccessLogGrant::Inherit => json!("export"),
                    crate::export::AccessLogGrant::Off => json!(false),
                    crate::export::AccessLogGrant::Policy(policy) => policy.to_json(),
                };
                json!({"bindings": bindings, "access_log": access_log})
            });
        out.insert(
            name.clone(),
            json!({
                "project": request.project,
                "export": request.export,
                "start": crate::export::START_IF_NEEDED,
                "granted": granted,
            }),
        );
    }
    Value::Object(out)
}

/// Each export: its service, proxy address, segment, and the destination and
/// header each of its credentials is bound to.
fn exports_json(project: &Project) -> Value {
    let mut out = Map::new();
    for (name, export) in &project.compose.exports {
        let credentials: Map<String, Value> = export
            .credentials
            .iter()
            .map(|(credential, definition)| {
                (
                    credential.clone(),
                    json!({
                        "host": definition.host,
                        "port": definition.port,
                        "header": definition.header,
                        "scheme": definition.scheme,
                    }),
                )
            })
            .collect();
        out.insert(
            name.clone(),
            json!({
                "service": export.service,
                "type": export.kind.name(),
                "url": (export.kind == crate::export::Kind::HttpProxy).then(|| export.url()),
                "endpoints": export
                    .endpoints
                    .keys()
                    .map(|endpoint| (endpoint.clone(), json!(export.endpoint_url(endpoint))))
                    .collect::<Map<String, Value>>(),
                "network": export.network(),
                "subnet": export.subnet.to_string(),
                "credentials": credentials,
            }),
        );
    }
    Value::Object(out)
}

/// Each secret a service asks for, with the host secret and kind of source
/// granted for it, or null when the profile grants none. Never a value, nor
/// where on the host it is kept.
fn secrets_json(project: &Project, grants: &Grants) -> Value {
    let mut out = Map::new();
    for vm in project.compose.service_names() {
        for name in project.compose.service_secrets(vm) {
            let grant = grants.get(name).map_or(
                Value::Null,
                |grant| json!({"secret": grant.secret, "source": grant.source.kind()}),
            );
            out.insert(name.to_owned(), grant);
        }
    }
    Value::Object(out)
}
