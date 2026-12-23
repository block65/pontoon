//! Each of pontoon's config schemas is valid by the meta-schema its
//! `$schema` names, which requires an astru rule on every setting.
//!
//! astru's meta-schema is kept in schemas/astru/, so the check runs on any
//! checkout; its `$id` is what the schemas name.

use std::path::Path;

use serde_json::Value;

fn read(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn every_setting_has_an_astru_rule() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas");
    let meta = read(&dir.join("astru/meta.schema.json"));
    let id = meta["$id"].as_str().expect("the meta-schema has an $id");
    let validator = jsonschema::validator_for(&meta).expect("the meta-schema is a valid schema");
    let mut problems = Vec::new();
    for name in ["project.schema.json", "global.schema.json"] {
        let schema = read(&dir.join(name));
        let named = schema["$schema"].as_str().expect("$schema");
        assert_eq!(
            named, id,
            "{name}: $schema names a meta-schema other than astru's"
        );
        for error in validator.iter_errors(&schema) {
            problems.push(format!("{name}: {}: {error}", error.instance_path()));
        }
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}

/// Every pontoon.yml under `dir`, at any depth.
fn project_files(dir: &Path, found: &mut Vec<std::path::PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("entry").path())
        .collect();
    entries.sort();
    for entry in entries {
        if entry.is_dir() {
            project_files(&entry, found);
        } else if entry.file_name().is_some_and(|name| name == "pontoon.yml") {
            found.push(entry);
        }
    }
}

/// What the corpus writes that pontoon reads and the schema leaves out:
/// durations as bare numbers of seconds and a count as a string. Each is
/// the file's path from the corpus and the place in it.
const COERCED: [(&str, &str); 3] = [
    (
        "healthcheck/pontoon.yml",
        "/services/plain-list/healthcheck/interval",
    ),
    (
        "healthcheck/pontoon.yml",
        "/services/plain-list/healthcheck/timeout",
    ),
    (
        "healthcheck/pontoon.yml",
        "/services/plain-list/healthcheck/retries",
    ),
];

#[test]
fn the_schema_reserves_the_names_pontoon_reserves() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas");
    let schema = read(&dir.join("project.schema.json"));
    let reserved = |names: &Value| -> Vec<String> {
        names["not"]["enum"]
            .as_array()
            .expect("a list of reserved names")
            .iter()
            .map(|name| name.as_str().expect("a name").to_owned())
            .collect()
    };
    assert_eq!(
        reserved(&schema["$defs"]["service"]["properties"]["kernel_args"]["propertyNames"]),
        pontoon::validate::RESERVED_KERNEL_ARGS
    );
    assert_eq!(
        reserved(&schema["properties"]["services"]["propertyNames"]),
        pontoon::paths::RESERVED_NAMES
    );
}

#[test]
fn every_example_and_golden_project_is_valid_by_the_project_schema() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = manifest.join("../../schemas");
    // astru's meta-schema, which the schema names, is JSON Schema 2020-12.
    let validator = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .build(&read(&dir.join("project.schema.json")))
        .expect("the project schema is a valid schema");
    let mut files = Vec::new();
    project_files(&manifest.join("../../examples"), &mut files);
    // The corpus's error cases are the files pontoon refuses.
    for case in std::fs::read_dir(manifest.join("tests/golden/corpus")).expect("the corpus") {
        let case = case.expect("entry").path();
        if case.file_name().is_some_and(|name| name != "errors") {
            project_files(&case, &mut files);
        }
    }
    assert!(files.len() > 10, "found only {files:?}");
    let mut problems = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("readable");
        let project = pontoon::yaml::parse(&text)
            .unwrap_or_else(|e| panic!("{}: {e}", file.display()))
            .expect("a document")
            .to_json();
        for error in validator.iter_errors(&project) {
            let place = error.instance_path().to_string();
            if COERCED
                .iter()
                .any(|(suffix, coerced)| file.ends_with(suffix) && place == *coerced)
            {
                continue;
            }
            problems.push(format!(
                "{}: {}: {error}",
                file.display(),
                error.instance_path()
            ));
        }
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}
