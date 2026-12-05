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
