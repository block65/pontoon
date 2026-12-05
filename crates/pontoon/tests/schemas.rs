//! Each of pontoon's config schemas is valid by the meta-schema its
//! `$schema` names, which requires an astru rule on every setting.

use std::path::Path;

use serde_json::Value;

fn read(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn every_setting_has_an_astru_rule() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas");
    let mut problems = Vec::new();
    for name in ["project.schema.json", "global.schema.json"] {
        let schema = read(&dir.join(name));
        let named = schema["$schema"].as_str().expect("$schema");
        let meta = named
            .strip_prefix("file://")
            .unwrap_or_else(|| panic!("{name}: $schema {named} is not a file:// URL"));
        let validator = jsonschema::validator_for(&read(Path::new(meta)))
            .unwrap_or_else(|e| panic!("{meta}: {e}"));
        for error in validator.iter_errors(&schema) {
            problems.push(format!("{name}: {}: {error}", error.instance_path()));
        }
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}
