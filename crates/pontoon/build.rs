//! Embeds the stdlib layers' layer.yml files, which ship inside the Python package.

use std::fmt::Write as _;
use std::path::Path;

fn main() {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let layers = Path::new(&manifest).join("../../pontoon/profiles/stdlib/layers");
    println!("cargo::rerun-if-changed={}", layers.display());
    let mut names: Vec<String> = std::fs::read_dir(&layers)
        .expect("stdlib layers directory")
        .filter_map(|entry| {
            let entry = entry.ok()?;
            entry
                .path()
                .join("layer.yml")
                .is_file()
                .then(|| entry.file_name().into_string().ok())?
        })
        .collect();
    names.sort();
    let mut out = String::from(
        "/// Each stdlib layer's name and layer.yml.\npub const STDLIB_LAYERS: &[(&str, &str)] = &[\n",
    );
    for name in &names {
        let file = layers.join(name).join("layer.yml");
        println!("cargo::rerun-if-changed={}", file.display());
        writeln!(
            out,
            "    ({name:?}, include_str!({:?})),",
            file.display().to_string()
        )
        .expect("String write");
    }
    out.push_str("];\n");
    let dest =
        Path::new(&std::env::var("OUT_DIR").expect("cargo sets OUT_DIR")).join("stdlib_layers.rs");
    std::fs::write(dest, out).expect("write stdlib_layers.rs");
}
