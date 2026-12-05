//! layer.yml parsing, layer resolution, and the files pontoon embeds.

use pontoon::assets::{self, ASSETS, STDLIB_INIT};
use pontoon::layers::{Layer, LayerSource};

#[test]
fn assets_are_sorted_and_carry_the_stdlib_kernel_and_agent() {
    assert!(ASSETS.windows(2).all(|pair| pair[0].path < pair[1].path));
    for path in [
        "profiles/stdlib/layers/base/layer.yml",
        "profiles/stdlib/layers/dante/etc/sockd.conf",
        "kernel/Dockerfile",
        "agent/Dockerfile",
        "agent/Cargo.toml",
        "agent/Cargo.lock",
        "agent/src/main.rs",
    ] {
        assert!(assets::get(path).is_some(), "{path} is not embedded");
    }
    assert!(ASSETS.iter().all(|asset| !asset.path.contains("target/")));
    assert!(
        ASSETS
            .iter()
            .all(|asset| matches!(asset.mode, 0o644 | 0o755))
    );
}

#[test]
fn stdlib_init_ships_executable() {
    let init = assets::get(STDLIB_INIT).unwrap();
    assert_eq!(init.mode, 0o755);
    let text = std::str::from_utf8(init.data).unwrap();
    assert!(text.starts_with("#!/bin/sh\n"));
    assert!(text.contains("BOOT_COMPLETE_V2"));
}

/// The init runs on each base's own userland: Debian's has no busybox, and
/// neither has Debian's slim image an `ip` or a `poweroff`.
#[test]
fn stdlib_init_calls_no_busybox_ip_or_poweroff() {
    let text = std::str::from_utf8(assets::get(STDLIB_INIT).unwrap().data).unwrap();
    for line in text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
    {
        let words: Vec<&str> = line
            .split(|c: char| c.is_whitespace() || matches!(c, ';' | '(' | ')' | '|' | '&' | '`'))
            .collect();
        for tool in [
            "busybox",
            "/bin/busybox",
            "ip",
            "poweroff",
            "reboot",
            "halt",
        ] {
            assert!(!words.contains(&tool), "the init calls {tool}: {line}");
        }
    }
}

#[test]
fn every_stdlib_layer_parses() {
    let names: Vec<&str> = assets::under(assets::STDLIB_LAYERS)
        .filter_map(|(rel, _)| rel.strip_suffix("/layer.yml"))
        .collect();
    assert!(names.len() >= 10);
    for name in names {
        LayerSource::Stdlib(name.to_owned())
            .load()
            .unwrap_or_else(|error| panic!("{name}: {error:#}"));
    }
}

#[test]
fn layer_parse_reads_each_key_and_refuses_bad_shapes() {
    let layer = Layer::parse(
        "packages: [a, b]\nrun: [x]\nconfigs: [etc/a.conf]\nstart: go\nbinary: b -> /bin/b\nruntime_memory: 40m\n",
    )
    .unwrap();
    assert_eq!(layer.packages, ["a", "b"]);
    assert_eq!(layer.run, ["x"]);
    assert_eq!(layer.configs, ["etc/a.conf"]);
    assert_eq!(layer.start.as_deref(), Some("go"));
    assert_eq!(layer.binary.as_deref(), Some("b -> /bin/b"));
    assert_eq!(layer.runtime_memory, Some(40));
    assert_eq!(Layer::parse("").unwrap(), Layer::default());
    assert_eq!(
        Layer::parse("# only a comment\n").unwrap(),
        Layer::default()
    );
    for bad in [
        "[a]",
        "packages: a",
        "packages: [[a]]",
        "start: [a]",
        "configs: [/etc/a]",
        "configs: ['a b']",
        "configs: [a/../../b]",
        "runtime_memory: lots",
        "description: x",
    ] {
        assert!(Layer::parse(bad).is_err(), "{bad} parsed");
    }
}
