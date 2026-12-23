//! Secrets: a project asks for them by name; only the host's `config.yml`
//! says where one comes from, and only its selected profile grants one.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use pontoon::compose::Compose;
use pontoon::config::config_json;
use pontoon::environ::Environ;
use pontoon::global::{Grants, Source};
use pontoon::project::Project;
use pontoon::secret::StagedSecret;
use serde_json::json;

fn load(yml: &str) -> anyhow::Result<(Compose, tempfile::TempDir)> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pontoon.yml");
    fs::write(&path, yml).unwrap();
    let compose = Compose::load(&path, &Environ::default(), &mut Vec::new())?;
    Ok((compose, dir))
}

fn error(yml: &str) -> String {
    format!("{:#}", load(yml).expect_err("expected an error"))
}

fn grants(config: &str, profile: &str) -> anyhow::Result<Grants> {
    Grants::from_text(config, Path::new("/cfg/config.yml"), None, profile)
}

fn grant_error(config: &str) -> String {
    format!("{:#}", grants(config, "p").expect_err("expected an error"))
}

const GLOBAL: &str = "\
version: 1
secrets:
  sub: {keychain: {account: one, credential: 7}}
  disk: {file: /keys/token}
  shell: {environment: TOKEN}
profiles:
  work:
    grants:
      claude-token: {secret: sub}
      db: {secret: disk}
  personal:
    grants:
      claude-token: {secret: shell}
  empty: {}
";

#[test]
fn a_project_cannot_say_where_a_secret_comes_from() {
    let out = error("secrets:\n  t: {environment: T}\nservices:\n  a: {layers: [base]}\n");
    assert!(
        out.contains("secrets is not read from pontoon.yml") && out.contains("config.yml"),
        "{out}"
    );
}

#[test]
fn a_service_asks_for_distinct_valid_names() {
    let (compose, _dir) =
        load("services:\n  a: {layers: [base], secrets: [x, y]}\n  b: {layers: [base]}\n").unwrap();
    assert_eq!(compose.service_secrets("a").collect::<Vec<_>>(), ["x", "y"]);
    assert_eq!(compose.service_secrets("b").count(), 0);
    for (listed, expected) in [
        ("[x, x]", "listed twice"),
        ("x", "must be a list"),
        ("[{source: x}]", "must be secret names"),
        ("[../x]", "must be secret names"),
    ] {
        let out = error(&format!(
            "services:\n  a:\n    layers: [base]\n    secrets: {listed}\n"
        ));
        assert!(out.contains(expected), "{listed}: {out}");
    }
}

#[test]
fn the_selected_profile_binds_each_wanted_name_to_one_host_secret() {
    let work = grants(GLOBAL, "work").unwrap();
    assert_eq!(work.profile.as_deref(), Some("work"));
    let token = work.require("claude-token").unwrap();
    assert_eq!(token.secret, "sub");
    assert_eq!(
        token.source,
        Source::Keychain(vec![
            ("account".into(), "one".into()),
            ("credential".into(), "7".into())
        ])
    );
    assert_eq!(
        work.require("db").unwrap().source,
        Source::File("/keys/token".into())
    );
    // The same wanted name is filled by another secret under another profile.
    let personal = grants(GLOBAL, "personal").unwrap();
    assert_eq!(
        personal.require("claude-token").unwrap().source,
        Source::Environment("TOKEN".into())
    );
    let out = format!("{:#}", personal.require("db").unwrap_err());
    assert!(
        out.contains("profile personal in /cfg/config.yml has no grants.db"),
        "{out}"
    );
    assert!(
        grants(GLOBAL, "empty")
            .unwrap()
            .get("claude-token")
            .is_none()
    );
    let out = format!("{:#}", grants(GLOBAL, "nope").unwrap_err());
    assert!(out.contains("does not define"), "{out}");
}

#[test]
fn without_a_selected_profile_nothing_is_granted_and_no_file_is_read() {
    let dir = tempfile::tempdir().unwrap();
    // A file that would not parse: unread while no profile is selected.
    let config = dir.path().join("pontoon/config.yml");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, "not: [valid").unwrap();
    let env: Environ = [("XDG_CONFIG_HOME", dir.path().to_str().unwrap())]
        .into_iter()
        .collect();
    let none = Grants::resolve(&env).unwrap();
    assert_eq!(none.profile, None);
    assert_eq!(none.config, None);
    // No home or XDG directory is needed to find nothing granted.
    assert_eq!(
        Grants::resolve(&Environ::default()).unwrap(),
        Grants::default()
    );
    let out = format!("{:#}", none.require("claude-token").unwrap_err());
    assert!(
        out.contains("no profile is selected") && out.contains("PONTOON_PROFILE"),
        "{out}"
    );
}

#[test]
fn a_selected_profile_is_read_only_from_a_file_no_other_user_can_write() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("pontoon/config.yml");
    let mut env: Environ = [
        ("XDG_CONFIG_HOME", dir.path().to_str().unwrap()),
        ("PONTOON_PROFILE", "work"),
    ]
    .into_iter()
    .collect();
    let out = format!("{:#}", Grants::resolve(&env).unwrap_err());
    assert!(out.contains("does not exist"), "{out}");

    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, GLOBAL).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o664)).unwrap();
    let out = format!("{:#}", Grants::resolve(&env).unwrap_err());
    assert!(out.contains("writable by other users"), "{out}");

    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(Grants::resolve(&env).unwrap().get("claude-token").is_some());
    env.set("PONTOON_PROFILE", "");
    assert_eq!(Grants::resolve(&env).unwrap().profile, None);
}

#[test]
fn a_keychain_lookup_cannot_name_its_own_application() {
    let out =
        grant_error("version: 1\nsecrets:\n  t: {keychain: {application: other, account: one}}\n");
    assert!(out.contains("application is not allowed"), "{out}");
}

#[test]
fn a_host_secret_has_exactly_one_well_formed_source() {
    for (secret, expected) in [
        ("{}", "exactly one of"),
        ("{file: /a, environment: B}", "exactly one of"),
        ("{external: true}", "unknown key 'external'"),
        ("{keychain: {}}", "at least one attribute"),
        ("{keychain: one}", "must be a mapping"),
        ("{keychain: {account: ''}}", "keychain.account"),
        ("{keychain: {account: -x}}", "keychain.account"),
        ("{keychain: {--all: x}}", "invalid attribute"),
        ("{environment: 1BAD}", "must name an environment variable"),
        ("{file: ''}", "must be an absolute path"),
        ("{file: ./token}", "must be an absolute path"),
        ("token", "must be a mapping"),
    ] {
        let out = grant_error(&format!("version: 1\nsecrets:\n  t: {secret}\n"));
        assert!(out.contains(expected), "{secret}: {out}");
        assert!(out.starts_with("/cfg/config.yml: "), "{out}");
    }
}

#[test]
fn the_file_is_versioned_and_refuses_what_it_does_not_yet_read() {
    for (config, expected) in [
        ("secrets: {}\n", "version: 1 is required"),
        ("version: 2\n", "version must be 1"),
        ("version: 1\nnope: 1\n", "unknown key 'nope'"),
        (
            "version: 1\nprofiles:\n  p: {attachments: {egress.http: {policy: api}}}\n",
            "profiles.p.attachments.egress.http: projects does not define egress",
        ),
        (
            "version: 1\nprofiles:\n  p: {grants: {t: {secret: missing}}}\n",
            "profiles.p.grants.t.secret must be a key under the top-level secrets",
        ),
        (
            "version: 1\nprofiles:\n  p: {grants: {t: sub}}\n",
            "profiles.p.grants.t must be a mapping",
        ),
        (
            "version: 1\nprofiles:\n  p: {grants: {t: {}}}\n",
            "profiles.p.grants.t.secret is required",
        ),
        (
            "version: 1\nprofiles:\n  p: {secrets: {}}\n",
            "profiles.p: unknown key 'secrets'",
        ),
        ("version: 1\nprofiles:\n  P: {}\n", "invalid name 'P'"),
    ] {
        let out = grant_error(config);
        assert!(out.contains(expected), "{config}: {out}");
    }
}

#[test]
fn config_shows_the_profile_and_each_grant_but_never_where_a_secret_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("pontoon/config.yml");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, GLOBAL).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let (compose, _project_dir) = load(
        "services:\n  a: {layers: [base], secrets: [claude-token]}\n  b: {layers: [base], secrets: [db]}\n",
    )
    .unwrap();
    let mut env: Environ = [("XDG_CONFIG_HOME", dir.path().to_str().unwrap())]
        .into_iter()
        .collect();
    let show = |env: &Environ| {
        let project = Project::new(compose.clone(), Some("t"), env).unwrap();
        config_json(&project).map(|config| (config["profile"].clone(), config["secrets"].clone()))
    };
    assert_eq!(
        show(&env).unwrap(),
        (json!(null), json!({"claude-token": null, "db": null}))
    );
    env.set("PONTOON_PROFILE", "personal");
    let (profile, secrets) = show(&env).unwrap();
    assert_eq!(profile, json!("personal"));
    assert_eq!(
        secrets,
        json!({"claude-token": {"secret": "shell", "source": "environment"}, "db": null})
    );
    env.set("PONTOON_PROFILE", "nope");
    assert!(format!("{:#}", show(&env).unwrap_err()).contains("does not define"));
}

#[test]
fn a_secret_file_may_start_with_the_owner_s_home_and_nothing_else() {
    let config = "version: 1\nsecrets:\n  db: {file: '~/keys/db'}\nprofiles:\n  p: {grants: {db: {secret: db}}}\n";
    let home = Some(Path::new("/home/someone"));
    let granted = Grants::from_text(config, Path::new("/cfg/config.yml"), home, "p").unwrap();
    assert_eq!(
        granted.require("db").unwrap().source,
        Source::File("/home/someone/keys/db".into())
    );
    for (file, said) in [
        ("~root/keys/db", "~user is not supported"),
        ("~/keys/../../etc/shadow", "holds . or .."),
        ("keys/db", "an absolute path or one starting with ~/"),
        ("$HOME/keys/db", "an absolute path or one starting with ~/"),
    ] {
        let config = config.replace("~/keys/db", file);
        let error = format!(
            "{:#}",
            Grants::from_text(&config, Path::new("/cfg/config.yml"), home, "p").unwrap_err()
        );
        assert!(error.contains(said), "{file}: {error}");
    }
}

/// A directory on tmpfs, where alone a secret is staged; `None` on a host with none to write to.
fn tmpfs_dir() -> Option<tempfile::TempDir> {
    [Path::new("/dev/shm"), Path::new("/tmp")]
        .into_iter()
        .filter_map(|base| tempfile::tempdir_in(base).ok())
        .find(|dir| {
            let secret = dir.path().join("probe");
            let staged = StagedSecret::read(&secret, &Source::Environment("PATH".into()), None);
            staged.is_ok()
        })
}

/// A secret with fresh random bytes, staged in `dir` from a file beside it.
fn stage(dir: &Path) -> (Vec<u8>, std::path::PathBuf, StagedSecret) {
    let value = pontoon::random::hex::<32>().unwrap().into_bytes();
    let source = dir.join("source");
    fs::write(&source, &value).unwrap();
    let staged_at = dir.join("staged");
    let staged = StagedSecret::read(&staged_at, &Source::File(source), None).unwrap();
    assert_eq!(fs::read(&staged_at).unwrap(), value);
    (value, staged_at, staged)
}

#[test]
fn a_staged_secret_a_guest_truncated_is_still_wiped_without_a_fault() {
    let Some(dir) = tmpfs_dir() else {
        println!("no tmpfs to stage a secret on");
        return;
    };
    let (_, staged_at, staged) = stage(dir.path());
    // As a guest with the file in its share can at any moment.
    fs::OpenOptions::new()
        .write(true)
        .open(&staged_at)
        .unwrap()
        .set_len(0)
        .unwrap();
    drop(staged);
    assert!(!staged_at.exists());
}

#[test]
fn a_wiped_secret_is_gone_from_a_descriptor_opened_before_the_wipe() {
    let Some(dir) = tmpfs_dir() else {
        println!("no tmpfs to stage a secret on");
        return;
    };
    let (value, staged_at, staged) = stage(dir.path());
    let kept = fs::File::open(&staged_at).unwrap();
    drop(staged);
    let mut left = vec![0_u8; value.len()];
    let read = std::os::unix::fs::FileExt::read_at(&kept, &mut left, 0).unwrap();
    assert!(
        left[..read].iter().all(|byte| *byte == 0),
        "the secret outlived its wipe"
    );
}
