//! Where pontoon keeps runtime and state files for a user.

use std::path::Path;

use pontoon::environ::Environ;
use pontoon::paths::{
    expand_home, getuid, has_dot_component, owner_home_as, resolve, runtime_root_as,
    runtime_root_under, state_root, state_root_as, tilde, valid_hostname, valid_name,
};

fn env(pairs: &[(&str, &str)]) -> Environ {
    pairs.iter().copied().collect()
}

#[test]
fn xdg_runtime_dir_is_used() {
    let xdg = tempfile::tempdir().unwrap();
    let root = runtime_root_under(
        &env(&[("XDG_RUNTIME_DIR", xdg.path().to_str().unwrap())]),
        Path::new("/nonexistent"),
    )
    .unwrap();
    assert_eq!(root, xdg.path().join("pontoon"));
}

#[test]
fn run_user_is_the_fallback() {
    let base = tempfile::tempdir().unwrap();
    let user_dir = base.path().join(getuid().to_string());
    std::fs::create_dir(&user_dir).unwrap();
    assert_eq!(
        runtime_root_under(&env(&[]), base.path()).unwrap(),
        user_dir.join("pontoon")
    );
}

#[test]
fn no_runtime_dir_is_an_error_not_tmp() {
    let base = tempfile::tempdir().unwrap();
    let error = runtime_root_under(&env(&[]), base.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("XDG_RUNTIME_DIR is unset"), "{error}");
}

#[test]
fn relative_runtime_dir_is_ignored() {
    let base = tempfile::tempdir().unwrap();
    assert!(runtime_root_under(&env(&[("XDG_RUNTIME_DIR", "relative")]), base.path()).is_err());
}

#[test]
fn state_defaults_to_local_state() {
    assert_eq!(
        state_root(&env(&[("HOME", "/h")])).unwrap(),
        Path::new("/h/.local/state/pontoon")
    );
    assert_eq!(
        state_root(&env(&[("HOME", "/h"), ("XDG_STATE_HOME", "/st")])).unwrap(),
        Path::new("/st/pontoon")
    );
    assert_eq!(
        state_root(&env(&[("HOME", "/h"), ("XDG_STATE_HOME", "rel")])).unwrap(),
        Path::new("/h/.local/state/pontoon")
    );
}

#[test]
fn state_without_home_comes_from_the_password_database() {
    let root = state_root(&env(&[])).unwrap();
    assert!(root.ends_with(".local/state/pontoon"), "{}", root.display());
}

#[test]
fn names_are_one_safe_path_component() {
    for good in ["a", "web-1", "db_2", "0x"] {
        assert!(valid_name(good), "{good}");
    }
    for bad in ["", "-a", "_a", "A", "a b", "a/b", "a.b", "é", "web\n"] {
        assert!(!valid_name(bad), "{bad:?}");
    }
}

#[test]
fn service_names_are_rfc_1123_labels() {
    let longest = "a".repeat(63);
    for good in ["a", "web-1", "0x", "7up", longest.as_str()] {
        assert!(valid_hostname(good), "{good}");
    }
    let too_long = "a".repeat(64);
    for bad in [
        "",
        "-a",
        "a-",
        "db_2",
        "A",
        "a.b",
        "a b",
        "é",
        "web\n",
        too_long.as_str(),
    ] {
        assert!(!valid_hostname(bad), "{bad:?}");
    }
}

#[test]
fn resolve_follows_symlinks_and_keeps_missing_components() {
    let dir = tempfile::tempdir().unwrap();
    let real = std::fs::canonicalize(dir.path()).unwrap();
    std::fs::create_dir(real.join("target")).unwrap();
    std::os::unix::fs::symlink(real.join("target"), real.join("link")).unwrap();
    assert_eq!(
        resolve(&real.join("link/missing/../file")),
        real.join("target/file")
    );
    assert_eq!(resolve(&real.join("missing/./x")), real.join("missing/x"));
}

#[test]
fn sudo_resolves_the_callers_directories() {
    let base = tempfile::tempdir().unwrap();
    let me = getuid();
    let user_dir = base.path().join(me.to_string());
    std::fs::create_dir(&user_dir).unwrap();
    // root's own runtime directory, which sudo may pass on, is not the caller's.
    let sudo = env(&[
        ("SUDO_UID", &me.to_string()),
        ("XDG_RUNTIME_DIR", "/"),
        ("XDG_STATE_HOME", "/"),
        ("HOME", "/root"),
    ]);
    assert_eq!(
        runtime_root_as(&sudo, 0, base.path()).unwrap(),
        user_dir.join("pontoon")
    );
    // From the caller's passwd entry, not root's $HOME or XDG_STATE_HOME.
    let state = state_root_as(&sudo, 0).unwrap();
    assert!(
        state.ends_with(".local/state/pontoon"),
        "{}",
        state.display()
    );
    assert!(!state.starts_with("/root"), "{}", state.display());
}

#[test]
fn real_root_uses_system_directories() {
    let root = env(&[("HOME", "/root")]);
    assert_eq!(
        runtime_root_as(&root, 0, Path::new("/nonexistent")).unwrap(),
        Path::new("/run/pontoon")
    );
    assert_eq!(
        state_root_as(&root, 0).unwrap(),
        Path::new("/var/lib/pontoon")
    );
}

#[test]
fn the_owner_s_home_is_the_password_database_s_never_home() {
    let me = getuid();
    let plain = owner_home_as(&env(&[]), me).expect("a home in the password database");
    assert_eq!(
        owner_home_as(&env(&[("HOME", "/elsewhere")]), me),
        Some(plain.clone())
    );
    // Under sudo, the caller's home, not root's.
    let sudo = env(&[("SUDO_UID", &me.to_string()), ("HOME", "/root")]);
    assert_eq!(owner_home_as(&sudo, 0), Some(plain));
}

#[test]
fn only_a_leading_tilde_expands_and_only_to_the_home_given() {
    let home = Some(Path::new("/home/someone"));
    assert_eq!(expand_home("~", home).unwrap(), "/home/someone");
    assert_eq!(expand_home("~/a/b", home).unwrap(), "/home/someone/a/b");
    assert_eq!(expand_home("/abs/~/x", home).unwrap(), "/abs/~/x");
    assert_eq!(expand_home("rel/~", home).unwrap(), "rel/~");
    for user in ["~root", "~root/x", "~x"] {
        let error = expand_home(user, home).unwrap_err().to_string();
        assert!(error.contains("~user is not supported"), "{user}: {error}");
    }
    let error = expand_home("~/x", None).unwrap_err().to_string();
    assert!(error.contains("needs a home directory"), "{error}");
}

#[test]
fn dot_components_are_found_wherever_they_are() {
    for path in ["/a/../b", "/a/./b", "/a/..", "..", "/a/b/."] {
        assert!(has_dot_component(path), "{path}");
    }
    for path in ["/a/b", "/a/..b", "/a/b.", "/a/.hidden", "/a//b"] {
        assert!(!has_dot_component(path), "{path}");
    }
}

#[test]
fn a_path_under_the_home_shows_as_tilde_and_only_whole_components_count() {
    let home = Some(Path::new("/home/someone"));
    assert_eq!(tilde(Path::new("/home/someone"), home), "~");
    assert_eq!(tilde(Path::new("/home/someone/a/b"), home), "~/a/b");
    assert_eq!(
        tilde(Path::new("/home/someone2/a"), home),
        "/home/someone2/a"
    );
    assert_eq!(tilde(Path::new("/etc/x"), home), "/etc/x");
    assert_eq!(tilde(Path::new("/home/someone/a"), None), "/home/someone/a");
}
