//! Where pontoon keeps runtime and state files for a user.

use std::path::Path;

use pontoon::environ::Environ;
use pontoon::paths::{getuid, resolve, runtime_root_under, state_root, valid_name};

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
