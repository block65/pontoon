//! A scratch directory for one test.

use std::io;
use std::path::{Path, PathBuf};

/// A new directory under the system's temporary one, removed when dropped.
pub struct TestDir(PathBuf);

impl TestDir {
    pub fn new() -> Self {
        let mut template = std::env::temp_dir()
            .join("pontoon-agent-XXXXXX")
            .into_os_string()
            .into_encoded_bytes();
        template.push(0);
        // SAFETY: template is a writable NUL-terminated buffer, which mkdtemp fills in.
        let made = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        assert!(!made.is_null(), "{}", io::Error::last_os_error());
        template.pop();
        // INVARIANT: mkdtemp replaces the Xs with ASCII, in a path that was a string.
        Self(String::from_utf8(template).unwrap().into())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
