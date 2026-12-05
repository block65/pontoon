//! Unpredictable bytes from the kernel, for values the guest must not guess.

use std::fmt::Write as _;
use std::io;

/// Fill `buf` from the kernel's CSPRNG.
///
/// # Errors
/// The kernel refuses `getrandom`.
pub fn fill(buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let rest = &mut buf[filled..];
        // SAFETY: rest is a valid, writable buffer of rest.len() bytes.
        let got = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        if let Ok(got) = usize::try_from(got) {
            filled += got;
        } else {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
    Ok(())
}

/// `N` random bytes as lowercase hex.
///
/// # Errors
/// As [`fill`].
pub fn hex<const N: usize>() -> io::Result<String> {
    let mut bytes = [0_u8; N];
    fill(&mut bytes)?;
    Ok(bytes
        .iter()
        .fold(String::with_capacity(N * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        }))
}
