//! The certificate authority the proxy signs intercepted hosts' certificates with.
//!
//! It lives in a directory only the proxy's VM mounts: `ca.key` and `ca.crt`,
//! generated here the first time, kept across restarts so consumers trust the
//! same certificate. Consumers receive only `ca.crt`.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
    date_time_ymd,
};

/// The CA's certificate file in its directory.
pub const CERTIFICATE: &str = "ca.crt";
/// The CA's private key file in its directory.
pub const KEY: &str = "ca.key";
/// The CA's common name.
const COMMON_NAME: &str = "pontoon proxy CA";
/// Years a generated CA is valid for.
const VALID_YEARS: i32 = 10;
/// Largest PEM file read.
const PEM_MAX: u64 = 64 * 1024;

/// The CA as PEM text.
pub struct Authority {
    /// The certificate.
    pub certificate: String,
    /// The private key.
    pub key: String,
}

/// The CA in `dir`, generated there when neither file exists.
///
/// # Errors
/// Only one of the two files exists, a file is not a regular file or cannot
/// be read, or a new CA cannot be generated or written.
pub fn load_or_generate(dir: &Path) -> Result<Authority> {
    let certificate = read_pem(&dir.join(CERTIFICATE))?;
    let key = read_pem(&dir.join(KEY))?;
    match (certificate, key) {
        (Some(certificate), Some(key)) => Ok(Authority { certificate, key }),
        (None, None) => generate(dir),
        (Some(_), None) => bail!(
            "{} exists without {}; remove it to generate a new CA",
            dir.join(CERTIFICATE).display(),
            dir.join(KEY).display()
        ),
        (None, Some(_)) => bail!(
            "{} exists without {}; remove it to generate a new CA",
            dir.join(KEY).display(),
            dir.join(CERTIFICATE).display()
        ),
    }
}

fn generate(dir: &Path) -> Result<Authority> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("cannot create {}", dir.display()))?;
    let key = KeyPair::generate().context("cannot generate the CA key")?;
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, COMMON_NAME);
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let year = current_year();
    params.not_before = date_time_ymd(year - 1, 1, 1);
    params.not_after = date_time_ymd(year + VALID_YEARS, 1, 1);
    let certificate = params
        .self_signed(&key)
        .context("cannot sign the CA certificate")?;
    let authority = Authority {
        certificate: certificate.pem(),
        key: key.serialize_pem(),
    };
    // The key first: a certificate without its key is refused at the next start.
    write_new(dir, KEY, authority.key.as_bytes(), 0o600)?;
    write_new(dir, CERTIFICATE, authority.certificate.as_bytes(), 0o644)?;
    Ok(authority)
}

/// The calendar year now, near enough for a validity period's bounds.
fn current_year() -> i32 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    // 365.2425 days a year, in seconds.
    let years = seconds / 31_556_952;
    1970 + i32::try_from(years).unwrap_or(0)
}

/// `path`'s contents, if it exists; never through a symlink, never anything but a small regular file.
fn read_pem(path: &Path) -> Result<Option<String>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot open {}", path.display()));
        }
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > PEM_MAX {
        bail!("{} is not a PEM file", path.display());
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(Some(text))
}

/// Write `name` in `dir` through a fresh temporary file renamed into place.
fn write_new(dir: &Path, name: &str, contents: &[u8], mode: u32) -> Result<()> {
    let temporary = dir.join(format!(".{name}.{}", std::process::id()));
    let _ = std::fs::remove_file(&temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .with_context(|| format!("cannot create {}", temporary.display()))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write {}", temporary.display()))?;
    std::fs::rename(&temporary, dir.join(name))
        .with_context(|| format!("cannot move {} into place", temporary.display()))
}
