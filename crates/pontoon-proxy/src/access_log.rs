//! The access log of an attachment's requests and responses, for attachments
//! whose registration carries an `access_log` policy: files under
//! `PROXY_ACCESS_LOG`, a host directory pontoon mounts, which outlive the proxy
//! and its VM.
//!
//! The directory is flat, each name starting with an attachment's id:
//!
//! ```text
//! <attachment id>.policy.json            the policy last registered, which retention reads
//! <attachment id>.<YYYY-MM-DD>.jsonl     the events of flows started that UTC day, one a line
//! <attachment id>.<YYYY-MM-DD>.bodies/   their bodies, made by the first one logged
//!   <flow>.req, .res                     a body's bytes as they passed
//! ```
//!
//! A request that cannot be logged is refused, so a logged attachment sends
//! nothing the access log does not show.

use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow, bail};
use pontoon_proxy_proto::{BodyKind, Header, Outcome};
use serde_json::{Value, json};
use tokio::runtime::{Handle, RuntimeFlavor};
use tracing::warn;

/// What ends the name of the file holding an attachment's policy.
const POLICY_SUFFIX: &str = ".policy.json";
/// What ends the name of the file holding a day's events.
const INDEX_SUFFIX: &str = ".jsonl";
/// What ends the name of the directory holding a day's bodies.
const BODIES_SUFFIX: &str = ".bodies";
/// The longest an attachment's id is, so every name made from it is a file name.
const ID_MAX: usize = 200;
/// Free space below which no new flow is logged, so those under way can end.
const SPACE_FLOOR: u64 = 64 * 1024 * 1024;
/// How often retention runs.
const SWEEP_EVERY: Duration = Duration::from_hours(1);
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const POLICY_KEYS: [&str; 4] = ["bodies", "body_limit", "max_age_days", "max_size"];

/// What is logged of one attachment's traffic, as its registration says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Whether bodies are logged, beside each flow's headers.
    pub bodies: bool,
    /// Most of one body logged, in bytes; all of it without one.
    pub body_limit: Option<u64>,
    /// Max age of a day's log, in days; no limit without one.
    pub max_age_days: Option<u64>,
    /// Max size of the attachment's log, in bytes, the oldest days going first.
    pub max_size: Option<u64>,
}

impl Policy {
    /// The policy a registration's `access_log` holds.
    ///
    /// # Errors
    /// An unknown key, or a value of the wrong shape.
    pub fn parse(value: &Value) -> Result<Self> {
        let Some(map) = value.as_object() else {
            bail!("access_log must be an object");
        };
        if let Some(unknown) = map.keys().find(|key| !POLICY_KEYS.contains(&key.as_str())) {
            bail!("access_log: unknown key {unknown:?}");
        }
        let number = |key: &str| match map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => value
                .as_u64()
                .map(Some)
                .ok_or_else(|| anyhow!("access_log.{key} must be a whole number")),
        };
        Ok(Self {
            bodies: match map.get("bodies") {
                None => false,
                Some(Value::Bool(bodies)) => *bodies,
                Some(_) => bail!("access_log.bodies must be true or false"),
            },
            body_limit: number("body_limit")?,
            max_age_days: number("max_age_days")?,
            max_size: number("max_size")?,
        })
    }

    fn to_json(&self) -> Value {
        json!({
            "bodies": self.bodies,
            "body_limit": self.body_limit,
            "max_age_days": self.max_age_days,
            "max_size": self.max_size,
        })
    }
}

/// Run `work`, which reads or writes files, without holding up the other
/// tasks of a worker thread.
pub fn blocking<T>(work: impl FnOnce() -> T) -> T {
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

/// The days since 1970-01-01 of a time in milliseconds since then.
fn day_of(ms: u64) -> u64 {
    ms / DAY_MS
}

/// A day since 1970-01-01 as file names carry it: `YYYY-MM-DD`.
fn day_name(day: u64) -> String {
    // Days to a civil date, counting from 0000-03-01 so a leap day ends its year.
    let shifted = day + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day_of_month = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day_of_month:02}")
}

/// The day `name` is, when it is one [`day_name`] wrote.
fn day_named(name: &str) -> Option<u64> {
    let mut parts = name.split('-');
    let year: u64 = parts.next()?.parse().ok()?;
    let month: u64 = parts.next()?.parse().ok()?;
    let day_of_month: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || year < 1970 || !(1..=12).contains(&month) || day_of_month == 0 {
        return None;
    }
    let year = year - u64::from(month <= 2);
    let era = year / 400;
    let year_of_era = year % 400;
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day_of_month - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let day = (era * 146_097 + day_of_era).checked_sub(719_468)?;
    (day_name(day) == name).then_some(day)
}

/// Whether `id` can start the names of an attachment's files: no separator,
/// not hidden, and short enough for what follows it.
fn names_files(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= ID_MAX
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

/// Bytes a file created under `path` may still take.
fn free_bytes(path: &Path) -> io::Result<u64> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is a NUL-terminated string and `stat` is room for one
    // `statvfs`, which the call fills when it returns 0.
    let stat = unsafe {
        if libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        stat.assume_init()
    };
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Write `data` to `file` and start it on its way to the host. The log is
/// a 9p mount, which holds what a file is written in the VM's memory until
/// the file is closed or synced, so a proxy killed first would lose it.
/// Writeback is only started, not waited for: a host that loses power can
/// still lose what it had not put on disk.
fn write_through(file: &mut File, data: &[u8]) -> io::Result<()> {
    file.write_all(data)?;
    // SAFETY: the descriptor is open for the length of the call.
    // A file system without writeback has nothing to start, so the result
    // is not an error to report.
    let _ = unsafe { libc::sync_file_range(file.as_raw_fd(), 0, 0, libc::SYNC_FILE_RANGE_WRITE) };
    Ok(())
}

/// A day's events for one attachment, open for appending.
struct Index {
    day: u64,
    file: File,
    policy: Policy,
}

/// The access log directory, and what is open in it.
pub struct AccessLog {
    root: PathBuf,
    /// Tells flows that start in one millisecond apart.
    sequence: AtomicU64,
    /// Each attachment's latest day, by its id.
    indexes: Mutex<HashMap<String, Index>>,
}

impl AccessLog {
    /// The access log under `root`, which must take a file now.
    ///
    /// # Errors
    /// `root` cannot be written to.
    pub fn open(root: PathBuf) -> Result<Arc<Self>> {
        let probe = root.join(".writable");
        private_dir(&root)
            .and_then(|()| File::create(&probe))
            .and_then(|_| std::fs::remove_file(&probe))
            .with_context(|| format!("cannot write the access log to {}", root.display()))?;
        Ok(Arc::new(Self {
            root,
            sequence: AtomicU64::new(0),
            indexes: Mutex::new(HashMap::new()),
        }))
    }

    /// The directory the access log is under.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn index_path(&self, attachment: &str, day: u64) -> PathBuf {
        self.root
            .join(format!("{attachment}.{}{INDEX_SUFFIX}", day_name(day)))
    }

    fn policy_path(&self, attachment: &str) -> PathBuf {
        self.root.join(format!("{attachment}{POLICY_SUFFIX}"))
    }

    fn open_index(&self, attachment: &str, day: u64) -> io::Result<File> {
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.index_path(attachment, day))
    }

    /// Replace the attachment's policy file whole, so retention never reads half of one.
    fn write_policy(&self, attachment: &str, policy: &Policy) -> io::Result<()> {
        let staged = self.root.join(format!(".{attachment}{POLICY_SUFFIX}"));
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&staged)?
            .write_all(format!("{}\n", policy.to_json()).as_bytes())?;
        std::fs::rename(&staged, self.policy_path(attachment))
    }

    /// Append `line` to the events of `attachment`'s `day`. With `policy`,
    /// the attachment's policy file says the same before the line is written.
    fn append(
        &self,
        attachment: &str,
        day: u64,
        policy: Option<&Policy>,
        line: &[u8],
    ) -> io::Result<()> {
        let mut indexes = self.indexes.lock().unwrap_or_else(PoisonError::into_inner);
        let latest = indexes.get(attachment).map(|index| index.day);
        // A flow that began on an earlier day ends in that day's file.
        if latest.is_some_and(|latest| day < latest) {
            return write_through(&mut self.open_index(attachment, day)?, line);
        }
        if latest != Some(day) {
            let policy = policy.cloned().unwrap_or_default();
            self.write_policy(attachment, &policy)?;
            let file = self.open_index(attachment, day)?;
            indexes.insert(attachment.to_owned(), Index { day, file, policy });
        }
        let Some(index) = indexes.get_mut(attachment) else {
            return Err(io::Error::other("the index was not kept"));
        };
        if let Some(policy) = policy.filter(|policy| **policy != index.policy) {
            self.write_policy(attachment, policy)?;
            index.policy = policy.clone();
        }
        let written = write_through(&mut index.file, line);
        if written.is_err() {
            // Opened again by the next event, should the file have been replaced.
            indexes.remove(attachment);
        }
        written
    }

    fn check(&self, attachment: &str) -> Result<()> {
        if !names_files(attachment) {
            bail!("attachment id {attachment:?} cannot name a file");
        }
        let free = free_bytes(&self.root)
            .with_context(|| format!("cannot measure {}", self.root.display()))?;
        if free < SPACE_FLOOR {
            bail!("{} has {free} bytes free", self.root.display());
        }
        Ok(())
    }

    /// Start the log of a flow of `attachment` with its `request` event.
    ///
    /// # Errors
    /// The event cannot be written, or too little space is left to log the flow.
    pub fn begin(
        self: &Arc<Self>,
        attachment: &str,
        policy: &Policy,
        request: Value,
    ) -> Result<Arc<Flow>> {
        self.check(attachment)?;
        let now = now_ms();
        let flow = Flow {
            log: Arc::clone(self),
            attachment: attachment.to_owned(),
            day: day_of(now),
            key: format!("{now}-{}", self.sequence.fetch_add(1, Ordering::Relaxed)),
            policy: policy.clone(),
        };
        flow.event("request", request, Some(policy))?;
        Ok(Arc::new(flow))
    }

    /// Log a request of `attachment` the proxy refused.
    ///
    /// # Errors
    /// The event cannot be written.
    pub fn denied(&self, attachment: &str, policy: &Policy, mut denial: Value) -> Result<()> {
        self.check(attachment)?;
        let now = now_ms();
        denial["event"] = json!("denied");
        denial["time_ms"] = json!(now);
        self.append(
            attachment,
            day_of(now),
            Some(policy),
            format!("{denial}\n").as_bytes(),
        )
        .with_context(|| format!("cannot log a denial of {attachment}"))
    }

    /// Run retention now and every [`SWEEP_EVERY`] after.
    pub async fn keep_swept(self: Arc<Self>) {
        loop {
            let root = self.root.clone();
            if let Err(error) =
                tokio::task::spawn_blocking(move || sweep(&root, day_of(now_ms()))).await
            {
                warn!(%error, "access log retention failed");
            }
            tokio::time::sleep(SWEEP_EVERY).await;
        }
    }
}

/// One flow's entry in the access log.
pub struct Flow {
    log: Arc<AccessLog>,
    attachment: String,
    /// The day it started, whose files hold all of it.
    day: u64,
    /// Its name in the access log: when it started and a number.
    key: String,
    policy: Policy,
}

impl Flow {
    fn event(&self, event: &str, mut fields: Value, policy: Option<&Policy>) -> Result<()> {
        fields["event"] = json!(event);
        fields["flow"] = json!(self.key);
        fields["time_ms"] = json!(now_ms());
        self.log
            .append(
                &self.attachment,
                self.day,
                policy,
                format!("{fields}\n").as_bytes(),
            )
            .with_context(|| format!("cannot log flow {} of {}", self.key, self.attachment))
    }

    /// Log what happened to the flow after its request went out. The
    /// request has left by then, so a failure is warned of, not answered.
    pub fn note(&self, event: &str, fields: Value) {
        if let Err(error) = self.event(event, fields, None) {
            warn!(
                attachment = self.attachment.as_str(),
                error = %format!("{error:#}"),
                "access log incomplete for a flow"
            );
        }
    }

    /// The log of one of the flow's bodies.
    #[must_use]
    pub fn body(self: &Arc<Self>, body_kind: BodyKind) -> BodyLog {
        BodyLog {
            flow: Arc::clone(self),
            body_kind,
            file: None,
            kept: 0,
            error: None,
        }
    }
}

/// `headers` as an event holds them.
#[must_use]
pub fn headers(headers: &[Header]) -> Value {
    headers
        .iter()
        .map(|header| json!([header.name, header.value]))
        .collect()
}

/// One body's log: its bytes in a file of their own when the policy keeps
/// bodies, and an event once it ends.
pub struct BodyLog {
    flow: Arc<Flow>,
    body_kind: BodyKind,
    /// The body's file, made by its first byte kept.
    file: Option<File>,
    /// Bytes written to the file.
    kept: u64,
    /// Why the file is short of what the policy keeps.
    error: Option<String>,
}

impl BodyLog {
    /// The body's file, as its event names it: its path under the access log directory.
    fn file_name(&self) -> String {
        let extension = match self.body_kind {
            BodyKind::Request => "req",
            BodyKind::Response => "res",
        };
        format!(
            "{}.{}{BODIES_SUFFIX}/{}.{extension}",
            self.flow.attachment,
            day_name(self.flow.day),
            self.flow.key
        )
    }

    fn create(&self) -> io::Result<File> {
        let path = self.flow.log.root.join(self.file_name());
        if let Some(bodies) = path.parent() {
            private_dir(bodies)?;
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }

    /// More of the body passed through.
    pub fn chunk(&mut self, data: &[u8]) {
        if !self.flow.policy.bodies || self.error.is_some() {
            return;
        }
        let room = self
            .flow
            .policy
            .body_limit
            .map_or(u64::MAX, |limit| limit.saturating_sub(self.kept));
        let data = &data[..usize::try_from(room).map_or(data.len(), |room| room.min(data.len()))];
        if data.is_empty() {
            return;
        }
        let written = match &mut self.file {
            Some(file) => write_through(file, data),
            None => self
                .create()
                .and_then(|file| write_through(self.file.insert(file), data)),
        };
        match written {
            Ok(()) => self.kept += data.len() as u64,
            Err(error) => {
                warn!(
                    attachment = self.flow.attachment.as_str(),
                    flow = self.flow.key.as_str(),
                    %error,
                    "access log incomplete for a body"
                );
                self.error = Some(error.to_string());
            }
        }
    }

    /// The body ended after `bytes`, with `outcome`.
    pub fn end(&mut self, bytes: u64, outcome: Outcome) {
        let file = self.file.take().map(|_| self.file_name());
        self.flow.note(
            "body",
            json!({
                "body": self.body_kind.name(),
                "bytes": bytes,
                "kept": self.kept,
                "file": file,
                "outcome": outcome.name(),
                "error": self.error,
            }),
        );
    }
}

/// The bytes of `path`: a file's, or those of the files in a directory.
fn bytes_of(path: &Path) -> u64 {
    match std::fs::read_dir(path) {
        Ok(entries) => entries
            .flatten()
            .filter_map(|entry| entry.metadata().ok())
            .filter(std::fs::Metadata::is_file)
            .map(|meta| meta.len())
            .sum(),
        Err(_) => std::fs::metadata(path).map_or(0, |meta| meta.len()),
    }
}

/// The attachment id a name in the access log directory starts with, and the
/// day it holds; no day for a policy file. `None` for any other name.
fn entry_named(name: &str) -> Option<(&str, Option<u64>)> {
    let (id, day) = if let Some(id) = name.strip_suffix(POLICY_SUFFIX) {
        (id, None)
    } else {
        let dated = name
            .strip_suffix(INDEX_SUFFIX)
            .or_else(|| name.strip_suffix(BODIES_SUFFIX))?;
        let (id, day) = dated.rsplit_once('.')?;
        (id, Some(day_named(day)?))
    };
    names_files(id).then_some((id, day))
}

/// Apply each attachment's policy under `root` as of `today`: days older than
/// `max_age_days` go, then the oldest until what is left fits `max_size`.
/// Today's log stays whatever it takes.
pub fn sweep(root: &Path, today: u64) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    // Each attachment's days, oldest first, with the file and directory of each.
    let mut attachments: BTreeMap<String, BTreeMap<u64, Vec<PathBuf>>> = BTreeMap::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some((id, Some(day))) = name.to_str().and_then(entry_named) {
            attachments
                .entry(id.to_owned())
                .or_default()
                .entry(day)
                .or_default()
                .push(entry.path());
        }
    }
    for (id, days) in attachments {
        let policy = std::fs::read(root.join(format!("{id}{POLICY_SUFFIX}")))
            .map_err(anyhow::Error::from)
            .and_then(|bytes| Ok(serde_json::from_slice::<Value>(&bytes)?))
            .and_then(|value| Policy::parse(&value));
        match policy {
            Ok(policy) => prune(&policy, days, today),
            Err(error) => warn!(
                attachment = id.as_str(),
                error = %format!("{error:#}"),
                "access log not pruned: no policy to apply"
            ),
        }
    }
}

/// Remove from one attachment's `days` those `policy` no longer allows as of `today`.
fn prune(policy: &Policy, days: BTreeMap<u64, Vec<PathBuf>>, today: u64) {
    let remove = |paths: &[PathBuf]| {
        for path in paths {
            let removed = if path.is_dir() {
                std::fs::remove_dir_all(path)
            } else {
                std::fs::remove_file(path)
            };
            if let Err(error) = removed {
                warn!(path = %path.display(), %error, "access log day not removed");
            }
        }
    };
    let mut days: Vec<(u64, Vec<PathBuf>)> = days.into_iter().collect();
    if let Some(max_age_days) = policy.max_age_days {
        days.retain(|(day, paths)| {
            let old = *day < today && today - day > max_age_days;
            if old {
                remove(paths);
            }
            !old
        });
    }
    let Some(max_size) = policy.max_size else {
        return;
    };
    let sizes: Vec<u64> = days
        .iter()
        .map(|(_, paths)| paths.iter().map(|path| bytes_of(path)).sum())
        .collect();
    let mut total: u64 = sizes.iter().sum();
    for ((day, paths), size) in days.iter().zip(sizes) {
        if total <= max_size || *day >= today {
            break;
        }
        remove(paths);
        total -= size;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(path: &Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .expect("the index")
            .lines()
            .map(|line| serde_json::from_str(line).expect("an event"))
            .collect()
    }

    fn logging_bodies(body_limit: Option<u64>) -> Policy {
        Policy {
            bodies: true,
            body_limit,
            ..Policy::default()
        }
    }

    #[test]
    fn days_are_named_by_their_utc_date_and_read_back() {
        for (day, name) in [
            (0, "1970-01-01"),
            (59, "1970-03-01"),
            (11_016, "2000-02-29"),
            (11_017, "2000-03-01"),
            (20_817, "2026-12-30"),
            (20_819, "2027-01-01"),
        ] {
            assert_eq!(day_name(day), name);
            assert_eq!(day_named(name), Some(day), "{name}");
        }
        for name in [
            "2026-02-30",
            "2026-13-01",
            "2026-1-1",
            "today",
            "1969-12-31",
        ] {
            assert_eq!(day_named(name), None, "{name}");
        }
    }

    #[test]
    fn names_are_read_from_the_right() {
        assert_eq!(
            entry_named("myapp.agent.outbound.2026-12-30.jsonl"),
            Some(("myapp.agent.outbound", Some(20_817)))
        );
        assert_eq!(
            entry_named("a.2026-12-29.2026-12-30.bodies"),
            Some(("a.2026-12-29", Some(20_817)))
        );
        assert_eq!(entry_named("a.b.c.policy.json"), Some(("a.b.c", None)));
        for name in [
            ".a.policy.json",
            ".writable",
            "a.2026-12-30.txt",
            "a.2026-13-30.jsonl",
            "2026-12-30.jsonl",
            ".policy.json",
        ] {
            assert_eq!(entry_named(name), None, "{name}");
        }
    }

    #[test]
    fn a_policy_parses_and_refuses_what_it_does_not_know() {
        let policy = Policy::parse(&json!({"bodies": true, "body_limit": 10, "max_age_days": 3}));
        assert_eq!(
            policy.ok(),
            Some(Policy {
                bodies: true,
                body_limit: Some(10),
                max_age_days: Some(3),
                max_size: None,
            })
        );
        assert_eq!(Policy::parse(&json!({})).ok(), Some(Policy::default()));
        for bad in [
            json!({"bodies": "yes"}),
            json!({"max_age_days": -1}),
            json!({"keep": 1}),
            json!([]),
        ] {
            assert!(Policy::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_flow_is_logged_as_events_and_its_bodies_as_sent() -> Result<()> {
        let root = tempfile::tempdir()?;
        let access_log = AccessLog::open(root.path().to_owned())?;
        let policy = logging_bodies(Some(5));
        let flow = access_log.begin("w.default.out", &policy, json!({"method": "POST"}))?;
        let mut request = flow.body(BodyKind::Request);
        request.chunk(b"hel");
        request.chunk(b"lo world");
        request.end(11, Outcome::Complete);
        let mut response = flow.body(BodyKind::Response);
        response.end(0, Outcome::Complete);

        let events = lines(&access_log.index_path("w.default.out", flow.day));
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["event"], "request");
        assert_eq!(events[0]["method"], "POST");
        assert_eq!(events[0]["flow"], json!(flow.key));
        assert_eq!(events[1]["bytes"], 11);
        assert_eq!(events[1]["kept"], 5);
        // The file is named from the access log directory.
        assert_eq!(
            events[1]["file"],
            json!(format!(
                "w.default.out.{}.bodies/{}.req",
                day_name(flow.day),
                flow.key
            ))
        );
        let file = events[1]["file"].as_str().expect("the body's file");
        assert_eq!(std::fs::read(root.path().join(file))?, b"hello");
        // A body with nothing in it has no file.
        assert_eq!(events[2]["file"], Value::Null);
        let written = std::fs::read(root.path().join("w.default.out.policy.json"))?;
        assert_eq!(Policy::parse(&serde_json::from_slice(&written)?)?, policy);
        Ok(())
    }

    #[test]
    fn without_bodies_only_their_sizes_are_logged() -> Result<()> {
        let root = tempfile::tempdir()?;
        let access_log = AccessLog::open(root.path().to_owned())?;
        let flow = access_log.begin("w.default.out", &Policy::default(), json!({}))?;
        let mut body = flow.body(BodyKind::Request);
        body.chunk(b"secret");
        body.end(6, Outcome::Complete);
        let events = lines(&access_log.index_path("w.default.out", flow.day));
        assert_eq!(events[1]["bytes"], 6);
        assert_eq!(events[1]["kept"], 0);
        // The day's events and the policy: no directory of bodies.
        assert_eq!(std::fs::read_dir(root.path())?.count(), 2);
        Ok(())
    }

    #[test]
    fn an_id_that_cannot_name_a_file_is_refused() -> Result<()> {
        let root = tempfile::tempdir()?;
        let access_log = AccessLog::open(root.path().to_owned())?;
        for id in ["../escape", "a/b", ".hidden", ""] {
            assert!(
                access_log.begin(id, &Policy::default(), json!({})).is_err(),
                "{id:?}"
            );
        }
        assert_eq!(std::fs::read_dir(root.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn retention_removes_old_days_then_the_oldest_over_the_byte_limit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let access_log = AccessLog::open(root.path().to_owned())?;
        let today = 20_817;
        let policy = Policy {
            max_age_days: Some(10),
            max_size: Some(250),
            ..Policy::default()
        };
        access_log.write_policy("w.default.out", &policy)?;
        let index = |day: u64| access_log.index_path("w.default.out", day);
        let bodies = |day: u64| index(day).with_extension("bodies");
        for day in [today - 11, today - 3, today - 2, today - 1, today] {
            std::fs::write(index(day), [0_u8; 40])?;
            private_dir(&bodies(day))?;
            std::fs::write(bodies(day).join("1-0.req"), [0_u8; 60])?;
        }
        // Without a policy file, nothing of an attachment goes.
        let unknown = root
            .path()
            .join(format!("other.{}.jsonl", day_name(today - 400)));
        std::fs::write(&unknown, "")?;
        // Nor does a name that is not the access log's.
        let foreign = root.path().join("w.default.out.notes");
        std::fs::write(&foreign, "")?;

        sweep(root.path(), today);

        let kept: Vec<bool> = [today - 11, today - 3, today - 2, today - 1, today]
            .iter()
            .map(|day| index(*day).exists() && bodies(*day).exists())
            .collect();
        assert_eq!(kept, [false, false, false, true, true]);
        let gone = [today - 11, today - 3, today - 2]
            .iter()
            .all(|day| !index(*day).exists() && !bodies(*day).exists());
        assert!(gone);
        assert!(unknown.exists() && foreign.exists());
        Ok(())
    }
}
