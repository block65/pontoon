//! The durable record of an attachment's traffic, for attachments whose
//! registration carries a `record` policy: files under `PROXY_RECORDS`, a
//! host directory pontoon mounts, which outlive the proxy and its VM.
//!
//! ```text
//! <attachment id>/
//!   policy.json             the policy last registered, which retention reads
//!   <YYYY-MM-DD>/           the UTC day its flows started
//!     flows.jsonl           one event a line, appended
//!     <flow>.req, .res      a body's bytes as they passed
//! ```
//!
//! A request that cannot be recorded is refused, so a recorded attachment
//! sends nothing the record does not show.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write as _};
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

/// The file in an attachment's directory holding its policy.
const POLICY_FILE: &str = "policy.json";
/// The file in a day's directory holding its events.
const INDEX_FILE: &str = "flows.jsonl";
/// Free space below which no new flow is recorded, so those under way can end.
const SPACE_FLOOR: u64 = 64 * 1024 * 1024;
/// How often retention runs.
const SWEEP_EVERY: Duration = Duration::from_hours(1);
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const POLICY_KEYS: [&str; 4] = ["bodies", "body_max", "keep_days", "keep_bytes"];

/// What is kept of one attachment's traffic, as its registration says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Whether bodies are kept, beside each flow's headers.
    pub bodies: bool,
    /// Most of one body kept; all of it without one.
    pub body_max: Option<u64>,
    /// Days a day's records are kept after it; forever without one.
    pub keep_days: Option<u64>,
    /// Most the attachment's records take, the oldest days going first.
    pub keep_bytes: Option<u64>,
}

impl Policy {
    /// The policy a registration's `record` holds.
    ///
    /// # Errors
    /// An unknown key, or a value of the wrong shape.
    pub fn parse(value: &Value) -> Result<Self> {
        let Some(map) = value.as_object() else {
            bail!("record must be an object");
        };
        if let Some(unknown) = map.keys().find(|key| !POLICY_KEYS.contains(&key.as_str())) {
            bail!("record: unknown key {unknown:?}");
        }
        let number = |key: &str| match map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => value
                .as_u64()
                .map(Some)
                .ok_or_else(|| anyhow!("record.{key} must be a whole number")),
        };
        Ok(Self {
            bodies: match map.get("bodies") {
                None => false,
                Some(Value::Bool(bodies)) => *bodies,
                Some(_) => bail!("record.bodies must be true or false"),
            },
            body_max: number("body_max")?,
            keep_days: number("keep_days")?,
            keep_bytes: number("keep_bytes")?,
        })
    }

    fn to_json(&self) -> Value {
        json!({
            "bodies": self.bodies,
            "body_max": self.body_max,
            "keep_days": self.keep_days,
            "keep_bytes": self.keep_bytes,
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

/// A day since 1970-01-01 as its directory is named: `YYYY-MM-DD`.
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

/// The day a directory named `name` holds, when it is one [`day_name`] wrote.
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

/// Whether `id` can name an attachment's directory: no separator, and not a
/// name the directory already gives a meaning.
fn names_a_directory(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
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

/// A day's events for one attachment, open for appending.
struct Index {
    day: u64,
    file: File,
    policy: Policy,
}

/// The records directory, and what is open in it.
pub struct Records {
    root: PathBuf,
    /// Tells flows that start in one millisecond apart.
    sequence: AtomicU64,
    /// Each attachment's latest day, by its id.
    indexes: Mutex<HashMap<String, Index>>,
}

impl Records {
    /// The records under `root`, which must take a file now.
    ///
    /// # Errors
    /// `root` cannot be written to.
    pub fn open(root: PathBuf) -> Result<Arc<Self>> {
        let probe = root.join(".writable");
        private_dir(&root)
            .and_then(|()| File::create(&probe))
            .and_then(|_| std::fs::remove_file(&probe))
            .with_context(|| format!("cannot write records to {}", root.display()))?;
        Ok(Arc::new(Self {
            root,
            sequence: AtomicU64::new(0),
            indexes: Mutex::new(HashMap::new()),
        }))
    }

    /// The directory the records are under.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn day_dir(&self, attachment: &str, day: u64) -> PathBuf {
        self.root.join(attachment).join(day_name(day))
    }

    fn open_index(&self, attachment: &str, day: u64) -> io::Result<File> {
        let dir = self.day_dir(attachment, day);
        private_dir(&dir)?;
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(INDEX_FILE))
    }

    /// Replace the attachment's policy file whole, so retention never reads half of one.
    fn write_policy(&self, attachment: &str, policy: &Policy) -> io::Result<()> {
        let dir = self.root.join(attachment);
        private_dir(&dir)?;
        let staged = dir.join(format!(".{POLICY_FILE}"));
        std::fs::write(&staged, format!("{}\n", policy.to_json()))?;
        std::fs::rename(&staged, dir.join(POLICY_FILE))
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
            return self.open_index(attachment, day)?.write_all(line);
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
        let written = index.file.write_all(line);
        if written.is_err() {
            // Opened again by the next event, should the directory have been replaced.
            indexes.remove(attachment);
        }
        written
    }

    fn check(&self, attachment: &str) -> Result<()> {
        if !names_a_directory(attachment) {
            bail!("attachment id {attachment:?} cannot name a directory");
        }
        let free = free_bytes(&self.root)
            .with_context(|| format!("cannot measure {}", self.root.display()))?;
        if free < SPACE_FLOOR {
            bail!("{} has {free} bytes free", self.root.display());
        }
        Ok(())
    }

    /// Start the record of a flow of `attachment` with its `request` event.
    ///
    /// # Errors
    /// The event cannot be written, or too little space is left to record the flow.
    pub fn begin(
        self: &Arc<Self>,
        attachment: &str,
        policy: &Policy,
        request: Value,
    ) -> Result<Arc<Flow>> {
        self.check(attachment)?;
        let now = now_ms();
        let flow = Flow {
            records: Arc::clone(self),
            attachment: attachment.to_owned(),
            day: day_of(now),
            key: format!("{now}-{}", self.sequence.fetch_add(1, Ordering::Relaxed)),
            policy: policy.clone(),
        };
        flow.event("request", request, Some(policy))?;
        Ok(Arc::new(flow))
    }

    /// Record a request of `attachment` the proxy refused.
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
        .with_context(|| format!("cannot record a denial of {attachment}"))
    }

    /// Run retention now and every [`SWEEP_EVERY`] after.
    pub async fn keep_swept(self: Arc<Self>) {
        loop {
            let root = self.root.clone();
            if let Err(error) =
                tokio::task::spawn_blocking(move || sweep(&root, day_of(now_ms()))).await
            {
                warn!(%error, "record retention failed");
            }
            tokio::time::sleep(SWEEP_EVERY).await;
        }
    }
}

/// One flow's record.
pub struct Flow {
    records: Arc<Records>,
    attachment: String,
    /// The day it started, whose directory holds all of it.
    day: u64,
    /// Its name in the record: when it started and a number.
    key: String,
    policy: Policy,
}

impl Flow {
    fn event(&self, event: &str, mut fields: Value, policy: Option<&Policy>) -> Result<()> {
        fields["event"] = json!(event);
        fields["flow"] = json!(self.key);
        fields["time_ms"] = json!(now_ms());
        self.records
            .append(
                &self.attachment,
                self.day,
                policy,
                format!("{fields}\n").as_bytes(),
            )
            .with_context(|| format!("cannot record flow {} of {}", self.key, self.attachment))
    }

    /// Record what happened to the flow after its request went out. The
    /// request has left by then, so a failure is logged, not answered.
    pub fn note(&self, event: &str, fields: Value) {
        if let Err(error) = self.event(event, fields, None) {
            warn!(
                attachment = self.attachment.as_str(),
                error = %format!("{error:#}"),
                "flow record incomplete"
            );
        }
    }

    /// The record of one of the flow's bodies.
    #[must_use]
    pub fn body(self: &Arc<Self>, body_kind: BodyKind) -> BodyRecord {
        BodyRecord {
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

/// One body's record: its bytes in a file of their own when the policy keeps
/// bodies, and an event once it ends.
pub struct BodyRecord {
    flow: Arc<Flow>,
    body_kind: BodyKind,
    /// The body's file, made by its first byte kept.
    file: Option<File>,
    /// Bytes written to the file.
    kept: u64,
    /// Why the file is short of what the policy keeps.
    error: Option<String>,
}

impl BodyRecord {
    fn file_name(&self) -> String {
        let extension = match self.body_kind {
            BodyKind::Request => "req",
            BodyKind::Response => "res",
        };
        format!("{}.{extension}", self.flow.key)
    }

    /// More of the body passed through.
    pub fn chunk(&mut self, data: &[u8]) {
        if !self.flow.policy.bodies || self.error.is_some() {
            return;
        }
        let room = self
            .flow
            .policy
            .body_max
            .map_or(u64::MAX, |limit| limit.saturating_sub(self.kept));
        let data = &data[..usize::try_from(room).map_or(data.len(), |room| room.min(data.len()))];
        if data.is_empty() {
            return;
        }
        let written = match &mut self.file {
            Some(file) => file.write_all(data),
            None => OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(
                    self.flow
                        .records
                        .day_dir(&self.flow.attachment, self.flow.day)
                        .join(self.file_name()),
                )
                .and_then(|file| self.file.insert(file).write_all(data)),
        };
        match written {
            Ok(()) => self.kept += data.len() as u64,
            Err(error) => {
                warn!(
                    attachment = self.flow.attachment.as_str(),
                    flow = self.flow.key.as_str(),
                    %error,
                    "body record incomplete"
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

/// The bytes of the files in `dir`.
fn dir_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.metadata().ok())
        .filter(std::fs::Metadata::is_file)
        .map(|meta| meta.len())
        .sum()
}

/// Apply each attachment's policy under `root` as of `today`: days older than
/// `keep_days` go, then the oldest until what is left fits `keep_bytes`.
/// Today's records stay whatever they take.
pub fn sweep(root: &Path, today: u64) {
    let Ok(attachments) = std::fs::read_dir(root) else {
        return;
    };
    for attachment in attachments.flatten() {
        let dir = attachment.path();
        if !attachment.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let policy = std::fs::read(dir.join(POLICY_FILE))
            .map_err(anyhow::Error::from)
            .and_then(|bytes| Ok(serde_json::from_slice::<Value>(&bytes)?))
            .and_then(|value| Policy::parse(&value));
        let policy = match policy {
            Ok(policy) => policy,
            Err(error) => {
                warn!(
                    attachment = %attachment.file_name().to_string_lossy(),
                    error = %format!("{error:#}"),
                    "records kept: no policy to apply"
                );
                continue;
            }
        };
        let mut days: Vec<(u64, PathBuf)> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .filter_map(|entry| Some((day_named(entry.file_name().to_str()?)?, entry.path())))
            .filter(|(day, _)| *day < today)
            .collect();
        days.sort_unstable();
        let remove = |path: &Path| {
            if let Err(error) = std::fs::remove_dir_all(path) {
                warn!(path = %path.display(), %error, "records not removed");
            }
        };
        if let Some(keep_days) = policy.keep_days {
            days.retain(|(day, path)| {
                let old = today - day > keep_days;
                if old {
                    remove(path);
                }
                !old
            });
        }
        let Some(keep_bytes) = policy.keep_bytes else {
            continue;
        };
        let mut sizes: Vec<u64> = days.iter().map(|(_, path)| dir_bytes(path)).collect();
        let mut total: u64 = sizes.iter().sum::<u64>() + dir_bytes(&dir.join(day_name(today)));
        let mut oldest = 0;
        while total > keep_bytes && oldest < days.len() {
            remove(&days[oldest].1);
            total -= std::mem::take(&mut sizes[oldest]);
            oldest += 1;
        }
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

    fn keeping_bodies(body_max: Option<u64>) -> Policy {
        Policy {
            bodies: true,
            body_max,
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
    fn a_policy_parses_and_refuses_what_it_does_not_know() {
        let policy = Policy::parse(&json!({"bodies": true, "body_max": 10, "keep_days": 3}));
        assert_eq!(
            policy.ok(),
            Some(Policy {
                bodies: true,
                body_max: Some(10),
                keep_days: Some(3),
                keep_bytes: None,
            })
        );
        assert_eq!(Policy::parse(&json!({})).ok(), Some(Policy::default()));
        for bad in [
            json!({"bodies": "yes"}),
            json!({"keep_days": -1}),
            json!({"keep": 1}),
            json!([]),
        ] {
            assert!(Policy::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_flow_is_recorded_as_events_and_its_bodies_as_sent() -> Result<()> {
        let root = tempfile::tempdir()?;
        let records = Records::open(root.path().to_owned())?;
        let policy = keeping_bodies(Some(5));
        let flow = records.begin("w.default.out", &policy, json!({"method": "POST"}))?;
        let mut request = flow.body(BodyKind::Request);
        request.chunk(b"hel");
        request.chunk(b"lo world");
        request.end(11, Outcome::Complete);
        let mut response = flow.body(BodyKind::Response);
        response.end(0, Outcome::Complete);

        let day = records.day_dir("w.default.out", flow.day);
        let events = lines(&day.join(INDEX_FILE));
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["event"], "request");
        assert_eq!(events[0]["method"], "POST");
        assert_eq!(events[0]["flow"], json!(flow.key));
        assert_eq!(events[1]["bytes"], 11);
        assert_eq!(events[1]["kept"], 5);
        let file = events[1]["file"].as_str().expect("the body's file");
        assert_eq!(std::fs::read(day.join(file))?, b"hello");
        // A body with nothing in it has no file.
        assert_eq!(events[2]["file"], Value::Null);
        let written = std::fs::read(root.path().join("w.default.out").join(POLICY_FILE))?;
        assert_eq!(Policy::parse(&serde_json::from_slice(&written)?)?, policy);
        Ok(())
    }

    #[test]
    fn without_bodies_only_their_sizes_are_recorded() -> Result<()> {
        let root = tempfile::tempdir()?;
        let records = Records::open(root.path().to_owned())?;
        let flow = records.begin("w.default.out", &Policy::default(), json!({}))?;
        let mut body = flow.body(BodyKind::Request);
        body.chunk(b"secret");
        body.end(6, Outcome::Complete);
        let day = records.day_dir("w.default.out", flow.day);
        let events = lines(&day.join(INDEX_FILE));
        assert_eq!(events[1]["bytes"], 6);
        assert_eq!(events[1]["kept"], 0);
        assert_eq!(std::fs::read_dir(&day)?.count(), 1);
        Ok(())
    }

    #[test]
    fn an_id_that_is_not_a_directory_name_is_refused() -> Result<()> {
        let root = tempfile::tempdir()?;
        let records = Records::open(root.path().to_owned())?;
        for id in ["../escape", "a/b", ".hidden", ""] {
            assert!(
                records.begin(id, &Policy::default(), json!({})).is_err(),
                "{id:?}"
            );
        }
        assert_eq!(std::fs::read_dir(root.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn retention_removes_old_days_then_the_oldest_over_the_byte_limit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let records = Records::open(root.path().to_owned())?;
        let today = 20_817;
        let policy = Policy {
            keep_days: Some(10),
            keep_bytes: Some(250),
            ..Policy::default()
        };
        records.write_policy("w.default.out", &policy)?;
        let day_dir = |day: u64| records.day_dir("w.default.out", day);
        for day in [today - 11, today - 3, today - 2, today - 1, today] {
            private_dir(&day_dir(day))?;
            std::fs::write(day_dir(day).join(INDEX_FILE), [0_u8; 100])?;
        }
        // Without a policy file, nothing of an attachment goes.
        let unknown = root.path().join("other").join(day_name(today - 400));
        private_dir(&unknown)?;

        sweep(root.path(), today);

        let kept: Vec<bool> = [today - 11, today - 3, today - 2, today - 1, today]
            .iter()
            .map(|day| day_dir(*day).exists())
            .collect();
        assert_eq!(kept, [false, false, false, true, true]);
        assert!(unknown.exists());
        Ok(())
    }
}
