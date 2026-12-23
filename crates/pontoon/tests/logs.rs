//! Log tails in bounded memory, and guest output made safe for the host's terminal.

use std::fs;

use pontoon::logfile::{LOG_TAIL_MAX_BYTES, append_rotating, read_log_tail, split_lines};
use pontoon::term::{printable, printable_bytes};

#[test]
fn printable_escapes_what_a_terminal_would_act_on() {
    assert_eq!(printable("a\tb\nc"), "a\tb\nc");
    assert_eq!(printable("line\r\nnext"), "line\nnext");
    assert_eq!(
        printable("bell\x07 esc\x1b[2J del\x7f"),
        "bell\\x07 esc\\x1b[2J del\\x7f"
    );
    // C1 controls are escaped once decoded: U+009B is a one-character CSI.
    assert_eq!(printable("csi\u{9b}2J"), "csi\\x9b2J");
    assert_eq!(printable("lone\rcr"), "lone\\x0dcr");
    assert_eq!(printable_bytes(b"bad \xff byte"), "bad \\xff byte");
}

#[test]
fn lines_split_on_lf_cr_and_crlf_keeping_their_endings() {
    assert_eq!(
        split_lines(b"a\nb\r\nc\rd"),
        [&b"a\n"[..], b"b\r\n", b"c\r", b"d"]
    );
    assert_eq!(split_lines(b""), [] as [&[u8]; 0]);
}

#[test]
fn tail_takes_the_last_lines_with_newlines_normalised() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("console.log");
    fs::write(&path, "one\r\ntwo\rthree\nfour").unwrap();
    assert_eq!(read_log_tail(&path, 2).unwrap(), "three\nfour");
    assert_eq!(read_log_tail(&path, 10).unwrap(), "one\ntwo\nthree\nfour");
    assert_eq!(read_log_tail(&path, 0).unwrap(), "");
}

#[test]
fn tail_reads_only_the_end_of_a_large_log_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("console.log");
    let line = format!("{}\n", "x".repeat(99));
    let count = usize::try_from(3 * LOG_TAIL_MAX_BYTES).unwrap() / line.len();
    fs::write(&path, line.repeat(count) + "last\n").unwrap();
    assert_eq!(read_log_tail(&path, 2).unwrap(), format!("{line}last\n"));
    let all = read_log_tail(&path, count + 1).unwrap();
    assert!(all.starts_with("[pontoon: earlier lines omitted, log tail limited to 65536 bytes]\n"));
    // Only whole lines: the window's cut-off first line is dropped.
    assert!(
        all.lines()
            .skip(1)
            .all(|kept| kept == line.trim_end() || kept == "last")
    );
    assert!(all.len() <= usize::try_from(LOG_TAIL_MAX_BYTES).unwrap() + 100);
}

#[test]
fn a_tail_short_of_lines_after_a_rotation_continues_into_the_earlier_log() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("console.log");
    fs::write(dir.path().join("console.log.1"), "one\ntwo\nthree\n").unwrap();
    fs::write(
        &path,
        "[pontoon: the console's earlier 16777216 bytes are in console.log.1]\r\nfour\n",
    )
    .unwrap();
    assert_eq!(
        read_log_tail(&path, 4).unwrap(),
        "two\nthree\n[pontoon: the console's earlier 16777216 bytes are in console.log.1]\nfour\n"
    );
    assert_eq!(read_log_tail(&path, 1).unwrap(), "four\n");
    // A log that does not start with the note, as after a relaunch, stands alone.
    fs::write(&path, "four\n").unwrap();
    assert_eq!(read_log_tail(&path, 4).unwrap(), "four\n");
}

#[test]
fn entries_appended_from_many_writers_at_once_all_survive_a_rotation() {
    const WRITERS: usize = 8;
    const ENTRIES: usize = 200;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let entry = |writer: usize, at: usize| format!("writer {writer} entry {at:04}\n");
    let total = WRITERS * ENTRIES * entry(0, 0).len();
    // Past half of everything, so the log is moved aside exactly once: a
    // second move would replace the first and lose its entries.
    let max = u64::try_from(total * 6 / 10).unwrap();
    std::thread::scope(|scope| {
        for writer in 0..WRITERS {
            let path = &path;
            scope.spawn(move || {
                for at in 0..ENTRIES {
                    append_rotating(path, entry(writer, at).as_bytes(), max).unwrap();
                }
            });
        }
    });
    let earlier = fs::read_to_string(dir.path().join("audit.log.1")).unwrap();
    let current = fs::read_to_string(&path).unwrap();
    assert!(
        u64::try_from(earlier.len()).unwrap() >= max,
        "{}",
        earlier.len()
    );
    let mut kept: Vec<&str> = earlier.lines().chain(current.lines()).collect();
    kept.sort_unstable();
    let mut sent: Vec<String> = (0..WRITERS)
        .flat_map(|writer| (0..ENTRIES).map(move |at| entry(writer, at)))
        .collect();
    sent.sort_unstable();
    assert_eq!(kept.join("\n") + "\n", sent.concat());
    // Each writer's entries are in the order it wrote them.
    for writer in 0..WRITERS {
        let own = |line: &&str| line.starts_with(&format!("writer {writer} "));
        let seen: Vec<&str> = earlier.lines().chain(current.lines()).filter(own).collect();
        assert!(seen.is_sorted(), "writer {writer}");
    }
}
