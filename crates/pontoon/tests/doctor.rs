//! `pontoon doctor`'s estimates: locked memory per topology and memory per VM.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use pontoon::compose::Compose;
use pontoon::doctor::{
    DECOMPRESS_RATIO, KERNEL_FIXED_MB, MEMLOCK_OVERLAP_VMS, MEMLOCK_PER_VM_BYTES, MIN_HEADROOM_MB,
    MemoryEstimate, disk_swap, doctor, gzip_isize, memlock_recommended_bytes,
    memlock_required_bytes, memlock_sufficient, memlock_vm_capacity,
};
use pontoon::environ::Environ;
use pontoon::layers::{runtime_memory_mb, started_layers};
use pontoon::project::Project;
use pontoon::yaml::{Map, Node, parse};

const MIB: u64 = 1024 * 1024;

#[test]
fn memlock_required_is_per_vm_plus_one_restart_overlap() {
    assert_eq!(
        memlock_required_bytes(3),
        (3 + MEMLOCK_OVERLAP_VMS) * MEMLOCK_PER_VM_BYTES
    );
    assert_eq!(memlock_required_bytes(0), 0);
    for vm_count in [1, 4, 27, 29] {
        assert_eq!(
            memlock_required_bytes(vm_count) - vm_count * MEMLOCK_PER_VM_BYTES,
            MEMLOCK_OVERLAP_VMS * MEMLOCK_PER_VM_BYTES
        );
    }
    assert!(memlock_required_bytes(64) > memlock_required_bytes(32));
}

#[test]
fn memlock_limit_that_only_fits_running_vms_is_insufficient() {
    for vm_count in [1, 16, 27] {
        assert!(!memlock_sufficient(
            Some(vm_count * MEMLOCK_PER_VM_BYTES),
            vm_count
        ));
    }
}

#[test]
fn memlock_sufficiency_at_its_edges() {
    assert!(memlock_sufficient(None, 10_000));
    assert!(memlock_sufficient(Some(8 * MIB), 15));
    assert!(!memlock_sufficient(Some(8 * MIB), 16));
    assert!(!memlock_sufficient(Some(0), 1));
    for vm_count in [1, 7, 22, 100] {
        assert!(memlock_sufficient(
            Some(memlock_required_bytes(vm_count)),
            vm_count
        ));
        assert!(!memlock_sufficient(
            Some(memlock_required_bytes(vm_count) - 1),
            vm_count
        ));
    }
}

#[test]
fn memlock_recommendation_scales_with_topology_in_whole_mib() {
    // No fixed absolute limit: target hosts include routers with ~128 MB of RAM.
    for vm_count in [1, 3, 8, 27, 30, 101, 200] {
        let recommended = memlock_recommended_bytes(vm_count);
        assert_eq!(recommended % MIB, 0);
        assert!(recommended > memlock_required_bytes(vm_count));
        assert!(memlock_sufficient(Some(recommended), vm_count));
    }
    assert!(memlock_recommended_bytes(4) < memlock_recommended_bytes(40));
    assert!(memlock_recommended_bytes(4) <= 8 * MIB);
    // README: 29 vms need 15 MiB and are told to set 16 MiB.
    assert_eq!(memlock_required_bytes(29), 15 * MIB);
    assert_eq!(memlock_recommended_bytes(29), 16 * MIB);
}

#[test]
fn memlock_capacity_reserves_the_overlap_vm_and_agrees_with_sufficiency() {
    assert_eq!(memlock_vm_capacity(Some(0)), 0);
    assert_eq!(memlock_vm_capacity(Some(MEMLOCK_PER_VM_BYTES - 1)), 0);
    assert_eq!(memlock_vm_capacity(Some(MEMLOCK_PER_VM_BYTES)), 0);
    assert_eq!(memlock_vm_capacity(Some(MEMLOCK_PER_VM_BYTES * 2)), 1);
    assert_eq!(memlock_vm_capacity(Some(8 * MIB)), 15);
    assert_eq!(memlock_vm_capacity(Some(MEMLOCK_PER_VM_BYTES * 3 + 1)), 2);
    assert!(memlock_vm_capacity(None) > 1_000_000);
    for vm_count in [1, 15, 29] {
        assert_eq!(
            memlock_vm_capacity(Some(memlock_required_bytes(vm_count))),
            vm_count
        );
    }
    // The doctor prints both numbers in one warning, so they must agree at any limit.
    for limit in [0, 1, 8 * MIB, 9_961_472, 12_345_678, 100 * MIB] {
        let capacity = memlock_vm_capacity(Some(limit));
        assert!(memlock_sufficient(Some(limit), capacity), "{limit}");
        assert!(!memlock_sufficient(Some(limit), capacity + 1), "{limit}");
    }
}

#[test]
fn memory_estimate_charges_declared_runtime_once_serving() {
    let estimate = MemoryEstimate::new(128, 16 * MIB, Some(37 * MIB), 50);
    assert!((estimate.rootfs_mb - 37.0).abs() < f64::EPSILON);
    // At boot the compressed initrd is still held beside the unpacked rootfs.
    assert!((estimate.boot_free_mb - (128.0 - KERNEL_FIXED_MB - 16.0 - 37.0)).abs() < 1e-9);
    // Once serving it is freed, and the service's own data takes its place.
    assert!((estimate.serving_free_mb - (128.0 - KERNEL_FIXED_MB - 37.0 - 50.0)).abs() < 1e-9);
    assert!((estimate.free_mb() - estimate.serving_free_mb).abs() < f64::EPSILON);
}

#[test]
fn memory_estimate_suggests_a_size_that_passes() {
    let estimate = MemoryEstimate::new(128, 16 * MIB, Some(37 * MIB), 70);
    assert!(estimate.free_mb() < MIN_HEADROOM_MB);
    let again = MemoryEstimate::new(estimate.min_memory_mb, 16 * MIB, Some(37 * MIB), 70);
    assert!(again.free_mb() >= MIN_HEADROOM_MB);
}

#[test]
fn memory_estimate_falls_back_to_ratio_without_rootfs_size() {
    let estimate = MemoryEstimate::new(128, 10 * MIB, None, 0);
    assert!((estimate.rootfs_mb - 10.0 * DECOMPRESS_RATIO).abs() < 1e-9);
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut child = Command::new("gzip")
        .arg("-c")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("gzip");
    child.stdin.take().unwrap().write_all(data).unwrap();
    child.wait_with_output().unwrap().stdout
}

#[test]
fn gzip_isize_is_the_uncompressed_size() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("initrd.gz");
    let data = b"pontoon".repeat(10_000);
    fs::write(&path, gzip(&data)).unwrap();
    assert_eq!(gzip_isize(&path), Some(data.len() as u64));
}

fn service(yaml: &str) -> Map {
    match parse(yaml).unwrap() {
        Some(Node::Map(map)) => map,
        other => panic!("{other:?}"),
    }
}

fn write_layers(base: &Path, layers: &[(&str, &str)]) {
    for (name, declaration) in layers {
        let dir = base.join("layers").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("layer.yml"), declaration).unwrap();
    }
}

#[test]
fn runtime_memory_counts_only_started_layers() {
    let dir = tempfile::tempdir().unwrap();
    write_layers(
        dir.path(),
        &[
            ("db", "runtime_memory: 40m\n"),
            ("tools", "runtime_memory: 9m\n"),
            ("plain", ""),
        ],
    );
    let svc = service("layers: [db, tools, plain]\nkernel_args: {svc.start: 'db,plain'}\n");
    assert_eq!(
        runtime_memory_mb(dir.path(), &svc).unwrap(),
        [("db".to_owned(), 40)]
    );
    let svc = service("layers: [db, tools, plain]\nkernel_args: {svc.pre: tools, svc.start: db}\n");
    assert_eq!(started_layers(&svc), ["db", "tools"]);
    assert_eq!(
        runtime_memory_mb(dir.path(), &service("layers: [db]\n")).unwrap(),
        []
    );
}

#[test]
fn stdlib_postgres_declares_runtime_memory() {
    let svc = service("layers: [postgres]\nkernel_args: {svc.start: postgres}\n");
    let declared = runtime_memory_mb(Path::new("/nonexistent"), &svc).unwrap();
    assert!(matches!(declared.as_slice(), [(name, mb)] if name == "postgres" && *mb > 0));
}

#[test]
fn runtime_memory_note_lists_only_vms_starting_undeclared_layers() {
    let dir = tempfile::tempdir().unwrap();
    write_layers(
        dir.path(),
        &[("db", "runtime_memory: 40m\n"), ("plain", "")],
    );
    let build = dir.path().join("vm/build");
    fs::create_dir_all(&build).unwrap();
    let vms = ["declared", "undeclared", "idle"];
    for vm in vms {
        fs::write(build.join(format!("initrd-{vm}.gz")), gzip(b"x")).unwrap();
    }
    let yml = dir.path().join("pontoon.yml");
    fs::write(
        &yml,
        "services:
  declared: {layers: [db], kernel_args: {svc.start: db}}
  undeclared: {layers: [db, plain], kernel_args: {svc.start: 'db,plain'}}
  idle: {layers: [plain]}
",
    )
    .unwrap();
    let env: Environ = [
        ("HOME", "/nonexistent"),
        ("XDG_RUNTIME_DIR", "/nonexistent"),
    ]
    .into_iter()
    .collect();
    let project = Project::new(
        Compose::load(&yml, &env, &mut Vec::new()).unwrap(),
        Some("doc"),
        &env,
    )
    .unwrap();
    let mut out = Vec::new();
    // The host may lack QEMU or a kernel; only the note matters here.
    let _ = doctor(&project, &mut out);
    let out = String::from_utf8(out).unwrap();
    let notes: Vec<&str> = out
        .lines()
        .filter(|line| line.contains("runtime_memory"))
        .collect();
    assert_eq!(notes.len(), 1, "{out}");
    assert!(notes[0].contains("note: undeclared start"), "{out}");
    assert!(out.contains("[ok] declared: 256m ram,"), "{out}");
    assert!(out.contains("(kernel + rootfs + 40m db)"), "{out}");
}

#[test]
fn swap_counts_as_on_disk_unless_it_is_zram() {
    let swaps = "\
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/zram0                              partition\t32754684\t19861584\t100
/dev/nvme0n1p3                          partition\t8388604\t0\t\t-2
/swapfile                               file\t\t4194300\t\t0\t\t-3
";
    assert_eq!(disk_swap(swaps), ["/dev/nvme0n1p3", "/swapfile"]);
    assert_eq!(
        disk_swap("Filename\tType\tSize\tUsed\tPriority\n"),
        Vec::<String>::new()
    );
}
