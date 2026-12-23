//! The system calls an egress switch may still make once it is confined.
//!
//! After Landlock ([`super::sandbox`]) the switch of a built-in gateway
//! installs a seccomp filter: a call that is not in [`ALLOWED`] ends the
//! process (`SECCOMP_RET_KILL_PROCESS`). The filter reads
//! the call's number and nothing of its arguments; what a permitted
//! call may reach is Landlock's part.
//!
//! The list was not guessed. It is what the switch was seen to call, on
//! the static musl build and on glibc, through the real-VM tests and by
//! hand (ping, DNS, a large download, a stopped VM, a restarted VM, a
//! changed resolver file, the socket limit reached, a denied address),
//! with what the code shows of the paths those runs did not take. Each
//! entry says which. `slirm-sockets` lists its own calls in its `syscalls`
//! module; the gateway's part of the list is that one.
//!
//! [`ENV`] chooses otherwise: `trap` is the mode the list was observed in,
//! and `off` installs no filter.
//!
//! # Trap mode
//!
//! With `PONTOON_SECCOMP=trap` a call that is not on the list is not
//! fatal: the kernel raises `SIGSYS` (`SECCOMP_RET_TRAP`), and the handler
//! says the call's number in the switch's log, once for each number, then
//! makes the call itself and gives the caller its result, so the switch
//! runs on and one run shows every call that is missing. The handler's own
//! call passes the filter by where it is made from: the filter allows any
//! call from the one instruction `syscall(2)`'s wrapper in libc makes them
//! at, which is found by trapping a first call there. That makes trap mode
//! a diagnostic and no confinement.

use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// `trap` or `off`; anything else, or unset, enforces the filter.
pub const ENV: &str = "PONTOON_SECCOMP";

/// What the filter does about a call that is not on the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The process is killed.
    Enforce,
    /// The call is logged, then made ([trap mode](self#trap-mode)).
    Trap,
    /// No filter is installed.
    Off,
}

impl Mode {
    /// The mode [`ENV`] asks for.
    #[must_use]
    pub fn from_environment() -> Self {
        match std::env::var(ENV).as_deref() {
            Ok("trap") => Self::Trap,
            Ok("off") => Self::Off,
            _ => Self::Enforce,
        }
    }
}

/// The calls a confined switch makes. Each group says where it was found:
/// *seen* in runs under trap mode (the real-VM tests and the manual paths,
/// on the static musl build and on glibc, x86-64), or *code*, for a path
/// those runs did not take or could not show.
///
/// aarch64 has only the newer call of each pair (`ppoll` for `poll`,
/// `epoll_pwait` for `epoll_wait`, `openat` for `open`, `newfstatat` for
/// `lstat`), so the older ones are left out there; its list is the x86-64
/// one carried over by what each libc function calls, and no run has
/// checked it.
///
/// Not here, though a switch has them in it: `execve`, since glibc's
/// second start for the allocator's settings comes before the filter;
/// `futex`, since the switch has one thread and none of its locks is ever
/// contended; `getrandom`, since its hash maps are seeded before the
/// filter; and what `abort` calls (`rt_sigprocmask`, `tkill`), so a panic,
/// its message written, ends by `SIGSYS` and not by `SIGABRT`: those calls
/// would let a subverted switch signal the user's other processes where
/// Landlock is older than ABI 6.
const ALLOWED: &[libc::c_long] = &[
    // Seen. The loop's wait, and the frames of the VMs: the switch's socket
    // and the ports'.
    #[cfg(target_arch = "x86_64")]
    libc::SYS_poll,
    libc::SYS_recvfrom,
    libc::SYS_sendto,
    // Seen. A port's socket, made again when its VM starts again; the
    // sockets of the gateway's flows (slirm-sockets: stream, datagram and
    // ping), their options, their errors and the error queue (recvmsg
    // with MSG_ERRQUEUE), and their ends; the netlink socket the host's
    // addresses are listed on every ten seconds.
    libc::SYS_socket,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_setsockopt,
    libc::SYS_getsockopt,
    libc::SYS_getpeername,
    libc::SYS_recvmsg,
    libc::SYS_shutdown,
    libc::SYS_close,
    // Seen. The gateway's poll set (slirm-sockets): musl's epoll_wait is
    // epoll_pwait, glibc's is its own call.
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_epoll_wait,
    // Seen. A flow's data on its stream socket and a ping's reply; the
    // resolver file, read every second: opened (musl: open, then fcntl for
    // close-on-exec; glibc: openat), measured, read.
    libc::SYS_read,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_open,
    libc::SYS_openat,
    libc::SYS_fcntl,
    libc::SYS_fstat,
    // Seen. Whether the switch's socket is still its own, each turn
    // (musl: lstat; glibc: statx).
    #[cfg(target_arch = "x86_64")]
    libc::SYS_lstat,
    libc::SYS_statx,
    // Seen. The log.
    libc::SYS_write,
    // Seen. An interface's name by its index (SIOCGIFNAME, on a socket),
    // as the host's addresses are listed.
    libc::SYS_ioctl,
    // Seen. The allocator.
    libc::SYS_mmap,
    libc::SYS_munmap,
    libc::SYS_brk,
    // Seen. The switch's socket is gone, and it leaves.
    libc::SYS_exit_group,
    // Code. The kernel makes this call itself, at the place of a poll
    // that a stop interrupted, when the process is continued (SIGSTOP and
    // SIGCONT, a debugger, the freezer at a suspend). Trap mode cannot
    // show it while poll is not on the list: the poll is then the
    // handler's, and so is its restart. Seen once poll was listed.
    libc::SYS_restart_syscall,
    // Code. The allocator, for a large block that grows (realloc: mremap)
    // and for freed memory given back in place (madvise): what a queue of
    // megabytes toward a slow VM, or a thousand connections, come to.
    libc::SYS_mremap,
    libc::SYS_madvise,
    // Code. musl's allocator, for its bookkeeping where brk gives it no
    // room: it reserves address space without access and opens it a page
    // at a time (mallocng's alloc_meta). Any protection passes, as with
    // mmap: the filter reads no argument.
    libc::SYS_mprotect,
    // Code. The loop's wait and the status of a file where the libc has
    // only the newer call, or tries it first: aarch64, and std's fallback
    // from statx.
    libc::SYS_ppoll,
    libc::SYS_newfstatat,
    // Code. The clock without the vDSO, which a kernel leaves out for
    // some clock sources; with it, reading the clock is no call at all.
    libc::SYS_clock_gettime,
    // Code. The return from a signal handler: Rust's runtime handles
    // SIGSEGV to tell a stack overflow from another fault.
    libc::SYS_rt_sigreturn,
];

/// A match jumps over the rest of the list, and a jump reaches 255 at most.
const _: () = assert!(ALLOWED.len() <= u8::MAX as usize);

const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_TRAP: u32 = 0x0003_0000;
const RET_ALLOW: u32 = 0x7fff_0000;
/// `BPF_LD | BPF_W | BPF_ABS`: load a word of `struct seccomp_data`.
const LOAD: u16 = 0x20;
/// `BPF_JMP | BPF_JEQ | BPF_K`.
const JUMP_IF_EQUAL: u16 = 0x15;
/// `BPF_RET | BPF_K`.
const RETURN: u16 = 0x06;
/// Offsets into `struct seccomp_data`; the instruction pointer's two
/// halves are in this order on the little-endian targets pontoon has.
const DATA_NR: u32 = 0;
const DATA_ARCH: u32 = 4;
const DATA_IP_LOW: u32 = 8;
const DATA_IP_HIGH: u32 = 12;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

/// A call number no kernel has, made once in trap mode to find where
/// libc's `syscall` makes its calls from.
const PROBE: libc::c_long = 0x3fff_fff0;

const fn statement(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

/// Skip `over` instructions when the loaded word is `k`.
const fn skip_if_equal(k: u32, over: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: JUMP_IF_EQUAL,
        jt: over,
        jf: 0,
        k,
    }
}

/// Skip `over` instructions unless the loaded word is `k`.
const fn skip_unless_equal(k: u32, over: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: JUMP_IF_EQUAL,
        jt: 0,
        jf: over,
        k,
    }
}

/// The filter: calls of another architecture's numbering are fatal, calls
/// made at `emulator` (trap mode's own) and calls in `allowed` pass, and
/// any other gets `otherwise`.
fn program(
    allowed: &[libc::c_long],
    otherwise: u32,
    emulator: Option<usize>,
) -> Vec<libc::sock_filter> {
    let mut filter = vec![
        statement(LOAD, DATA_ARCH),
        skip_if_equal(AUDIT_ARCH, 1),
        statement(RETURN, RET_KILL_PROCESS),
    ];
    if let Some(address) = emulator {
        let address = address as u64;
        // REASON: the two halves of the address, each a word.
        #[allow(clippy::cast_possible_truncation)]
        let (low, high) = (address as u32, (address >> 32) as u32);
        filter.extend([
            statement(LOAD, DATA_IP_LOW),
            skip_unless_equal(low, 3),
            statement(LOAD, DATA_IP_HIGH),
            skip_unless_equal(high, 1),
            statement(RETURN, RET_ALLOW),
        ]);
    }
    filter.push(statement(LOAD, DATA_NR));
    if emulator.is_some() {
        // The handler's return is a call from elsewhere in libc, made
        // while SIGSYS is blocked: trapping it would end the process.
        let sigreturn = u32::try_from(libc::SYS_rt_sigreturn).unwrap_or(u32::MAX);
        filter.extend([
            skip_unless_equal(sigreturn, 1),
            statement(RETURN, RET_ALLOW),
        ]);
    }
    // Each match jumps to the last instruction.
    for (index, number) in allowed.iter().enumerate() {
        let to_allow = u8::try_from(allowed.len() - index).unwrap_or(u8::MAX);
        // An x32 call's number has bit 30 set and matches nothing here.
        let number = u32::try_from(*number).unwrap_or(u32::MAX);
        filter.push(skip_if_equal(number, to_allow));
    }
    filter.push(statement(RETURN, otherwise));
    filter.push(statement(RETURN, RET_ALLOW));
    filter
}

/// Put the calling thread, and every thread and process it starts from now
/// on, under `filter`. `no_new_privs` must be set.
fn install(filter: &[libc::sock_filter]) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: libc::c_ushort::try_from(filter.len())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: program names filter.len() valid instructions, which the kernel copies.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0_u32,
            &raw const program,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Hold the calling thread to the calls of [`ALLOWED`] as `mode` says.
/// `Ok(false)` when `mode` asks for no filter.
///
/// # Errors
/// The kernel has no seccomp filters, or refused this one; nothing is in force then.
pub fn confine(mode: Mode) -> io::Result<bool> {
    confine_to(ALLOWED, mode)
}

fn confine_to(allowed: &[libc::c_long], mode: Mode) -> io::Result<bool> {
    match mode {
        Mode::Off => Ok(false),
        Mode::Enforce => install(&program(allowed, RET_KILL_PROCESS, None)).map(|()| true),
        Mode::Trap => {
            let emulator = trap::start()?;
            install(&program(allowed, RET_TRAP, Some(emulator))).map(|()| true)
        }
    }
}

/// Whether this kernel takes a seccomp filter with the action the switch
/// uses: `SECCOMP_GET_ACTION_AVAIL` knows `SECCOMP_RET_KILL_PROCESS` from
/// Linux 4.14.
#[must_use]
pub fn available() -> bool {
    const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;
    let action = RET_KILL_PROCESS;
    // SAFETY: with this operation the kernel only reads the action.
    unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_GET_ACTION_AVAIL,
            0_u32,
            &raw const action,
        ) == 0
    }
}

/// How many calls the filter allows.
#[must_use]
pub fn allowed() -> usize {
    ALLOWED.len()
}

/// [Trap mode](self#trap-mode)'s handler.
mod trap {
    use super::{
        AtomicU64, AtomicUsize, DATA_NR, LOAD, Ordering, PROBE, RET_ALLOW, RET_TRAP, RETURN,
        install, io, skip_if_equal, statement,
    };

    /// Where libc's `syscall` makes its calls from: the address the kernel
    /// reports for a call trapped there.
    static EMULATOR: AtomicUsize = AtomicUsize::new(0);
    /// The call numbers already logged, a bit each.
    static LOGGED: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

    /// `siginfo_t` as `SIGSYS` fills it.
    #[repr(C)]
    struct SigsysInfo {
        signo: libc::c_int,
        errno: libc::c_int,
        code: libc::c_int,
        call_address: *mut libc::c_void,
        syscall: libc::c_int,
        arch: libc::c_uint,
    }

    /// The trapped call's number and arguments, and where its result goes.
    #[cfg(target_arch = "x86_64")]
    fn registers(context: &mut libc::ucontext_t) -> ([i64; 7], &mut i64) {
        let registers = &mut context.uc_mcontext.gregs;
        let read = |register: libc::c_int| registers[usize::try_from(register).unwrap_or_default()];
        let call = [
            read(libc::REG_RAX),
            read(libc::REG_RDI),
            read(libc::REG_RSI),
            read(libc::REG_RDX),
            read(libc::REG_R10),
            read(libc::REG_R8),
            read(libc::REG_R9),
        ];
        (
            call,
            &mut registers[usize::try_from(libc::REG_RAX).unwrap_or_default()],
        )
    }

    /// The trapped call's number and arguments, and where its result goes.
    #[cfg(target_arch = "aarch64")]
    fn registers(context: &mut libc::ucontext_t) -> ([i64; 7], &mut i64) {
        let registers = &mut context.uc_mcontext.regs;
        // REASON: the registers are read as the signed values libc's syscall takes.
        #[allow(clippy::cast_possible_wrap)]
        let read = |register: usize| registers[register] as i64;
        let call = [
            read(8),
            read(0),
            read(1),
            read(2),
            read(3),
            read(4),
            read(5),
        ];
        // SAFETY: a u64 register, written as the i64 a call's result is.
        (call, unsafe { &mut *(&raw mut registers[0]).cast::<i64>() })
    }

    /// Write "switch: seccomp: system call N is not on the list" to the log.
    fn log(number: i64) {
        const HEAD: &[u8] = b"switch: seccomp: system call ";
        const TAIL: &[u8] = b" is not on the list\n";
        let mut line = [0_u8; 80];
        let mut length = 0;
        let mut put = |bytes: &[u8]| {
            for byte in bytes {
                if length < line.len() {
                    line[length] = *byte;
                    length += 1;
                }
            }
        };
        put(HEAD);
        let mut digits = [0_u8; 20];
        let mut at = digits.len();
        let mut rest = number.unsigned_abs();
        loop {
            at -= 1;
            // REASON: a decimal digit.
            #[allow(clippy::cast_possible_truncation)]
            {
                digits[at] = b'0' + (rest % 10) as u8;
            }
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        put(&digits[at..]);
        put(TAIL);
        // SAFETY: line is valid for length bytes; made through libc's
        // syscall, which the filter lets through.
        unsafe {
            libc::syscall(libc::SYS_write, libc::STDERR_FILENO, line.as_ptr(), length);
        }
    }

    /// Whether `number` was logged before; it counts as logged from now.
    fn logged(number: i64) -> bool {
        let Ok(number) = usize::try_from(number) else {
            return false;
        };
        let Some(word) = LOGGED.get(number / 64) else {
            return false;
        };
        let bit = 1_u64 << (number % 64);
        word.fetch_or(bit, Ordering::Relaxed) & bit != 0
    }

    extern "C" fn on_sigsys(
        _signal: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
    ) {
        // SAFETY: the kernel gives a SIGSYS handler installed with
        // SA_SIGINFO a siginfo of this layout and the interrupted context.
        let (info, context) = unsafe {
            (
                &*info.cast::<SigsysInfo>(),
                &mut *context.cast::<libc::ucontext_t>(),
            )
        };
        let (call, result) = registers(context);
        if call[0] == PROBE {
            EMULATOR.store(info.call_address as usize, Ordering::Relaxed);
            *result = 0;
            return;
        }
        if !logged(call[0]) {
            log(call[0]);
        }
        // SAFETY: reading and restoring this thread's errno.
        let errno = unsafe { *libc::__errno_location() };
        // SAFETY: the call the switch itself was making, with its own arguments.
        let made = unsafe {
            libc::syscall(
                call[0], call[1], call[2], call[3], call[4], call[5], call[6],
            )
        };
        // SAFETY: as above.
        *result = if made == -1 {
            -i64::from(unsafe { *libc::__errno_location() })
        } else {
            made
        };
        // SAFETY: as above.
        unsafe {
            *libc::__errno_location() = errno;
        }
    }

    /// Handle `SIGSYS`, and find the address libc's `syscall` calls from,
    /// which is returned: a first filter traps [`PROBE`] alone, and the
    /// handler notes where it came from.
    pub(super) fn start() -> io::Result<usize> {
        // SAFETY: sigaction is plain data, for which all zeroes is a valid value.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = on_sigsys
            as extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void)
            as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO;
        // SAFETY: the handler makes only system calls and stores to atomics.
        if unsafe { libc::sigaction(libc::SIGSYS, &raw const action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // REASON: PROBE fits a word.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let probe = PROBE as u32;
        install(&[
            statement(LOAD, DATA_NR),
            skip_if_equal(probe, 1),
            statement(RETURN, RET_ALLOW),
            statement(RETURN, RET_TRAP),
        ])?;
        // SAFETY: a call number the kernel does not have, with no arguments.
        unsafe {
            libc::syscall(PROBE);
        }
        match EMULATOR.load(Ordering::Relaxed) {
            0 => Err(io::Error::other("the probe call was not trapped")),
            address => Ok(address),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How a forked child that ran `child` ended: its wait status. The
    /// child sets `no_new_privs`, as a filter needs, and leaves by `_exit`
    /// with what `child` returns.
    fn status_of(child: impl FnOnce() -> libc::c_int) -> libc::c_int {
        // SAFETY: the child makes system calls and builds one small vector, then exits.
        match unsafe { libc::fork() } {
            0 => {
                // SAFETY: prctl with this option takes plain integers.
                unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
                let code = child();
                // SAFETY: _exit has no preconditions.
                unsafe { libc::_exit(code) }
            }
            pid => {
                assert!(pid > 0, "fork failed");
                let mut status = 0;
                // SAFETY: status is valid for waitpid to fill.
                assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
                status
            }
        }
    }

    const FEW: &[libc::c_long] = &[libc::SYS_exit_group, libc::SYS_getpid];

    #[test]
    fn a_call_on_the_list_is_made_and_one_that_is_not_ends_the_process() {
        if !available() {
            println!("skipped: no seccomp filter with KILL_PROCESS on this kernel");
            return;
        }
        let listed = status_of(|| {
            if confine_to(FEW, Mode::Enforce).is_err() {
                return 2;
            }
            // SAFETY: getpid has no preconditions.
            i32::from(unsafe { libc::getpid() } <= 0)
        });
        assert!(libc::WIFEXITED(listed), "{listed}");
        assert_eq!(libc::WEXITSTATUS(listed), 0);
        let unlisted = status_of(|| {
            if confine_to(FEW, Mode::Enforce).is_err() {
                return 2;
            }
            // SAFETY: getppid has no preconditions.
            unsafe { libc::getppid() };
            0
        });
        assert!(libc::WIFSIGNALED(unlisted), "{unlisted}");
        assert_eq!(libc::WTERMSIG(unlisted), libc::SIGSYS);
    }

    #[test]
    fn the_switch_s_list_lets_the_allocator_open_a_reserved_page() {
        if !available() {
            println!("skipped: no seccomp filter with KILL_PROCESS on this kernel");
            return;
        }
        let status = status_of(|| {
            if confine(Mode::Enforce).is_err() {
                return 2;
            }
            // As musl's malloc does for its bookkeeping where brk gives it
            // nothing: reserve without access, then open a page at a time.
            // SAFETY: a new anonymous mapping, and a change to that mapping alone.
            unsafe {
                let page = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                if page == libc::MAP_FAILED {
                    return 3;
                }
                libc::mprotect(page, 4096, libc::PROT_READ | libc::PROT_WRITE)
            }
        });
        assert!(libc::WIFEXITED(status), "{status}");
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[test]
    fn in_trap_mode_a_call_not_on_the_list_is_made_all_the_same() {
        if !available() {
            println!("skipped: no seccomp filter on this kernel");
            return;
        }
        // SAFETY: getpid has no preconditions.
        let parent = unsafe { libc::getpid() };
        let trapped = status_of(|| {
            if confine_to(FEW, Mode::Trap).is_err() {
                return 2;
            }
            // Neither is on the list: one with a result, one with an
            // error, each as the caller would have had it.
            // SAFETY: getppid has no preconditions; close is given no descriptor.
            let (asked, closed) = unsafe { (libc::getppid(), libc::close(-1)) };
            let refused = io::Error::last_os_error().raw_os_error() == Some(libc::EBADF);
            i32::from(asked != parent || closed != -1 || !refused)
        });
        assert!(libc::WIFEXITED(trapped), "{trapped}");
        assert_eq!(libc::WEXITSTATUS(trapped), 0);
    }

    #[test]
    fn the_filter_ends_in_the_verdicts_every_listed_call_jumps_to() {
        let filter = program(&[7, 9], RET_KILL_PROCESS, None);
        let length = filter.len();
        assert_eq!(filter[length - 2].k, RET_KILL_PROCESS);
        assert_eq!(filter[length - 1].k, RET_ALLOW);
        // Each listed call's jump lands on the last instruction.
        assert_eq!((filter[length - 4].k, filter[length - 4].jt), (7, 2));
        assert_eq!((filter[length - 3].k, filter[length - 3].jt), (9, 1));
        assert_eq!(filter[1].k, AUDIT_ARCH);
    }
}
