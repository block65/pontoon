#!/bin/busybox sh
# Stdlib guest init (PID 1). Used when a project ships no init.sh of its own.
#
# Reads the kernel cmdline pontoon writes (see build_kernel_cmdline):
#   net.hostname=NAME                      hostname (the VM's service name)
#   net.ip=eth0:ADDR/CIDR,eth1:ADDR/CIDR   interface addresses
#   net.gw=GW                              default route
#   net.route=DEST=GW,DEST=GW              static next-hop routes
#   svc.pre=a,b                            /svc/<name>/start.sh, run to completion
#   svc.start=a,b                          /svc/<name>/start.sh, backgrounded
#   mount.9p=TAG:/DIR:ro,TAG:/DIR:rw       9p shares to mount (pontoon.yml mounts:)
#   mount.seed=TAG,TAG                     of those, volumes to seed from the image while empty
#   console.user=NAME                      who the console shell runs as (default root)
#   console.dir=/DIR                       where the console shell starts
# and the service environment from /mnt/share/.pontoon-env and the boot
# windows from /mnt/share/.pontoon-boot (see below).
set -e

mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev || true
# Pseudo-terminals, for sshd sessions, script, tmux and the like.
mkdir -p /dev/pts
mount -t devpts -o gid=5,mode=620,ptmxmode=666 devpts /dev/pts || true

ip link set lo up
ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true

NET_HOSTNAME=""
NET_IPS=""
NET_GW=""
NET_ROUTE=""
SVC_PRE=""
SVC_START=""
CONSOLE_USER=""
CONSOLE_DIR=""
MOUNT_9P=""
MOUNT_SEED=""

for arg in $(cat /proc/cmdline); do
    case "$arg" in
        net.hostname=*)   NET_HOSTNAME="${arg#*=}" ;;
        net.ip=*)         NET_IPS="${arg#*=}" ;;
        net.gw=*)         NET_GW="${arg#*=}" ;;
        net.route=*)      NET_ROUTE="${arg#*=}" ;;
        svc.pre=*)        SVC_PRE="${arg#*=}" ;;
        svc.start=*)      SVC_START="${arg#*=}" ;;
        mount.9p=*)       MOUNT_9P="${arg#*=}" ;;
        mount.seed=*)     MOUNT_SEED="${arg#*=}" ;;
        console.user=*)   CONSOLE_USER="${arg#*=}" ;;
        console.dir=*)    CONSOLE_DIR="${arg#*=}" ;;
    esac
done

if [ -n "$NET_HOSTNAME" ]; then
    echo "$NET_HOSTNAME" > /proc/sys/kernel/hostname
fi

if [ -n "$NET_IPS" ]; then
    for entry in $(echo "$NET_IPS" | tr ',' ' '); do
        iface="${entry%%:*}"
        addr="${entry#*:}"
        ip link set "$iface" up
        ip addr add "$addr" dev "$iface"
    done
fi

# A route "via GW" installs only once the kernel holds the connected route for
# GW's subnet, which lands a short, variable moment after the link comes up
# above. A one-shot install races that and, on a losing boot, fails with
# "Network is unreachable" and is never retried, so the route is missing for
# the VM's lifetime. Each route is therefore re-applied until it is verified in
# the FIB, bounded so a bad pair cannot hang boot. net.route encodes DEST=GW
# because the cmdline is whitespace-split.
# >>> route apply (run verbatim by crates/pontoon/tests/init_routes.rs) >>>
route_apply() {
    attempt=0
    while true; do
        ip route replace "$1" via "$2" 2>/dev/null || true
        if ip route show "$1" | grep -qF "via $2 "; then
            return 0
        fi
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 30 ]; then
            echo "warning: route $1 via $2 not in FIB after $attempt tries" >&2
            return 0
        fi
        sleep 1
    done
}

if [ -n "$NET_GW" ]; then
    route_apply default "$NET_GW"
fi
if [ -n "$NET_ROUTE" ]; then
    for r in $(echo "$NET_ROUTE" | tr ',' ' '); do
        route_apply "${r%%=*}" "${r#*=}"
    done
fi
# <<< route apply <<<

# Match the usual distro default (the kernel ships "1 0", which disables it)
echo "0 2147483647" > /proc/sys/net/ipv4/ping_group_range

mkdir -p /mnt/share
mount -t 9p -o trans=virtio,version=9p2000.L hostshare /mnt/share 2>/dev/null || true

# A volume still empty takes what the image holds at its target before it
# covers it, as a Docker named volume does, so one mounted over a home
# directory keeps the image's dotfiles. It is filled through a mount of its
# own, since the target's contents are hidden once the volume is on it.
seed_volume() {
    tag="$1"
    dir="$2"
    [ -d "$dir" ] || return 0
    mkdir -p /run/pontoon-seed
    mount -t 9p -o trans=virtio,version=9p2000.L,rw "$tag" /run/pontoon-seed || return 1
    seeded=0
    if [ -n "$(ls -A /run/pontoon-seed)" ] || cp -a "$dir/." /run/pontoon-seed/; then
        seeded=1
    fi
    umount /run/pontoon-seed
    [ "$seeded" = 1 ]
}

# The service's mounts, before anything that might read them starts. pontoon
# allows targets only of characters that need no quoting here. A VM missing
# one halts with PONTOON_BOOT_FAILED_V1 on the console, on which pontoon fails
# the launch and stops its QEMU, rather than its services running without it.
for entry in $(echo "$MOUNT_9P" | tr ',' ' '); do
    tag="${entry%%:*}"
    rest="${entry#*:}"
    dir="${rest%:*}"
    mode="${rest##*:}"
    case ",$MOUNT_SEED," in
        *",$tag,"*)
            if ! seed_volume "$tag" "$dir"; then
                echo "PONTOON_BOOT_FAILED_V1 cannot seed volume $tag from $dir" > /dev/console
                poweroff -f
                while :; do sleep 3600; done
            fi
            ;;
    esac
    # cache=mmap: 9p's default caches nothing, which refuses a shared
    # writable mmap, so SQLite's WAL index (its -shm file) cannot work there.
    # This caches only mapped pages; reads and writes still go to the host.
    if ! { mkdir -p "$dir" && mount -t 9p -o "trans=virtio,version=9p2000.L,cache=mmap,$mode" "$tag" "$dir"; }; then
        echo "PONTOON_BOOT_FAILED_V1 cannot mount $tag at $dir" > /dev/console
        poweroff -f
        while :; do sleep 3600; done
    fi
done

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# The kernel starts init with HOME=/. Services run as root, so give them the
# environment `pontoon exec -u root` gets, and both find the same ~/ paths.
export HOME=/root USER=root LOGNAME=root SHELL=/bin/sh

# The service's environment (pontoon.yml environment: and env_file:), written
# to the share for this boot as `export NAME='value'` lines. It comes this way
# rather than on the kernel cmdline, which every host user can read. Exported
# here, it reaches every service below, the console shell and the exec agent;
# the file is deleted once read.
if [ -f /mnt/share/.pontoon-env ]; then
    . /mnt/share/.pontoon-env
    rm -f /mnt/share/.pontoon-env
fi

# The secrets pontoon.yml lists for this VM, staged in the share for this boot.
# Each moves to /run/secrets/<name> on a root-only ramfs, which never swaps and
# goes when the VM stops. pontoon fails the launch if any is left in the share,
# so a failure here is reported rather than stopping boot.
if [ -d /mnt/share/.pontoon-secrets ]; then
    if mkdir -p /run/secrets && mount -t ramfs -o mode=0700,nodev,nosuid,noexec secrets /run/secrets; then
        for secret in /mnt/share/.pontoon-secrets/*; do
            [ -f "$secret" ] || continue
            target="/run/secrets/${secret##*/}"
            cp "$secret" "$target" && chmod 600 "$target" && rm -f "$secret" || true
        done
    else
        echo "warning: cannot mount /run/secrets; secrets not delivered" >&2
    fi
fi

# The boot windows (pontoon.yml boot:), each a file in the share: the window's
# name on its first line, its command after. Each becomes a script in
# /run/pontoon-boot that runs the command and then leaves a login shell, so a
# command that exits leaves its window open where its output shows.
if [ -d /mnt/share/.pontoon-boot ]; then
    mkdir -p /run/pontoon-boot
    for window in /mnt/share/.pontoon-boot/*; do
        [ -f "$window" ] || continue
        n="${window##*/}"
        head -n 1 "$window" > "/run/pontoon-boot/$n.name"
        { tail -n +2 "$window"; echo 'exec sh -l'; } > "/run/pontoon-boot/$n.sh"
    done
    rm -rf /mnt/share/.pontoon-boot
    chmod -R a+rX /run/pontoon-boot
fi

# The default prompt for every login shell, the console's and sshd's alike:
# "(pontoon) PROJECT/VM DIR $", the tag saying at a glance that this is a
# pontoon VM rather than the host, as a virtualenv's does. Alpine's
# /etc/profile sets PS1 and then sources /etc/profile.d/*.sh, so this
# replaces only Alpine's or ash's stock prompt, keeping any PS1 a project's
# layers set. Colour only on a terminal that has it. Written before services
# start, so sshd's first login finds it.
mkdir -p /etc/profile.d
cat > /etc/profile.d/pontoon-prompt.sh <<'EOF'
case "$PS1" in
    '\h:\w\$ ' | '\w \$ ')
        pontoon_where="${PONTOON_PROJECT_DIR#/}"
        pontoon_where="${pontoon_where:+$pontoon_where/}\h"
        case "$TERM" in
            dumb | '') PS1="(pontoon) $pontoon_where \w \\\$ " ;;
            *)
                e=$(printf '\033')
                PS1="\[$e[1;36m\](pontoon)\[$e[0m\] \[$e[32m\]$pontoon_where\[$e[0m\] \[$e[1;34m\]\w\[$e[0m\] \\\$ "
                unset e
                ;;
        esac
        unset pontoon_where
        ;;
esac
EOF

# The exec agent, with this environment. It exits 0 only when QEMU gave the VM
# no agent port; otherwise it is respawned.
if [ -x /sbin/pontoon-agent ]; then
    ( while ! /sbin/pontoon-agent; do sleep 1; done ) < /dev/null &
fi

# Pre-start scripts run to completion before any daemon, so a policy such as an
# egress filter is in force before anything can use the network. A
# long-running daemon here would block boot; those belong in svc.start.
for svc in $(echo "$SVC_PRE" | tr ',' ' '); do
    script="/svc/${svc}/start.sh"
    if [ -x "$script" ]; then
        ( . "$script" ) || echo "warning: pre-service '$svc' failed" >&2
    else
        echo "warning: no start.sh for pre-service '$svc' (expected $script)" >&2
    fi
done

# Each service in its own background subshell, so a slow one (initdb) does not
# delay the boot token. `set +e` first: this init runs under `set -e`, which a
# sourced script and anything it backgrounds would inherit, so a service whose
# own commands return non-zero (a daemon that forks, a loop running untrusted
# input) would be killed mid-run for the VM's lifetime. A service script is
# lenient like any normally-invoked `#!/bin/sh`; init's errexit is for init's
# own boot steps, which this subshell keeps out of. svc.pre keeps errexit, so a
# policy script (an egress filter) still fails fast.
for svc in $(echo "$SVC_START" | tr ',' ' '); do
    script="/svc/${svc}/start.sh"
    if [ -x "$script" ]; then
        ( set +e; . "$script" ) &
    else
        echo "warning: no start.sh for service '$svc' (expected $script)" >&2
    fi
done

# pontoon polls the serial log for this token
echo "BOOT_COMPLETE_V2"

# Exports from here reach only the console shell: services and the exec agent
# are already running, and exec sets its own TERM=dumb.
#
# ttyS0's output is drawn by the host terminal emulator running `pontoon
# console`, so TERM names that. Nearly every current emulator is
# xterm-256color, and ncurses-terminfo-base, which any ncurses program pulls
# in, has its entry.
#
# ENV gives the prompt to non-login shells started from the console, which
# inherit no PS1 and would show ash's default.
export TERM=xterm-256color ENV=/etc/profile.d/pontoon-prompt.sh

# PID 1 must not read console input (EOF on Ctrl-D would exit init and panic
# the kernel) or die on job-control signals.
trap '' INT QUIT TSTP
exec < /dev/null

# The console's user and directory (pontoon.yml console:). pontoon allows
# only characters that need no quoting here, in them and in window names. A
# user the image lacks leaves the console root's, said on the console, rather
# than respawning a failing su forever.
console_user=""
if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != root ]; then
    if id "$CONSOLE_USER" >/dev/null 2>&1; then
        console_user="$CONSOLE_USER"
    else
        echo "console: no user $CONSOLE_USER in this image; the shell is root's" > /dev/ttyS0
    fi
fi
# Run $1 as the console user. No -l: it keeps the service environment; su
# sets HOME and USER.
as_console() {
    if [ -n "$console_user" ]; then
        su "$console_user" -s /bin/sh -c "$1"
    else
        sh -c "$1"
    fi
}

# With tmux in the image, the console is the tmux session `main`: a window
# per boot command, opened now so each runs whether or not anyone attaches,
# and more windows as the user opens them. It outlives detaching, and
# `pontoon console` lands back in it. Without tmux, a login shell.
# `-u`: the console is UTF-8. tmux decides that per attaching client from
# its locale, which init leaves unset, and would draw every non-ASCII
# character as `_`.
console_inner='exec sh -l'
if command -v tmux >/dev/null 2>&1; then
    tmux_dir="${CONSOLE_DIR:+-c $CONSOLE_DIR}"
    tmux_new="new-session -d -s main"
    for script in /run/pontoon-boot/*.sh; do
        [ -f "$script" ] || continue
        name=$(cat "${script%.sh}.name" 2>/dev/null) || name=boot
        as_console "tmux $tmux_new -n $name $tmux_dir sh -l $script" \
            || echo "console: cannot open boot window $name" > /dev/ttyS0
        tmux_new="new-window -t main:"
    done
    console_inner="exec tmux -u new-session -A -s main $tmux_dir"
elif [ -d /run/pontoon-boot ]; then
    echo "console: no tmux in this image; boot commands not run" > /dev/ttyS0
fi
if [ -n "$console_user" ]; then
    console_shell="exec su $console_user -s /bin/sh -c '$console_inner'"
else
    console_shell="$console_inner"
fi
if [ -n "$CONSOLE_DIR" ]; then
    console_shell="cd $CONSOLE_DIR 2>/dev/null; $console_shell"
fi

# Interactive shell on the serial console (ttyS0), respawned on exit. Opened
# read-write: tmux and the like draw through stdin.
#
# `set +e` first: the shell exits with its last command's status, so leaving
# it after any failed command (a `tmux attach` with no session, a typo) would
# otherwise end PID 1 under errexit and panic the kernel. Nothing past this
# point may end init.
set +e
while true; do
    setsid -c sh -c "stty sane; stty echo; $console_shell" <> /dev/ttyS0 >&0 2>&0
    echo "Shell exited, respawning..." > /dev/ttyS0
    sleep 1
done
