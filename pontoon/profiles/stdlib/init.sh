#!/bin/busybox sh
# Stdlib guest init (PID 1). Used when a project ships no init.sh of its own.
#
# Reads the kernel cmdline pontoon writes (see build_kernel_cmdline):
#   net.ip=eth0:ADDR/CIDR,eth1:ADDR/CIDR   interface addresses
#   net.gw=GW                              default route
#   net.route=DEST=GW,DEST=GW              static next-hop routes
#   net.forward=1                          enable IPv4 forwarding
#   net.masquerade=ethN                    NAT traffic leaving ethN
#   svc.pre=a,b                            /svc/<name>/start.sh, run to completion
#   svc.start=a,b                          /svc/<name>/start.sh, backgrounded
# and the service environment from /mnt/share/.pontoon-env (see below).
set -e

mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev || true

ip link set lo up
ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true

NET_IPS=""
NET_GW=""
NET_MASQ=""
NET_FWD="0"
NET_ROUTE=""
SVC_PRE=""
SVC_START=""

for arg in $(cat /proc/cmdline); do
    case "$arg" in
        net.ip=*)         NET_IPS="${arg#*=}" ;;
        net.gw=*)         NET_GW="${arg#*=}" ;;
        net.masquerade=*) NET_MASQ="${arg#*=}" ;;
        net.forward=*)    NET_FWD="${arg#*=}" ;;
        net.route=*)      NET_ROUTE="${arg#*=}" ;;
        svc.pre=*)        SVC_PRE="${arg#*=}" ;;
        svc.start=*)      SVC_START="${arg#*=}" ;;
    esac
done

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
# >>> route apply (extracted verbatim by tests/test_init_routes.py) >>>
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

[ "$NET_FWD" = "1" ] && echo 1 > /proc/sys/net/ipv4/ip_forward

# Match the usual distro default (the kernel ships "1 0", which disables it)
echo "0 2147483647" > /proc/sys/net/ipv4/ping_group_range

if [ -n "$NET_MASQ" ]; then
    iptables -t nat -A POSTROUTING -o "$NET_MASQ" -j MASQUERADE ||
        echo "warning: masquerade on $NET_MASQ failed" >&2
fi

mkdir -p /mnt/share
mount -t 9p -o trans=virtio,version=9p2000.L hostshare /mnt/share 2>/dev/null || true

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# The service's environment (pontoon.yml environment: and env_file:), written
# to the share for this boot as `export NAME='value'` lines. It comes this way
# rather than on the kernel cmdline, which every host user can read. Exported
# here, it reaches every service below and both console shells, so pontoon
# exec sees it too; the file is deleted once read.
if [ -f /mnt/share/.pontoon-env ]; then
    . /mnt/share/.pontoon-env
    rm -f /mnt/share/.pontoon-env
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
# delay the boot token.
for svc in $(echo "$SVC_START" | tr ',' ' '); do
    script="/svc/${svc}/start.sh"
    if [ -x "$script" ]; then
        ( . "$script" ) &
    else
        echo "warning: no start.sh for service '$svc' (expected $script)" >&2
    fi
done

# pontoon polls the serial log for this token
echo "BOOT_COMPLETE_V2"

export TERM=dumb

# PID 1 must not read console input (EOF on Ctrl-D would exit init and panic
# the kernel) or die on job-control signals.
trap '' INT QUIT TSTP
exec < /dev/null

# Interactive shell on ttyS0, respawned on exit
while true; do
    setsid -c sh -c 'stty sane; stty echo; exec sh -l' < /dev/ttyS0 > /dev/ttyS0 2>&1
    echo "Shell exited, respawning..." > /dev/ttyS0
    sleep 1
done &

# Command shell on hvc0 for pontoon exec / MCP, respawned on exit
while true; do
    MCP_TTY=""
    if [ -c /dev/hvc0 ]; then
        MCP_TTY="/dev/hvc0"
    elif [ -c /dev/ttyS1 ]; then
        MCP_TTY="/dev/ttyS1"
    else
        echo "Waiting for MCP TTY..." > /dev/ttyS0
        sleep 1
        continue
    fi

    stty -F $MCP_TTY 115200 cs8 -parenb -cstopb clocal cread 2>/dev/null || true

    if setsid -c /bin/sh -l < $MCP_TTY > $MCP_TTY 2>&1; then
        :
    else
        echo "setsid -c failed ($?), falling back to getty" > /dev/ttyS0
        getty -L -n -l /bin/sh 115200 ${MCP_TTY#/dev/} vt100 || echo "getty failed ($?)" > /dev/ttyS0
    fi
    RET=$?

    echo "MCP Shell on $MCP_TTY exited (code $RET), respawning..." > /dev/ttyS0
    sleep 1
done
