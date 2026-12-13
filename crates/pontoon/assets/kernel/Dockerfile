FROM debian:trixie-slim AS builder

RUN apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends \
    ca-certificates curl xz-utils \
    build-essential \
    bc flex bison \
    libssl-dev libelf-dev && \
    rm -rf /var/lib/apt/lists/*

ARG KERNEL_VERSION=6.19

WORKDIR /build/linux-${KERNEL_VERSION}
RUN KERNEL_MAJOR=$(echo ${KERNEL_VERSION} | cut -d. -f1) && \
    curl -fsSL "https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_MAJOR}.x/linux-${KERNEL_VERSION}.tar.xz" \
    | tar -xJ --strip-components=1

RUN make tinyconfig

RUN ./scripts/config \
    -e 64BIT \
    -e BINFMT_ELF \
    -e BINFMT_SCRIPT \
    `# --- Ramdisk Support ---` \
    -e BLK_DEV_INITRD \
    -e RD_GZIP \
    `# --- CPUs (tinyconfig builds a uniprocessor kernel, which boots on the ---` \
    `#     first of a VM's cpus and ignores the rest; MAX_CPUS in validate.rs) ---` \
    -e SMP \
    --set-val NR_CPUS 64 \
    `# --- ACPI and PCIe: QEMU's microvm machine, run with acpi=on,pcie=on, ---` \
    `#     describes its IOAPICs and PCIe host bridge (ECAM, MMCONFIG) in ACPI ---` \
    `#     tables, not in an MP table. Every virtio device is virtio-pci with ---` \
    `#     MSI-X: edge-triggered, one vector per queue. The level-triggered ---` \
    `#     IOAPIC lines virtio-mmio has under ACPI lost interrupts, holding a ---` \
    `#     frame in a VM for a second until another arrived ---` \
    -e PCI \
    -e PCI_MSI \
    -e PCI_MMCONFIG \
    -e ACPI \
    -e ACPI_REDUCED_HARDWARE_ONLY \
    -d X86_MPPARSE \
    `# --- KVM Paravirtualization Core ---` \
    -e HYPERVISOR_GUEST \
    -e PARAVIRT \
    -e KVM_GUEST \
    -e KVM_CLOCK \
    `# --- Timers (tinyconfig rounds every timed wait up to a 4 ms tick) ---` \
    -e HIGH_RES_TIMERS \
    `# --- Console & TTY ---` \
    -e TTY \
    -e PRINTK \
    -e SERIAL_8250 \
    -e SERIAL_8250_CONSOLE \
    -e SERIAL_8250_NR_UARTS=4 \
    -e SERIAL_8250_RUNTIME_UARTS=4 \
    -e MAGIC_SYSRQ \
    `# --- Block devices (BLOCK is off in tinyconfig) ---` \
    -e BLOCK \
    -e BLK_DEV \
    -e VIRTIO_BLK \
    `# ext4, which scratch disks are formatted as (no journal, by pontoon) ` \
    -e EXT4_FS \
    `# --- Filesystems ---` \
    -e PROC_FS \
    -e SYSFS \
    -e DEVTMPFS \
    -e DEVTMPFS_MOUNT \
    -e SHMEM \
    -e MEMFD_CREATE \
    -e ADVISE_SYSCALLS \
    -e TMPFS \
    -e MISC_FILESYSTEMS \
    -e EROFS_FS \
    -e OVERLAY_FS \
    `# --- File watching (cargo leptos watch, rust-analyzer, test watchers; ---` \
    `#     over 9p it sees the guest's own changes, not the host's) ---` \
    -e INOTIFY_USER \
    `# --- Syscalls needed by Tokio ---` \
    -e FUTEX \
    -e EPOLL \
    -e EVENTFD \
    -e TIMERFD \
    -e SIGNALFD \
    `# --- Networking ---` \
    -e NET \
    -e INET \
    -e UNIX \
    -e NETDEVICES \
    -e NET_CORE \
    -e TUN \
    `# --- Traffic Control ---` \
    -e NET_SCHED \
    -e NET_SCH_NETEM \
    `# --- Virtio over PCI, modern devices only ---` \
    -e VIRTIO_MENU \
    -e VIRTIO \
    -e VIRTIO_CONSOLE \
    -e VIRTIO_PCI \
    -d VIRTIO_PCI_LEGACY \
    -e VIRTIO_NET \
    `# --- vsock (guest<->host IPC) ---` \
    -e VSOCKETS \
    -e VIRTIO_VSOCKETS \
    `# --- 9p (host share for vm_cp) ---` \
    -e NET_9P \
    -e NET_9P_VIRTIO \
    -e 9P_FS \
    `# --- Entropy ---` \
    -e HW_RANDOM \
    `# --- Multi-user support (needed for setgroups, used by postgres/mariadb/sockd) ---` \
    -e EXPERT \
    -e MULTIUSER \
    `# --- SysV IPC (needed by postgres shared memory: shmget) ---` \
    -e SYSVIPC \
    `# --- Async IO (needed by mariadb/InnoDB: io_setup) ---` \
    -e AIO \
    `# --- File locking (needed by prometheus, mariadb: flock/fcntl) ---` \
    -e FILE_LOCKING \
    `# --- POSIX timers (needed by postgres/mariadb: SIGALRM/setitimer) ---` \
    -e POSIX_TIMERS \
    `# --- Packet socket (needed by nmap raw socket mode: AF_PACKET) ---` \
    -e PACKET \
    `# --- Netfilter: for images whose own layers filter or NAT (iptables). ` \
    `#     Deps enabled in order so olddefconfig keeps them (MODULES is off). ---` \
    -e NETFILTER \
    -e NETFILTER_ADVANCED \
    -e NF_CONNTRACK \
    -e NF_NAT \
    -e NETFILTER_XTABLES \
    `# 6.19 gates all legacy tables (iptables-legacy) behind this umbrella ` \
    -e NETFILTER_XTABLES_LEGACY \
    -e NETFILTER_XT_TARGET_MASQUERADE \
    `# legacy IPv4 tables — base-slim VMs run iptables-legacy. On 6.19 the ` \
    `# filter/nat tables sit under IP_NF_IPTABLES_LEGACY, not the umbrella. ` \
    -e IP_NF_IPTABLES \
    -e IP_NF_IPTABLES_LEGACY \
    -e IP_NF_FILTER \
    -e IP_NF_NAT \
    `# nft-backed iptables — base VMs (gateways) default to iptables-nft ` \
    -e NF_TABLES \
    -e NF_TABLES_IPV4 \
    -e NFT_COMPAT \
    -e NFT_NAT \
    -e NFT_MASQ \
    `# --- Stateful filtering: what a typical image firewall (ufw, a hand ` \
    `#     written ruleset) asks of the kernel beyond conntrack core. ---` \
    `# iptables -m conntrack --ctstate / -m state ` \
    -e NETFILTER_XT_MATCH_CONNTRACK \
    -e NETFILTER_XT_MATCH_STATE \
    `# the rest of ufw's IPv4 rules: rate limits, port lists, rule ` \
    `# comments, addrtype in before.rules, logging and REJECT ` \
    -e NETFILTER_XT_MATCH_LIMIT \
    -e NETFILTER_XT_MATCH_RECENT \
    -e NETFILTER_XT_MATCH_MULTIPORT \
    -e NETFILTER_XT_MATCH_COMMENT \
    -e NETFILTER_XT_MATCH_ADDRTYPE \
    -e NETFILTER_XT_TARGET_LOG \
    -e IP_NF_TARGET_REJECT \
    `# nft ct state, and the native limit/log/reject a ruleset reaches for ` \
    -e NFT_CT \
    -e NFT_LIMIT \
    -e NFT_LOG \
    -e NFT_REJECT \
    `# /proc/net/nf_conntrack, so a guest can see its connection table ` \
    -e NF_CONNTRACK_PROCFS \
    `# IPv6 (the guest kernel has it, so ufw filters it by default) and nft's ` \
    `# inet family, which most nft rulesets use: ip6tables-nft with ufw's ` \
    `# before6.rules matches (icmpv6, rt, hl) and REJECT ` \
    -e NF_TABLES_INET \
    -e NF_TABLES_IPV6 \
    -e IP6_NF_IPTABLES \
    -e IP6_NF_MATCH_RT \
    -e NETFILTER_XT_MATCH_HL \
    -e IP6_NF_TARGET_REJECT \
    `# --- Memory: a balloon with free page reporting hands pages the guest ` \
    `#     frees back to the host, so a VM's host footprint follows what it ` \
    `#     uses rather than its peak (the initrd is unpacked, then freed) ---` \
    -e MEMORY_BALLOON \
    -e VIRTIO_BALLOON \
    -e PAGE_REPORTING \
    -d MODULES

RUN make olddefconfig

RUN ok=true; \
    for opt in ACPI ACPI_REDUCED_HARDWARE_ONLY PCI PCI_MSI PCI_MMCONFIG TUN VIRTIO_NET VIRTIO_PCI NET_SCH_NETEM VSOCKETS VIRTIO_VSOCKETS VIRTIO_BLK EXT4_FS EROFS_FS OVERLAY_FS BLOCK SHMEM MEMFD_CREATE ADVISE_SYSCALLS TMPFS HIGH_RES_TIMERS \
               NETFILTER NF_CONNTRACK NF_NAT NETFILTER_XTABLES NETFILTER_XTABLES_LEGACY NETFILTER_XT_TARGET_MASQUERADE \
               IP_NF_IPTABLES IP_NF_IPTABLES_LEGACY IP_NF_FILTER IP_NF_NAT NF_TABLES NF_TABLES_IPV4 NFT_COMPAT NFT_NAT NFT_MASQ \
               NETFILTER_XT_MATCH_CONNTRACK NETFILTER_XT_MATCH_STATE NETFILTER_XT_MATCH_LIMIT NETFILTER_XT_MATCH_RECENT \
               NETFILTER_XT_MATCH_MULTIPORT NETFILTER_XT_MATCH_COMMENT NETFILTER_XT_MATCH_ADDRTYPE NETFILTER_XT_TARGET_LOG \
               IP_NF_TARGET_REJECT NFT_CT NFT_LIMIT NFT_LOG NFT_REJECT NFT_REJECT_IPV4 NF_CONNTRACK_PROCFS \
               NF_TABLES_INET NF_TABLES_IPV6 IP6_NF_IPTABLES IP6_NF_MATCH_RT NETFILTER_XT_MATCH_HL IP6_NF_TARGET_REJECT \
               VIRTIO_BALLOON PAGE_REPORTING; do \
        grep -q "CONFIG_${opt}=y" .config || { echo "FAIL: CONFIG_${opt} not built-in"; ok=false; }; \
    done; \
    for opt in MODULES X86_MPPARSE VIRTIO_MMIO VIRTIO_PCI_LEGACY; do \
        grep -q "CONFIG_${opt}=y" .config && { echo "FAIL: CONFIG_${opt} should be disabled"; ok=false; } || true; \
    done; \
    $ok

RUN make -j"$(nproc)" bzImage
RUN cp arch/x86/boot/bzImage /build/vmlinuz

FROM scratch
ARG KERNEL_VERSION=6.19
COPY --from=builder /build/vmlinuz /vmlinuz
COPY --from=builder /build/linux-${KERNEL_VERSION}/.config /kernel.config
