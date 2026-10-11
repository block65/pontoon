# Pontoon

QEMU microVM orchestrator. Define VMs, networks, and layers in a `pontoon.yml` file, build them with Docker, and launch them with KVM. The CLI mirrors `docker compose` where it makes sense.

## Requirements

- Linux with KVM (`/dev/kvm`)
- QEMU (`qemu-system-x86_64`)
- Docker (for building VM images and the kernel)

Pontoon is one static binary with no runtime dependencies beyond these; it configures host bridges and TAPs over netlink, so `iproute2` is not needed. Each CI run publishes the x86_64 build as the `pontoon-x86_64-linux-musl` artifact. To build it from source, with Rust and the `x86_64-unknown-linux-musl` target installed:

```
just build    # cargo build --release --locked --target x86_64-unknown-linux-musl
install -m 0755 target/x86_64-unknown-linux-musl/release/pontoon ~/.local/bin/
```

## Quick Start

```
pontoon doctor            # check prerequisites
pontoon build-kernel      # build the Linux kernel (one-time, cached)
pontoon build             # build per-VM initrds from layers
sudo pontoon network up   # create host bridges and TAPs
pontoon up                # start all VMs
```

A runnable two-VM topology lives in [`examples/quickstart`](examples/quickstart/). [`examples/single`](examples/single/) is a one-VM topology with an automated check (`just examples`).

## pontoon.yml

A `pontoon.yml` defines the topology. Pontoon searches upward from the working directory to find it, or accepts `-f path/to/pontoon.yml`.

```yaml
defaults:
  kernel: ./vm/build/vmlinuz
  alpine: "3.21"

networks:
  lan:
    subnet: 10.0.0.0/24
  wan:
    subnet: 10.0.1.0/24

services:
  router:
    memory: 128m
    cpus: 2
    layers:
      - base
      - firewall
    networks:
      lan:
        ipv4_address: 10.0.0.1
      wan:
        ipv4_address: 10.0.1.1
    environment:
      WAN_IFACE: eth1           # the firewall layer forwards and NATs out of this
    kernel_args:
      svc.pre: firewall

  webserver:
    memory: 256m
    cpus: 1
    layers:
      - base
      - nginx
    networks:
      lan:
        ipv4_address: 10.0.0.80
        gateway: 10.0.0.1
    kernel_args:
      svc.start: nginx
```

### Projects

Every topology runs as a project, as in docker compose. The project name namespaces everything pontoon creates on the host, so several projects run side by side and `pontoon down` in one never touches another. The name comes from, in order:

1. `-p NAME` / `--project-name NAME`
2. the `PONTOON_PROJECT_NAME` environment variable
3. a top-level `name:` key in `pontoon.yml`
4. the name of the directory holding `pontoon.yml`, lowercased with characters other than `a-z0-9_-` removed

`sudo` drops environment variables by default, so prefer `-p` for `sudo pontoon network up`.

| Resource | Name |
|---|---|
| Runtime files (pidfiles, sockets, 9p shares) | `$XDG_RUNTIME_DIR/pontoon/<project>/<vm>/` |
| Logs and captures | `$XDG_STATE_HOME/pontoon/<project>/<vm>/` (default `~/.local/state`) |
| Bridge | `pb<hash>-<network>`; networks longer than 8 characters are shortened to their first 5 characters plus the first 3 hex digits of the SHA-1 of the network name |
| TAP | `t<hash><vm>-<position>e<index>`; `<vm>` is the service name without punctuation, cut to fit 15 characters, `<position>` its place in `services` (from 0) and `<index>` the network's place in its `networks` |
| MAC | `52:54:00:<position high byte>:<position low byte>:<index>`, in hex; not project-scoped, since each project has its own bridges |
| iptables chains | `PONTOON-FWD-<hash8>`, `PONTOON-IN-<hash8>` and `PONTOON-NAT-<hash8>`, for [egress](#internet-egress); `<hash8>` is the first 8 hex digits of the SHA-1 of the project name |

`<hash>` is the first 4 hex digits of the SHA-1 of the project name. Every bridge and TAP carries the interface alias `pontoon <project> <absolute path of pontoon.yml>`; `network up`, `up` and `start` refuse to use an interface whose alias names another project, and `network down` removes every interface carrying this project's alias and leaves the rest alone. `network up` also refuses a subnet that another host interface already routes with an equal or narrower prefix. `pontoon ps` lists other projects with running VMs.

A project name already in use by a different `pontoon.yml` with running VMs is refused; pass `-p` with another name.

#### vsock CIDs

A VM has a vsock device only when its service sets `vsock: true`; pontoon itself does not use vsock. Any user on the host can connect to a guest's vsock ports by CID, and the guest can connect to vsock listeners on the host (CID 2).

vsock CIDs are host-wide. A project's VMs take consecutive CIDs in `services` order, starting at 3 by default, whether or not each has vsock, so turning it on for one VM never moves another's. Before launching, pontoon checks every QEMU on the host and refuses a CID that is already held, naming the first free block. CIDs are never shifted automatically, because clients address VMs by CID. Set a different base for a second project:

```yaml
vsock:
  cid_base: 100
```

or `PONTOON_CID_BASE=100`, which takes precedence.

#### Where VM state lives

Pontoon has no daemon and no state database. `pontoon up` launches detached QEMUs and exits; every later command reads what is running from the filesystem and `/proc`. Pontoon is per-user: each user's projects live under that user's directories.

```
$XDG_RUNTIME_DIR/pontoon/            /run/user/<uid>/pontoon unless set
  <project>/                         0700
    compose -> /path/to/pontoon.yml  the compose file that owns the project
    <vm>/                            exists from the VM's first launch until `down`
      pid                            QEMU's -pidfile, holding its pid, locked while QEMU runs
      booted                         initrd and kernel mtimes, environment digest of this boot
      console.sock                   serial console, 0600
      agent.sock                     exec agent port, 0600
      agent.sock.lock                queues pontoon processes for the agent, left once taken
      share/                         9p share (cp, vm_cp, .pontoon-env)
$XDG_STATE_HOME/pontoon/             ~/.local/state/pontoon unless set
  <project>/
    mcp-audit.log
    <vm>/
      console.log  qemu.log          this boot; the previous boot's as *.log.1
      <network>.pcap                 captured traffic, restarted on each launch
```

- **Running:** QEMU holds a POSIX lock on its pidfile for as long as it runs, and the kernel drops it when QEMU dies, however it dies. A VM is running when that lock is held by a process whose `/proc/<pid>/cmdline` carries `-name guest=pontoon.<project>.<vm>`. A pid alone is never trusted.
- **Exited:** the VM's directory exists and nothing holds the lock, after `stop`, `kill` or a crash. `pontoon ps` shows the last lines QEMU or the guest console wrote.
- **Not created:** no directory for the VM.
- **Rebuilt:** `up` compares each running VM's `booted` record with its initrd, kernel and environment, and reports, but does not apply, a change: it never stops a running VM, and names the `pontoon restart` that applies it. A VM launched without a `booted` record counts as rebuilt; a record from a pontoon that predates the kernel field leaves its kernel unreported.
- **Ownership:** the `compose` link names the `pontoon.yml` that owns the project; another file with the same project name is refused while the project has running VMs.

`pontoon down` stops the project's VMs and removes its runtime directory. Logs and captures stay for a post-mortem; `pontoon down --purge` removes them too.

`XDG_RUNTIME_DIR` counts only when it is an absolute path to a directory the user owns, and `XDG_STATE_HOME` only when it is an absolute path; otherwise pontoon uses `/run/user/<uid>` and `$HOME/.local/state`.

Under `sudo`, the runtime directory is `/run/user/$SUDO_UID` and the state directory is under the invoking user's home, and QEMU runs as that user. Run as root without sudo (a router, for example), pontoon uses `/run/pontoon` and `/var/lib/pontoon`. With no runtime directory (`XDG_RUNTIME_DIR` unset and no `/run/user/<uid>`), commands that run VMs fail with an error rather than fall back to `/tmp`.

logind removes `/run/user/<uid>` when the user's last session ends, unless lingering is enabled (`loginctl enable-linger`), but QEMUs it started keep running. `pontoon ps` finds such QEMUs by name and reports them as orphaned; `pontoon down` stops them.

### Services

Each service is a QEMU microVM. Network names, like project names, are lowercase letters, digits, `-` and `_`, starting with a letter or digit. A service name is also its VM's hostname, so it is an RFC 1123 label: 1 to 63 lowercase letters, digits and `-`, starting and ending with a letter or digit. `compose` is taken by the project's runtime directory and cannot name a service. Fields:

| Field | Description |
|---|---|
| `memory` | RAM allocation (`64m`, `128m`, `256m`, `1g`) |
| `cpus` | vCPU count |
| `layers` | List of layer names composing the VM rootfs; required, at least one |
| `networks` | Network attachments with IP, gateway, capture |
| `kernel_args` | Extra kernel command line parameters |
| `environment` | Variables for the VM's services and `pontoon exec`, as a map or a list of `KEY=VALUE` |
| `env_file` | Dotenv file(s) of variables, relative to `pontoon.yml`; `environment` overrides them |
| `vsock` | `true` gives the VM a vsock device; see [vsock CIDs](#vsock-cids) |

### Environment

As in docker compose, an image takes configuration it was not built with from its environment at run time. A service's `environment` and `env_file` reach every service its init starts (`svc.pre`, `svc.start`), the console shell, `pontoon exec` and healthchecks:

```yaml
services:
  db:
    layers: [postgres]
    kernel_args:
      svc.start: postgres
    env_file: db.env              # or a list; {path: x.env, required: false} may be missing
    environment:
      POSTGRES_USER: app
      POSTGRES_PASSWORD: ${DB_PASSWORD:?set DB_PASSWORD}
      POSTGRES_DB: production
      TZ:                         # no value: passed through from the shell or .env, omitted if unset
```

Precedence follows compose: `environment` over `env_file`, a later `env_file` over an earlier one. Names must be shell identifiers, since the guest's `sh` exports them.

Values in `pontoon.yml` interpolate `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:?error}`, `${VAR?error}`, `${VAR:+replacement}` and `${VAR+replacement}`, from the shell environment and then a `.env` file beside `pontoon.yml`. `.env` only feeds interpolation; it does not reach VMs on its own. A variable with no value becomes an empty string with a warning. `$$` is a literal `$`, so a healthcheck that should expand a variable in the guest writes `$$VAR`, and a shell command substitution is `$$(...)`; any other `$` is an error.

Dotenv files (`.env` and `env_file`) take `KEY=VALUE` lines, an optional `export ` prefix, `#` comments (after whitespace on an unquoted value), literal single-quoted values, and double-quoted values with `\n`, `\t`, `\r`, `\\`, `\"` and `\$` escapes; quoted values may span lines. Unquoted and double-quoted values interpolate from earlier keys in the file and then the project's variables. A bare `KEY` passes that variable through.

`pontoon config` prints each service's resolved `environment`, `env_file` merged in, unmasked, as `docker compose config` does; treat its output as holding any secrets the environment holds.

The environment is not built into the initrd. Pontoon writes it at each launch to `.pontoon-env` in the VM's 9p share (`$XDG_RUNTIME_DIR/pontoon/<project>/<vm>/share/`, mode 0600), and the stdlib init sources it after mounting the share and deletes it. A changed value therefore takes effect on the VM's next `up`, `start` or `restart`, without `pontoon build`. Values never go on the kernel or QEMU command line, which every host user can read in `ps`. `up` does not recreate a running VM whose environment changed; it names the VMs and the `pontoon restart` that applies it. A project `init.sh` that replaces the stdlib init reads the same file to support `environment`.

### Networks

Each network becomes a Linux bridge on the host. VMs attach via TAP interfaces. Set `internal: true` to prevent host-side routing. Set `egress: true` to give the network's VMs the internet (see [Internet egress](#internet-egress)).

A VM's interfaces are `eth0`, `eth1`, ... in the order of its `networks`. The stdlib init gives each its `ipv4_address`, installs a default route via the attachment's `gateway`, and adds static routes from a `net.route` kernel arg (`DEST=GW,DEST=GW`):

```yaml
services:
  branch:
    networks:
      wan:
        ipv4_address: 10.0.1.2
        gateway: 10.0.1.1
    kernel_args:
      net.route: 10.0.9.0/24=10.0.1.9
```

That is all pontoon configures in the guest's network stack. Forwarding, NAT and firewalling belong to the image: a router's own layer sets `net.ipv4.ip_forward` and installs its iptables rules, typically from a start script named in `svc.pre`, so the rules are in force before any service starts, with values such as the WAN interface taken from `environment`. [`examples/nat-office`](examples/nat-office/) is a worked router; [`examples/agent-sandbox`](examples/agent-sandbox/) puts an agent behind a gateway that allowlists its DNS and egress and logs its TLS traffic decrypted. An image that wants a firewall installs one, ufw or its own iptables or nft rules; the kernel `build-kernel` builds carries what they need: NAT, connection tracking (`/proc/net/nf_conntrack`, `-m conntrack`, `-m state`, nft `ct state`), the matches and targets ufw's default rules load for IPv4 and IPv6, and nft's `inet` family. [`examples/two-sites`](examples/two-sites/) filters statefully. A project `init.sh` that replaces the stdlib init can instead read its own `kernel_args` from `/proc/cmdline`.

Link networks connect exactly two VMs with a direct socket between their QEMUs (no bridge):

```yaml
networks:
  wire:
    link: true
```

The socket is one end of a Unix socketpair pontoon makes as it launches the two VMs, handed to each QEMU by descriptor. It has no path, so no other process can connect to it, and nothing listens on TCP. Because a running QEMU cannot be handed a new end, both VMs of a link launch together: `pontoon up`, `start` or `restart` of one end alone is refused, with the command that starts both. They may still sit in different `depends_on` tiers of the same launch. [`examples/two-sites`](examples/two-sites/) joins two routers with one.

#### Internet egress

A network with `egress: true` reaches public IPv4 addresses through the host, NATed, as a Docker network does. It needs a `subnet`, and its VMs route through the host's `.254` address on it:

```yaml
networks:
  uplink:
    subnet: 10.30.0.0/24
    egress: true
services:
  gateway:
    networks:
      uplink:
        ipv4_address: 10.30.0.2
        gateway: 10.30.0.254
```

`network up` turns on `net.ipv4.ip_forward` and puts the rules in three chains of the project's own (see [Projects](#projects)), each jumped to from the top of filter `FORWARD`, filter `INPUT` or nat `POSTROUTING`. Traffic from the network's bridge with a source in its subnet is accepted out of the interfaces the host's default routes use, and masqueraded there. Everything else is dropped: private, CGNAT, loopback, link-local, multicast and reserved destinations, the networks of the host's own addresses, other bridges, connections to the host itself (including `.254`), and any connection into the network that is not a reply. The bridge and its TAPs have IPv6 off. The rules leave Docker's chains, `DOCKER-USER` included, untouched; a jump at the top of `FORWARD` runs before Docker's `DROP` policy. `network up` rebuilds the chains from the topology each time, and reads the default routes then: run it again after the host's uplink changes. `network down` removes the chains and their jumps and leaves `ip_forward` on. `egress` with `internal` or `link` is refused.

Pontoon does not configure DNS in the guest: an image on an egress network names a public resolver in its own `/etc/resolv.conf`, since the host's resolver is not reachable.

`PONTOON_IPTABLES=false` keeps `network up` and `network down` from touching iptables and `ip_forward` at all, as Docker's `"iptables": false` does; bridges and TAPs are made as before, and egress networks get no egress. It is a property of the host rather than the topology, so it is an environment variable; `sudo` drops it unless given on its command line: `sudo PONTOON_IPTABLES=false pontoon network up`. Egress needs the `iptables` command (the nf_tables one where pontoon has only `CAP_NET_ADMIN` rather than root). Pontoon runs the first one in `/usr/sbin`, `/usr/bin`, `/sbin` or `/bin` that no group or other user can write, never one found through `PATH`, with an environment of only `PATH` and `LC_ALL=C`, and passes `CAP_NET_ADMIN` to that process alone.

### Packet capture

Set `capture` on a VM's network attachment and QEMU writes every frame that NIC sends or receives to a pcap, on bridged and link networks alike. QEMU writes it as the user it runs as, so neither capturing nor reading needs root.

```yaml
services:
  db:
    networks:
      app-db:
        ipv4_address: 10.20.2.10
        capture: true            # or {snaplen: 128} to keep only each frame's first 128 bytes
```

Capture is off by default. The pcap grows for as long as the VM runs; `snaplen` bounds the cost per frame. The file is `<network>.pcap` in the VM's state directory (`$XDG_STATE_HOME/pontoon/<project>/<vm>/`, see [Where VM state lives](#where-vm-state-lives)), started empty on each launch. `pontoon down` keeps it; `pontoon down --purge` removes it. Read it with any pcap reader:

```sh
tcpdump -r ~/.local/state/pontoon/<project>/<vm>/<network>.pcap -n tcp port 5432
tshark -r ~/.local/state/pontoon/<project>/<vm>/<network>.pcap
```

### Layers

Layers compose a VM's rootfs. Each layer is a directory with a `layer.yml`:

```yaml
# layers/nginx/layer.yml
packages:
  - nginx
configs:
  - etc/nginx/nginx.conf
start: |
  nginx -g 'daemon off;' &
```

| Field | Description |
|---|---|
| `packages` | Alpine packages to install |
| `configs` | Files to copy from the layer directory into the image |
| `run` | Commands to execute during the Docker build |
| `start` | Shell script run at VM boot as a background service, when the layer is named in the `svc.start` kernel arg |
| `binary` | Host binary to inject (`path/to/bin -> /dest/in/vm`). A relative path is taken from the directory holding `pontoon.yml`. `${VAR}` in the path takes the shell's value, else the one under `build.env` in `pontoon.yml`; an unset variable is an error. |
| `runtime_memory` | Memory the layer's service takes once started, beyond the image's files (`50m`): data it writes, shared memory, process heap. The guest root is RAM, so `pontoon doctor` subtracts it from the VM's free memory when the layer is named in `svc.start` or `svc.pre`. |

Layers are resolved in order: local `layers/` directory first, then the stdlib layers shipped with pontoon. Later layers override earlier ones for the same destination path.

### Stdlib Layers

Pontoon ships these layers:

| Layer | Contents |
|---|---|
| `base` | iproute2, iptables, iperf3, socat, tcpdump |
| `ssh` | OpenSSH server |
| `ssh-hardened` | SSH with restricted config |
| `redis` | Redis server |
| `memcached` | Memcached |
| `postgres` | PostgreSQL; set `POSTGRES_PASSWORD` (required), `POSTGRES_USER` (default `postgres`), `POSTGRES_DB` (default the user) and `POSTGRES_HOST_AUTH_METHOD` (default `scram-sha-256`) in `environment`, as for the official image |
| `mariadb` | MariaDB |
| `prometheus` | Prometheus monitoring |
| `samba` | Samba file server |
| `tinyproxy` | Tinyproxy HTTP proxy |
| `vsftpd` | FTP server |
| `dante` | SOCKS proxy |

## CLI Reference

Commands follow `docker compose` conventions where applicable. Global options: `-f FILE` selects the `pontoon.yml`, `-p NAME` the project name.

### Lifecycle

| Command | Description |
|---|---|
| `pontoon up [vm ...]` | Start all or specific VMs, with the VMs they `depends_on`. Reports, but never stops, running VMs whose initrd, kernel or environment changed. |
| `pontoon down [--purge] [vm ...]` | Stop all or specific VMs and remove their runtime files. `--purge` also removes their logs and captures. Naming VMs leaves the rest of the project's runtime files in place. |
| `pontoon restart [vm ...]` | Restart all or specific VMs, in `depends_on` order like `up`. |
| `pontoon stop [vm ...]` | Stop VMs, keeping their runtime directories; `ps` shows them exited. |
| `pontoon start [vm ...]` | Start previously stopped VMs. |
| `pontoon kill [-s SIGNAL] [vm ...]` | Send a signal to VMs (default: SIGKILL). |
| `pontoon rm [-s] [vm ...]` | Remove stopped VMs' runtime directories, keeping logs and captures. A named VM that is running is refused unless `-s` stops it first; with no names, running VMs are left alone. |

### Build

| Command | Description |
|---|---|
| `pontoon build [vm ...]` | Build per-VM initrds from layer definitions, for all or specific VMs. |
| `pontoon build-kernel [--no-cache]` | Build the Linux kernel to `defaults.kernel` (default `vm/build/vmlinuz`), with its config beside it as `<name>.config`. Kept, not rebuilt, while that file exists; `--no-cache` rebuilds it, and the old kernel stays until the new one is built. |

### Inspection

| Command | Description |
|---|---|
| `pontoon ps [vm ...]` | Show VM status (running, exited, not created) and other projects with running VMs. |
| `pontoon logs [vm ...] [--lines N]` | Print one VM's console log, or stream several interleaved (all VMs and the MCP audit log if none specified). Control characters are shown as `\xNN`. |
| `pontoon config` | Dump parsed configuration as JSON. |
| `pontoon doctor` | Check prerequisites, build state, and memory sizing. |
| `pontoon version` | Print pontoon version. |

### Interaction

| Command | Description |
|---|---|
| `pontoon exec [-u USER] [--timeout N] VM COMMAND [ARG ...]` | Run a command inside a VM through its exec agent (default timeout 30s). Options go before `VM`; everything after it is the command. Several words reach the guest as separate arguments; a single word is run as a shell command line, so `pontoon exec web 'ls \| wc -l'` pipes. Exits with the command's exit status, 128+N if signal N ended it, or 255 if the agent could not be reached, the command did not start, or it outlived its timeout. Output to a terminal shows control characters as `\xNN`. |
| `pontoon console VM` | Attach to a VM's serial console; Ctrl-] detaches. Refused when the VM is not running. |
| `pontoon cp SRC DEST` | Copy a file between the host and a VM through its 9p share; one side is `VM:PATH`. Copies into a directory keep the file's name. Runs as root in the guest; links the guest leaves in the share are refused, not followed. |

`pontoon console VM` attaches to a VM's serial console, as `docker attach` does; Ctrl-] detaches. The guest's output passes escapes for line editing and colour but drops OSC, DCS, SOS, PM and APC strings, which could set the terminal's title or clipboard. Input from a pipe is sent as it is, and pontoon exits once the guest has been quiet for a second after it ends. `console.sock` itself is a plain Unix socket any client can connect to.

Everything the console prints is also in the VM's `console.log`, which `pontoon logs` reads.

### Network

| Command | Description |
|---|---|
| `sudo pontoon network up` | Create host bridges and TAPs, and egress rules. |
| `sudo pontoon network down` | Remove host bridges and TAPs, and egress rules. |

### MCP Server

```
pontoon mcp
```

Starts a [Model Context Protocol](https://modelcontextprotocol.io/) server on stdio for AI agents (Claude Code, etc.): one JSON-RPC 2.0 message per line, stdout carrying nothing else. It speaks protocol revision 2026-07-28 to a client that sends per-request `_meta` (and answers `server/discover`), and the `initialize` handshake revisions 2024-11-05 through 2025-11-25 to one that does not.

Each tool call reads `pontoon.yml` afresh, so an edit applies from the next call. A tool that fails returns its error as the call's result with `isError` set; the server keeps running.

MCP tools:

| Tool | Description |
|---|---|
| `helo` | Server health check. Returns version and VM count. |
| `topology_get` | The resolved topology as JSON, `environment` values blanked and `env_file` left out. |
| `range_up` / `range_down` / `range_status` | `pontoon up`, `down` and `ps` for the whole project. |
| `vm_exec` | Run a command inside a VM. A non-zero exit status is appended as `[exit status N]`. |
| `vm_bulk_exec` | Run a command on several VMs, at most 8 at once. |
| `vm_cp` | Copy a file from the project directory into a VM via its 9p share. |
| `vm_logs` | Read a VM's host-side console log. |
| `vm_restart` | Restart a single VM. |

All VM-targeting tools accept a VM name or IPv4 address. Each call and its result are appended to `mcp-audit.log` in the project's state directory, one line each, which `pontoon logs` follows alongside the VMs.

An MCP client has root in every guest: it chooses the user `vm_exec` runs as, and `vm_cp` writes as root. pontoon does not restrict what it runs inside a VM.

## Architecture

Each VM runs as a QEMU `microvm` process with KVM acceleration. No BIOS, no PCI, no ACPI. Boot time is under 1 second for most VMs.

The rootfs is packed as a gzip-compressed cpio archive (initramfs). The kernel decompresses it into tmpfs at boot. An init script runs as PID 1, configures networking from kernel command line parameters, exports the service environment from the 9p share, and starts the services named in `svc.start`. Pontoon carries a stdlib init in its binary (source: `crates/pontoon/assets/profiles/stdlib/init.sh`); a project overrides it with `vm/init.sh` or `init.sh` next to its `pontoon.yml`. A project init must start `/sbin/pontoon-agent` for `exec`, `cp` and healthchecks to reach the VM.

Communication with VMs uses two channels, each a Unix socket in the VM's runtime directory that only its user can reach:
- **ttyS0** (serial console, `console.sock`): an interactive shell; everything it prints goes to `console.log`
- **pontoon.agent** (virtio-serial port, `agent.sock`): the exec agent, a ~450 KB static binary (`crates/pontoon-agent`) the stdlib init starts. `pontoon exec`, `pontoon cp`, healthchecks and the MCP exec tools send it framed requests; it runs each command as the requested user in its own process group, streams stdout and stderr back with bounded buffers, and reports an exit code, a signal or a timeout. `pontoon build` compiles it in a pinned `rust:alpine` stage and puts it in every layered initrd.
The agent port serves one connection at a time, and a connection lasts one command, so pontoon processes queue for it on a lock file beside its socket (`agent.sock.lock`).

### Memory Sizing

`pontoon doctor` estimates boot memory requirements per VM:

```
doctor: memory
  [ok] db: 128m ram, 37.9m rootfs → ~52m free at boot, ~18m once serving (kernel + rootfs + 50m postgres)
  [ok] web: 64m ram, 12.9m rootfs → ~23m free at boot, ~29m once serving (kernel + rootfs)
```

At boot the kernel (~22 MB), the compressed initrd held during decompression and the decompressed rootfs in tmpfs are all in memory; once serving, the compressed initrd is freed and each started layer's `runtime_memory` is taken. A VM needs at least 15 MB free at both points, and doctor names the memory that gives it.

## Troubleshooting

### Locked memory exhausted on large topologies

In a topology of roughly 20 VMs or more, the first VMs boot and later ones exit immediately. The VM's `qemu.log` (in `~/.local/state/pontoon/<project>/<vm>/`) ends with:

```
Failed to initialize io_uring: Cannot allocate memory
```

Each QEMU process allocates an io_uring for its event loop, and on some kernels the ring pages are charged against `RLIMIT_MEMLOCK`. That ceiling is per-user and shared by every QEMU process, so it is the total across the topology that runs out, not any single VM. A common default hard limit of 8 MB is exhausted somewhere past the twentieth VM.

`pontoon restart <vm>` on a single VM can trigger the same failure while the rest of the topology stays up: the outgoing QEMU has not exited by the time its replacement starts, so for a moment one more VM's worth of locked memory is charged than the topology nominally holds. A limit that exactly covers the running VMs will fail on the next restart.

The limit required scales with VM count: roughly 512 KB per VM, plus one more VM for that restart overlap. `pontoon doctor` suggests that estimate rounded up to a whole MiB with 1 MiB of headroom, computed for the current topology, so no fixed figure needs to be memorised. A 29-VM topology needs 30 × 512 KB = 15 MiB and is told to set 16 MiB.

Raise the limit on the invoking shell, which every VM launched from it inherits:

```sh
sudo prlimit --pid $$ --memlock=16777216:16777216
```

Then restart only the VMs that failed:

```sh
pontoon start agent-14 agent-15
```

The change lasts for the life of that shell. To apply it at every login, add a `memlock` entry to `/etc/security/limits.conf`.

### Exec errors and timeouts

`pontoon exec`, `pontoon cp`, healthchecks and the MCP exec tools report which of these happened:

| Error | Meaning |
|---|---|
| `no agent port at ...; is VM running?` | The VM has no `agent.sock`: it is not running. |
| `agent busy: pid N has held ... for over Ns` | Another pontoon process (often a running `pontoon mcp`) is still using that VM's agent. |
| `agent did not answer ...` | The port is open but no agent greeted: the guest has not started it yet, or a project init does not start it. |
| `command killed at its Ns timeout` | The command outlived `--timeout` and the agent killed its process group. |
| `command did not start: ...` | The agent could not start it, such as for an unknown user. |

## Docker Compose Comparison

| Docker Compose | Pontoon | Notes |
|---|---|---|
| `docker compose up` | `pontoon up` | Reports VMs with a changed initrd or kernel; `pontoon restart` recreates them |
| `docker compose down` | `pontoon down` | Keeps logs and captures; `--purge` removes them |
| `docker compose restart` | `pontoon restart` | All or specific VMs |
| `docker compose stop` | `pontoon stop` | |
| `docker compose start` | `pontoon start` | |
| `docker compose kill` | `pontoon kill` | |
| `docker compose ps` | `pontoon ps` | Read from pidfile locks and `/proc` |
| `docker compose logs` | `pontoon logs` | |
| `docker compose exec` | `pontoon exec` | Via the guest exec agent |
| `docker compose cp` | `pontoon cp` | Single files, via the 9p share |
| `docker compose rm` | `pontoon rm` | Removes runtime directories; no prompt |
| `docker compose build` | `pontoon build` | Builds initrds, not images |
| `docker compose config` | `pontoon config` | Interpolated, with each service's resolved environment |
| `docker compose version` | `pontoon version` | |
| — | `pontoon doctor` | Prerequisite and memory checks |
| — | `pontoon mcp` | MCP server for AI agents |
| — | `pontoon network up/down` | Host bridge management |

## License

MIT
