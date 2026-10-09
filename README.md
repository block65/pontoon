# Pontoon

QEMU microVM orchestrator. Define VMs, networks, and layers in a `pontoon.yml` file, build them with Docker, and launch them with KVM. The CLI mirrors `docker compose` where it makes sense.

## Requirements

- Linux with KVM (`/dev/kvm`)
- QEMU (`qemu-system-x86_64`)
- Docker (for building VM images and the kernel)

Install with [uv](https://docs.astral.sh/uv/):

```
uv tool install --editable .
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
version: "1"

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
      booted                         initrd mtime and environment digest of this boot
      console.sock  mcp.sock         serial consoles, 0600
      *.sock.lock                    a channel's client lock, left once taken
      share/                         9p share (vm_cp, .pontoon-env)
    links/                           0700
      <network>.sock                 a link network's socket, 0600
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
- **Rebuilt:** `up` compares each running VM's `booted` record with its initrd and recreates only VMs whose initrd changed; it reports, but does not apply, a changed environment.
- **Ownership:** the `compose` link names the `pontoon.yml` that owns the project; another file with the same project name is refused while the project has running VMs.

`pontoon down` stops the project's VMs and removes its runtime directory. Logs and captures stay for a post-mortem; `pontoon down --purge` removes them too.

`XDG_RUNTIME_DIR` counts only when it is an absolute path to a directory the user owns, and `XDG_STATE_HOME` only when it is an absolute path; otherwise pontoon uses `/run/user/<uid>` and `$HOME/.local/state`.

Under `sudo`, the runtime directory is `/run/user/$SUDO_UID` and the state directory is under the invoking user's home, and QEMU runs as that user. Run as root without sudo (a router, for example), pontoon uses `/run/pontoon` and `/var/lib/pontoon`. With no runtime directory (`XDG_RUNTIME_DIR` unset and no `/run/user/<uid>`), commands that run VMs fail with an error rather than fall back to `/tmp`.

logind removes `/run/user/<uid>` when the user's last session ends, unless lingering is enabled (`loginctl enable-linger`), but QEMUs it started keep running. `pontoon ps` finds such QEMUs by name and reports them as orphaned; `pontoon down` stops them.

### Services

Each service is a QEMU microVM. Service and network names, like project names, are lowercase letters, digits, `-` and `_`, starting with a letter or digit. `compose` and `links` are taken by the project's runtime directory and cannot name a service. Fields:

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

As in docker compose, an image takes configuration it was not built with from its environment at run time. A service's `environment` and `env_file` reach every service its init starts (`svc.pre`, `svc.start`), both console shells, `pontoon exec` and healthchecks:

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

Each network becomes a Linux bridge on the host. VMs attach via TAP interfaces. Set `internal: true` to prevent host-side routing.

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

That is all pontoon configures in the guest's network stack. Forwarding, NAT and firewalling belong to the image: a router's own layer sets `net.ipv4.ip_forward` and installs its iptables rules, typically from a start script named in `svc.pre`, so the rules are in force before any service starts, with values such as the WAN interface taken from `environment`. [`examples/nat-office`](examples/nat-office/) is a worked router. An image that wants a firewall installs one, ufw or its own iptables or nft rules; the kernel `build-kernel` builds carries what they need: NAT, connection tracking (`/proc/net/nf_conntrack`, `-m conntrack`, `-m state`, nft `ct state`), the matches and targets ufw's default rules load for IPv4 and IPv6, and nft's `inet` family. [`examples/two-sites`](examples/two-sites/) filters statefully. A project `init.sh` that replaces the stdlib init can instead read its own `kernel_args` from `/proc/cmdline`.

Link networks connect exactly two VMs with a direct socket between their QEMUs (no bridge):

```yaml
networks:
  wire:
    link: true
```

The socket is a Unix stream socket, `links/<network>.sock` in the project's runtime directory (see [Where VM state lives](#where-vm-state-lives)). Pontoon binds it and has it listening before either end launches, then hands it to the QEMU of the first of the two VMs in `services`; the second connects to it by path. A connection made before the listener's QEMU starts waits in the backlog, so the ends can sit in different `depends_on` tiers. The socket is mode 0600 in 0700 directories, so only its owner and root can connect; nothing listens on TCP. QEMU accepts one connection at a time but goes on listening, and accepts the next waiting connection if the first closes, so the link is as private as the user who runs it and no more. [`examples/two-sites`](examples/two-sites/) joins two routers with one.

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
| `squid` | Tinyproxy HTTP proxy |
| `vsftpd` | FTP server |
| `dante` | SOCKS proxy |

## CLI Reference

Commands follow `docker compose` conventions where applicable. Global options: `-f FILE` selects the `pontoon.yml`, `-p NAME` the project name.

### Lifecycle

| Command | Description |
|---|---|
| `pontoon up [vm ...]` | Start all or specific VMs, with the VMs they `depends_on`. Detects and recreates VMs with changed initrds. |
| `pontoon down [--purge] [vm ...]` | Stop all or specific VMs and remove their runtime files. `--purge` also removes their logs and captures. Naming VMs leaves link sockets and the rest of the project's runtime files in place. |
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
| `pontoon top [vm ...]` | Show processes running inside VMs. |
| `pontoon logs [vm ...] [--lines N]` | Print one VM's console log, or stream several interleaved (all VMs and the MCP audit log if none specified). Control characters are shown as `\xNN`. |
| `pontoon check [vm ...]` | Test serial connectivity to VMs. |
| `pontoon config` | Dump parsed configuration as JSON. |
| `pontoon doctor` | Check prerequisites, build state, and memory sizing. |
| `pontoon version` | Print pontoon version. |

### Interaction

| Command | Description |
|---|---|
| `pontoon exec [-u USER] [--timeout N] VM COMMAND [ARG ...]` | Run a command inside a VM through its exec agent, or the serial console without one (default timeout 30s). Options go before `VM`; everything after it is the command. Several words reach the guest as separate arguments; a single word is run as a shell command line, so `pontoon exec web 'ls \| wc -l'` pipes. Exits with the command's exit status, or 255 if the console could not be reached or the command timed out. Output to a terminal shows control characters as `\xNN`. |
| `pontoon cp SRC DEST` | Copy a file between the host and a VM through its 9p share; one side is `VM:PATH`. Copies into a directory keep the file's name. Runs as root in the guest; links the guest leaves in the share are refused, not followed. |
| `pontoon console VM` | Interactive serial console (Ctrl-] to exit). The guest's OSC, DCS, APC, PM and SOS strings (window title, clipboard, terminal queries) are dropped. |
| `pontoon watch` | Open a tmux dashboard (session `pontoon-<project>`) with all VM consoles. |

### Network

| Command | Description |
|---|---|
| `sudo pontoon network up` | Create host bridges and TAPs. |
| `sudo pontoon network down` | Remove host bridges and TAPs. |
| `pontoon network tcpdump NETWORK [FILTER...]` | Capture traffic on a network's bridge, by network name (runs `sudo tcpdump`). |

### MCP Server

```
pontoon mcp
```

Starts a [Model Context Protocol](https://modelcontextprotocol.io/) server on stdio. This exposes VM control tools to AI agents (Claude Code, etc.) over JSON-RPC 2.0.

MCP tools:

| Tool | Description |
|---|---|
| `helo` | Server health check. Returns version and VM count. |
| `vm_helo` | Test connectivity to a specific VM. |
| `vm_exec` | Run a command inside a VM. A non-zero exit status is appended as `[exit status N]`. |
| `vm_exec_bg` | Run a background command. Checks binary exists first. |
| `vm_tail` | Read a background command's log file. |
| `vm_cp` | Copy a file from the project directory into a VM via 9p share. |
| `vm_bulk_exec` | Run a command on multiple VMs in parallel. |
| `vm_ps` | List processes inside a VM. |
| `vm_pkill` | Signal processes by pattern inside a VM. |
| `vm_logs` | Read a VM's host-side console log. |
| `vm_console_stream` | Read raw serial output for N seconds. |
| `vm_restart` | Restart a single VM. |
| `topology_get` | Return the parsed topology as JSON, with `environment` values blanked. |
| `range_up` / `range_down` / `range_status` | Lifecycle control. |

All VM-targeting tools accept an IP address or hostname.

An MCP client has root in every guest: it chooses the user `vm_exec` runs as, and `vm_cp` writes as root. pontoon does not restrict what it runs inside a VM.

`defaults.mcp.hide_tools` removes tools from the MCP listing:

```yaml
defaults:
  mcp:
    hide_tools:
      - topology_get
      - range_status
```

## Architecture

Each VM runs as a QEMU `microvm` process with KVM acceleration. No BIOS, no PCI, no ACPI. Boot time is under 1 second for most VMs.

The rootfs is packed as a gzip-compressed cpio archive (initramfs). The kernel decompresses it into tmpfs at boot. An init script runs as PID 1, configures networking from kernel command line parameters, exports the service environment from the 9p share, and starts the services named in `svc.start`. Pontoon ships a stdlib init (`pontoon/profiles/stdlib/init.sh`); a project overrides it with `vm/init.sh` or `init.sh` next to its `pontoon.yml`.

Communication with VMs uses three virtio and serial channels, each a Unix socket in the VM's runtime directory that only its user can reach:
- **ttyS0** (console): interactive shell, log capture
- **pontoon.agent** (virtio-serial port, `agent.sock`): the exec agent, a ~450 KB static binary (`pontoon/agent`) the stdlib init starts. `pontoon exec`, `pontoon cp`, healthchecks and the MCP exec tools send it framed requests; it runs each command as the requested user in its own process group, streams stdout and stderr back with bounded buffers, and reports an exit code, a signal or a timeout. `pontoon build` compiles it in a pinned `rust:alpine` stage and puts it in every layered initrd.
- **hvc0** (MCP console): a shell used only when the agent does not answer, such as under a project's own init

Each channel serves one client at a time, so a pontoon process holds a lock file beside its socket (`agent.sock.lock`, `mcp.sock.lock`) while it uses it. The file stays until `down`, so `mcp.sock.lock` existing means something has used the MCP console since the VM's first launch. A console connection is kept open between commands; an agent connection lasts one command.

### Memory Sizing

`pontoon doctor` estimates boot memory requirements per VM:

```
doctor: memory
  [ok] router: 128m ram, 6.4m initrd → ~43m peak, 85m free
  [FAIL] agent: 64m ram, 9.5m initrd → ~53m peak, 11m free
         → increase memory to at least 69m
```

The peak includes the kernel (~22 MB), the compressed initrd in memory during decompression, and the decompressed rootfs in tmpfs. VMs need at least 15 MB of headroom above this peak to boot and run services.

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

`pontoon exec` and the MCP exec tools report which of these happened:

| Error | Meaning |
|---|---|
| `console busy: ... (lock held by pid N ...)` | Another pontoon process (often a running `pontoon mcp`) holds that VM's console. It is released when that process disconnects or exits. |
| `console unresponsive: ...` | The connection opened but nothing answered: a non-pontoon client holds the console, or the guest shell is not running. |
| `vm_exec timeout ...: command still running, interrupted` | The command outlived `--timeout` and was interrupted. Raise `--timeout` or use `vm_exec_bg`. |
| `vm_exec timeout ...: guest still writing after interrupt ...` | The guest kept writing to the console after the interrupt and the shell did not answer. |
| `vm_exec timeout ...: console unresponsive ...` | The shell stopped answering during the command. The next call reconnects. |

Set `PONTOON_DEBUG=1` to log each phase (lock wait, connect, sentinel wait, post-timeout drain) with elapsed time and byte counts to stderr.

## Docker Compose Comparison

| Docker Compose | Pontoon | Notes |
|---|---|---|
| `docker compose up` | `pontoon up` | Auto-recreates VMs with changed initrds |
| `docker compose down` | `pontoon down` | Keeps logs and captures; `--purge` removes them |
| `docker compose restart` | `pontoon restart` | All or specific VMs |
| `docker compose stop` | `pontoon stop` | |
| `docker compose start` | `pontoon start` | |
| `docker compose kill` | `pontoon kill` | |
| `docker compose ps` | `pontoon ps` | Read from pidfile locks and `/proc` |
| `docker compose top` | `pontoon top` | |
| `docker compose logs` | `pontoon logs` | |
| `docker compose exec` | `pontoon exec` | Via serial, not docker exec |
| `docker compose cp` | `pontoon cp` | Single files, via the 9p share |
| `docker compose rm` | `pontoon rm` | Removes runtime directories; no prompt |
| `docker compose build` | `pontoon build` | Builds initrds, not images |
| `docker compose config` | `pontoon config` | Interpolated, with each service's resolved environment |
| `docker compose version` | `pontoon version` | |
| — | `pontoon doctor` | Prerequisite and memory checks |
| — | `pontoon check` | Serial connectivity test |
| — | `pontoon console` | Interactive serial console |
| — | `pontoon watch` | tmux dashboard |
| — | `pontoon mcp` | MCP server for AI agents |
| — | `pontoon network up/down` | Host bridge management |

## License

MIT
