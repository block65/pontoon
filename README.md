# Pontoon

QEMU microVM orchestrator. Define VMs, networks, and layers in a `pontoon.yml` file, build them with Docker, and launch them with KVM. The CLI mirrors `docker compose` where it makes sense.

## Requirements

- Linux with KVM (`/dev/kvm`)
- QEMU (`qemu-system-x86_64`) built with seccomp (libseccomp), as distribution packages are; `pontoon doctor` checks it
- Docker (for building VM images and the kernel); pontoon runs the `docker` CLI, so rootless Docker works through `DOCKER_HOST` or a context

Pontoon is one static binary with no runtime dependencies beyond these. Networks need no privilege and leave nothing on the host; the bridges and TAPs of a `host: true` network are configured over netlink, so `iproute2` is not needed. Each CI run, on a push to `main` or a pull request, publishes the x86_64 `pontoon` binary as the `pontoon-x86_64-linux-musl` artifact (`pontoonx` is built from source only). To build it from source, with Rust and the `x86_64-unknown-linux-musl` target installed:

```
just build    # cargo build --release --locked --target x86_64-unknown-linux-musl
install -m 0755 target/x86_64-unknown-linux-musl/release/pontoon target/x86_64-unknown-linux-musl/release/pontoonx ~/.local/bin/
```

`pontoonx` is optional: `pontoonx [VM]` is `pontoon` with no command, for a shorter launcher.

## Quick Start

```
pontoon doctor            # check prerequisites
pontoon build-kernel      # build the guest kernel into ~/.cache/pontoon/kernel/ (one-time, shared)
pontoon build             # build per-VM images from layers
pontoon up                # start all VMs
```

A runnable two-VM topology lives in [`examples/quickstart`](examples/quickstart/). [`examples/single`](examples/single/) is a one-VM topology with an automated check (`just integration single`; `just integration` runs every example's).

## pontoon.yml

A `pontoon.yml` defines the topology. Pontoon searches upward from the working directory to find it, or accepts `-f path/to/pontoon.yml`. A directory the host maps in its own configuration needs none; see [Global projects](#global-projects).

```yaml
defaults:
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

Top-level keys beginning `x-` are compose's extension fields: pontoon reads no setting from them, so they can hold YAML anchors for services to share, as [`examples/cache-cluster`](examples/cache-cluster/) does. Their values [interpolate](#environment) as the rest of the file does, so a literal `$` there is written `$$`, and an unset variable is warned of even where no service uses the anchor. Any other unknown key is refused.

### Projects

Every topology runs as a project, as in docker compose. The project name namespaces everything pontoon creates on the host, so several projects run side by side and `pontoon down` in one never touches another. The name of a [global project](#global-projects) is its mapping's `instance`. Otherwise it comes from, in order:

1. `-p NAME` / `--project-name NAME`
2. the `PONTOON_PROJECT_NAME` environment variable
3. a top-level `name:` key in `pontoon.yml`
4. the name of the directory holding `pontoon.yml`, lowercased with characters other than `a-z0-9_-` removed, then leading `-` and `_`; a name that leaves nothing needs `-p`

`sudo` drops environment variables by default, so prefer `-p` for `sudo pontoon network up`.

| Resource | Name |
|---|---|
| Runtime files (pidfiles, sockets, 9p shares) | `$XDG_RUNTIME_DIR/pontoon/<project>/<vm>/`; a VM interface on a [socket network](#networks) is `net<index>.sock` there |
| Network switches | `$XDG_RUNTIME_DIR/pontoon/<project>/.net/<network>.{sock,pid,lock}`; the log of the switch, and of its gateway on an egress network, is `$XDG_STATE_HOME/pontoon/<project>/.net/<network>.log`, the previous run's `<network>.log.1` |
| Logs and captures | `$XDG_STATE_HOME/pontoon/<project>/<vm>/` (default `~/.local/state`) |
| [Volumes](#volumes) | `$XDG_STATE_HOME/pontoon/<project>/volumes/<volume>/`; a disk volume's image `<volume>.img` |
| Bridge (`host: true` networks) | `pb<hash>-<network>`; networks longer than 8 characters are shortened to their first 5 characters plus the first 3 hex digits of the SHA-1 of the network name |
| TAP (`host: true` networks) | `t<hash><vm>-<id>e<index>`; `<vm>` is the service name without punctuation, cut to fit 15 characters, `<id>` the service's id in hex and `<index>` the network's place in its `networks` |
| MAC | `52:54:00:<id high byte>:<id low byte>:<index>`, in hex; not project-scoped, since each project has its own networks |
| Service id (in TAPs and MACs) | The first 16 bits of the SHA-1 of the service's name, so adding, removing or reordering services leaves the others' TAPs and MACs, and the VMs running on them, as they were; of two names on one id, the first in name order keeps it and the next takes the next free one |
| iptables chains | `PONTOON-FWD-<hash8>`, `PONTOON-IN-<hash8>` and `PONTOON-NAT-<hash8>`, for [egress](#internet-egress) on a `host: true` network, and the same names with `-NEW` after them while `network up` replaces those; `<hash8>` is the first 8 hex digits of the SHA-1 of the project name |

`<hash>` is the first 4 hex digits of the SHA-1 of the project name. Every bridge and TAP carries the interface alias `pontoon <project> <absolute path of pontoon.yml>`; `network up`, `up` and `start` refuse to use an interface whose alias names another project, and `network down` removes every interface carrying this project's alias and leaves the rest alone. `network up` also refuses a subnet that another host interface already routes with an equal or narrower prefix. `pontoon ps` lists other projects with running VMs.

A project name already in use by a different `pontoon.yml` with running VMs is refused; pass `-p` with another name.

#### vsock CIDs

A VM has a vsock device only when its service sets `vsock: true` or publishes [`ports`](#services); pontoon uses vsock only to relay those ports, on guest vsock port 9300. Any user on the host can connect to a guest's vsock ports by CID, and the guest can connect to vsock listeners on the host (CID 2).

vsock CIDs are host-wide. A project's VMs take consecutive CIDs in `services` order from a base, whether or not each has vsock, so turning it on for one VM never moves another's. With no base set, a launch takes the lowest block no other QEMU on the host holds, from 3, and keeps it while any of the project's VMs runs; `ps` and the port relays use the same block. A base that is set never moves: a launch whose CID another QEMU holds is refused, naming the first free block. Set one when clients address the VMs by CID:

```yaml
vsock:
  cid_base: 100
```

or `PONTOON_CID_BASE=100`, which takes precedence. A base is a whole number from 3, low enough that the last service's CID is at most 4294967294, the largest a guest may take.

#### Where VM state lives

Pontoon has no daemon and no state database. `pontoon up` launches detached QEMUs and exits; every later command reads what is running from the filesystem and `/proc`. Pontoon is per-user: each user's projects live under that user's directories.

```
$XDG_RUNTIME_DIR/pontoon/            /run/user/<uid>/pontoon unless set
  <project>.lock                     held by the one command changing which of the project's VMs run
  <project>/                         0700
    compose -> /path/to/pontoon.yml  the compose file that owns the project
    cid_base                         the vsock CID block the project holds while it runs
    <vm>/                            exists from the VM's first launch until `down`
      pid                            QEMU's -pidfile, holding its pid, locked while QEMU runs
      booted                         initrd and kernel mtimes, environment digest of this boot
      console.sock                   serial console, 0600
      monitor.sock                   QEMU monitor, so a hung VM can still be asked `info status`
      agent.sock                     exec agent port, 0600
      agent.sock.lock                queues pontoon processes for the agent, left once taken
      term0.sock … term7.sock        terminal ports, one `pontoon shell` each, 0600
      term<N>.sock.lock              held by the `pontoon shell` using that port, left once taken
      share/                         9p share (cp, vm_cp, .pontoon-env)
      publish.pid                    the published ports' relay, locked while it runs
$XDG_STATE_HOME/pontoon/             ~/.local/state/pontoon unless set
  <project>/
    mcp-audit.log                    the MCP tools' calls; moves to .1 at 16 MiB
    volumes/<volume>/                a volume, 0700, from the first launch that mounts it
    volumes/<volume>.img             a disk volume's image, 0600, formatted by the first launch that mounts it
    logs/access-<export>/            an http-proxy export's access log, 0700, from its service's first launch
    <vm>/
      console.log  qemu.log          this boot; the previous boot's as *.log.1
                                     (console.log moves to .1 at 16 MiB, so a console takes at most 32 MiB)
      <network>.pcap                 captured traffic, restarted on each launch
      scratch.img                    the scratch disk, when the service has one
```

- **Running:** QEMU holds a POSIX lock on its pidfile for as long as it runs, and the kernel drops it when QEMU dies, however it dies. A VM is running when that lock is held by a process whose `/proc/<pid>/cmdline` carries `-name guest=pontoon.<project>.<vm>`. A pid alone is never trusted.
- **Exited:** the VM's directory exists and nothing holds the lock, after `stop`, `kill` or a crash. `pontoon ps` shows the last lines QEMU or the guest console wrote.
- **Not created:** no directory for the VM.
- **Former:** a QEMU the project started for a service its topology no longer has, because the service was renamed or removed while its VM ran. `pontoon ps` lists it, `up` leaves it and the runtime files it uses in place, and `pontoon down`, alone or with its name, stops it.
- **Rebuilt:** `up` compares each running VM's `booted` record with its initrd, kernel and environment, and reports, but does not apply, a change: it never stops a running VM, and names the `pontoon restart` that applies it. A VM launched without a `booted` record counts as rebuilt; a record from a pontoon that predates the kernel field leaves its kernel unreported.
- **One at a time:** `up`, `start`, `restart`, `stop`, `rm` and `down` each hold the project's lock (an `flock` on `<project>.lock`) from start to finish, so two of them on one project, from two terminals, the MCP server or two consumers starting one shared project, run one after the other. The one that waits says so. That includes waiting for a long `up`, through its boots and healthchecks; interrupting that `up` releases the lock. `kill`, `ps`, `logs`, `exec`, `cp`, `shell`, `console` and the builds never wait for it; builds wait only for one another.
- **Ownership:** the `compose` link names the `pontoon.yml` that owns the project; another file with the same project name is refused while the project has running VMs.

`pontoon down` stops the project's VMs, former ones included, and removes its runtime directory and every scratch disk. Logs, captures and volumes stay; `pontoon down --purge` removes them too, as `docker compose down -v` removes volumes.

`XDG_RUNTIME_DIR` counts only when it is an absolute path to a directory the user owns, and `XDG_STATE_HOME` only when it is an absolute path; otherwise pontoon uses `/run/user/<uid>` and `$HOME/.local/state`. A runtime directory with a comma in its path is refused at launch: QEMU's option strings, which name the sockets under it, end a value at a comma.

Under `sudo`, the runtime directory is `/run/user/$SUDO_UID` and the state directory is under the invoking user's home, and QEMU runs as that user. Run as root without sudo (a router, for example), pontoon uses `/run/pontoon` and `/var/lib/pontoon`. With no runtime directory (`XDG_RUNTIME_DIR` unset and no `/run/user/<uid>`), commands that run VMs fail with an error rather than fall back to `/tmp`.

logind removes `/run/user/<uid>` when the user's last session ends, unless lingering is enabled (`loginctl enable-linger`), but QEMUs it started keep running. `pontoon ps` finds such QEMUs in `/proc` and reports them as orphaned; `pontoon down` stops them.

A QEMU is the project's when its `-name` is the project's and its `-pidfile` argument, which stays in its command line after the directory has gone, is under the project's runtime directory. The same project name under another runtime directory (another `XDG_RUNTIME_DIR`) is a separate project, whose QEMUs pontoon never signals.

### Services

Each service is a QEMU microVM. Network names, like project names, are lowercase letters, digits, `-` and `_`, starting with a letter or digit. A service name is also its VM's hostname, so it is an RFC 1123 label: 1 to 63 lowercase letters, digits and `-`, starting and ending with a letter or digit. `compose`, `volumes`, `exports` and `logs` are taken by the project's runtime and state directories and cannot name a service. Fields:

| Field | Description |
|---|---|
| `memory` | RAM allocation (`64m`, `128m`, `256m`, `1g`; a bare number is megabytes); default `256m` |
| `cpus` | vCPU count, 1 to 64 (the guest kernel's limit); default 1 |
| `layers` | List of layer names composing the VM rootfs; required, at least one |
| `alpine` | The Alpine release this VM's image builds on (`"3.1"`, `"3.22"`, `edge`), in place of `defaults.alpine`. A layer that names its own release decides it, and a service `alpine` that names another is refused, as are two layers that disagree: one image has one release. Releases back to 3.1 build and boot; for 3.6 and older, whose `apk` installs only from indexes already fetched, the build fetches them first. Not every stdlib layer's packages exist on an old release (`base`'s `iperf3` is missing from 3.1) |
| `debian` | The Debian release this VM's image builds on (`trixie`, `13`), from `debian:<release>-slim`, in place of an `alpine` base: for software only glibc runs, such as workerd. Packages install with `apt-get`, by Debian's names. The stdlib init runs on the image's own dash, coreutils and util-linux, and `pontoon-agent` configures the network, so nothing is added for pontoon; layer `start` scripts, which the init sources, run under dash. The `pontoon` user is uid 1000, as on Alpine. A VM has one base: a service or `defaults` naming both `alpine` and `debian` is refused, and the same agreement rules as `alpine` hold between a service and its layers. A layer that names no base installs its packages on whichever base its VM has, so its package names must exist there; the stdlib layers are written for Alpine. A slim root is about 75 MB in the VM's memory, against Alpine's 8. `examples/debian` boots one |
| `networks` | Network attachments with IP, gateway, capture |
| `kernel_args` | Extra kernel command line parameters; pontoon's own (`console`, `net.ifnames`, `rdinit`, `root`, `init`, `ro`, `rw`, `rootflags`, `root.scratch`, `rootfstype`, `initramfs_options`, `page_reporting.page_reporting_order`, `reboot`, `virtio_mmio.device`, `net.dns`, `net.hostname`, `net.hosts`, `net.ip`, `net.gw`, `mount.9p`, `mount.seed`, `mount.disk`, `pontoon.ports`, `console.user`, `console.dir`, `console.tmux`, `mount.scratch`) are refused, as are keys or values holding whitespace or `"`, and keys holding `=`, each of which would write further arguments |
| `environment` | Variables for the VM's services and `pontoon exec`, as a map or a list of `KEY=VALUE` |
| `env_file` | Dotenv file(s) of variables, relative to `pontoon.yml`; `environment` overrides them |
| `mounts` | Host directories pontoon mounts in the guest before any service starts: a list of `{source, target, read_only}`; `target` may be omitted. `source` is a directory, relative to `pontoon.yml` or absolute, `{volume: NAME}`, one of the project's [volumes](#volumes), or `{input: NAME}` in a [global project](#global-projects); `target` is an absolute guest directory of letters, digits and `._-+@`, not overlapping another mount, `/mnt/share`, `/run/secrets` or `/svc`. Without `target`, a mount goes to `/<project>/<name>`: the project's name (a global project's instance), then the volume's or input's name, or the source's last component as written (`./data` → `/<project>/data`); that default is checked as a written target is, so two sources with one last component, or one whose name has other characters, need a `target`. Every service's environment holds `PONTOON_PROJECT_DIR=/<project>`. A launch fails if a source is not a directory; a VM whose stdlib init cannot mount one prints `PONTOON_BOOT_FAILED_V1` and halts, and the launch fails at once and stops its QEMU. Each is a 9p device tagged `m<index>`, mounted with `cache=mmap` so a shared writable `mmap` works there, as SQLite's WAL mode needs, while reads and writes still go straight to the host; a project `init.sh` that replaces the stdlib init reads `mount.9p=TAG:TARGET:ro\|rw,...` from the kernel command line to support it, and `mount.seed=TAG,...` to seed volumes. A [disk volume](#disk-volumes) is a virtio disk instead, its serial `pontoon-m<index>`, listed as `mount.disk=TAG:TARGET,...`. A VM has 31 virtio devices: the exec and terminal ports take one, the 9p share one, the memory balloon one, each network, mount, vsock and scratch disk one more |
| `root` | Where the VM's image lives: `ram` (the default) unpacks it into the VM's memory at boot; `disk` keeps it in one read-only file, shared by the service's VMs, which each reads as it needs, with what the VM writes on its `scratch` disk, which `disk` requires. See [Disk root](#disk-root) |
| `scratch` | A disk on the host's storage for the VM's working data, so it need not fit in RAM: `{size, target}`, a size in `m` or `g` from `64m` to `16383g`, just under 16 TiB (`30g`) and an absolute guest directory as a mount's `target` is. At every launch pontoon writes an empty ext4 (no journal) to a sparse file, `scratch.img` in the VM's state directory, which takes host space only as the guest writes it; `down` deletes it, and `restart` starts it empty again. The stdlib init mounts it at `target` with `discard`, so blocks the guest frees go back to the host, owned by the `pontoon` user, after the service's mounts: it may sit inside a writable mount, not inside a read-only one, and no mount may sit inside it. It needs no tools in the image or on the host. A project `init.sh` mounts the virtio disk whose `/sys/block/vd*/serial` is `pontoon-scratch` at the `mount.scratch=TARGET` kernel argument. `pontoon doctor` warns when the state directory is a tmpfs, where scratch disks fill host RAM, and when the VMs' scratch sizes together pass its free space |
| `secrets` | Names of secrets this VM asks for at `/run/secrets/<name>`, if the host's profile grants them; see [Secrets](#secrets) |
| `vsock` | `true` gives the VM a vsock device; see [vsock CIDs](#vsock-cids) |
| `console` | The shell `pontoon console` attaches to, and the default user and directory of `pontoon shell`: `{user, workdir}`, both optional. By default the console's shell is root's, in `/`, a rescue hatch; with `user: pontoon` it runs as that user (keeping the service environment, with the user's `HOME`), starting in `workdir`. A user the image lacks leaves the console root's, said on the console, and makes `pontoon shell` fail, naming `-u root`. The console's part is read by the stdlib init only; `exec -u` and `shell -u` still run as anyone. With tmux in the image, the console is the tmux session `main`, which outlives detaching and holds the [`boot`](#services) windows; without it, or with `tmux: false`, a login shell, so that a tmux on the host is the only one (`tmux attach` in it still reaches the boot windows) |
| `boot` | Commands run at boot, each in its own window of the console's tmux session `main`, as the console user in its `workdir`, so their output stays visible and they keep running after detaching: a list of commands, each window named for its program, or `{name, run}`. A command that exits leaves a login shell in its window. A service with `boot` gets tmux in its image. Read by the stdlib init only |
| `ports` | Guest TCP ports published on the host, for a dev server in the VM: a list of `PORT`, `HOST_PORT:PORT`, `HOST_IP:HOST_PORT:PORT` (an IPv6 `HOST_IP` in brackets) or `{target, published, host_ip}`. Unnamed, the host port is the guest's and the address `127.0.0.1`, so only the host's own users reach it; `0.0.0.0` publishes on every address. `up` binds each host address before the VM starts, failing if one is taken, and a relay process carries each connection over vsock to pontoon's guest agent, which connects to the port on the guest's loopback. The agent relays only the VM's own published ports, listed on its kernel command line as `pontoon.ports=`, since any host user may connect to a guest's vsock: a server bound to `127.0.0.1` in the guest is reached, and the VM needs no network. A connection to a port nothing listens on is closed. The relay exits with the VM; `ps` lists the ports under it. Publishing gives the VM a vsock device (`vsock: false` beside `ports` is refused), and no two ports in a project may share a host address |
| `healthcheck` | A command whose success marks the VM healthy, as in compose: `test` (a string or `["CMD-SHELL", command]` runs through the guest's shell; `["CMD", program, args...]` runs that argv; `["NONE"]` turns an inherited one off), `interval` (default `10s`), `timeout` (`5s`), `retries` (3, at least 1) and `start_period` (`0s`). Checks start once the VM has booted; one that fails within `start_period` of then does not count towards `retries`, and one that passes ends the wait at once. A launch waits for the check to pass until 2 minutes after `start_period` ends. It runs through the exec agent with the service environment |
| `depends_on` | Services launched before this one, a list or a map of `{service: {condition}}`: `service_started` (the default) waits for the VM's launch, `service_healthy` for its healthcheck to pass, so the named service needs one. VMs launch in tiers by these, and `up VM` brings what VM depends on with it |
| `attachments` | Names of the project's top-level `attachments` this VM takes, each a port on a shared project's export; see [Shared projects and attachments](#shared-projects-and-attachments) |

### Build output directory

`build.directory` selects the image and build-context output directory, relative
to `pontoon.yml` (or absolute). It defaults to `vm/build`; for a global project,
to `$XDG_CACHE_HOME/pontoon/build/<project>`. The repository examples
use `target/examples/<name>/`. The kernel is not built there; see `pontoon build-kernel`.

### Volumes

A volume is a directory pontoon keeps for the project, as a Docker named volume: guest state that outlives every `restart` and `down`, such as a home directory a VM booted from its initrd would otherwise lose. The top-level `volumes` declares each by name, and a mount names one as its `source`:

```yaml
volumes:
  home: {}

services:
  shell:
    layers: [base]
    mounts:
      - source: {volume: home}
        target: /home/pontoon
        read_only: false
```

- **Storage:** `$XDG_STATE_HOME/pontoon/<project>/volumes/<name>/`, made 0700 by the first launch of a VM that mounts it. `pontoon config` shows it as the mount's `source` and under its top-level `volumes`. Files the guest writes there are the host user's, as on every 9p mount; the guest sees them owned by that uid, which is the `pontoon` user's (1000) when the host user's is too.
- **Seeding:** while a writable volume is empty, the stdlib init copies what the image holds at its target into it before mounting it there, so a volume over a home directory starts with the image's dotfiles. The copy is made in `.pontoon-seeding` in the volume, renamed `.pontoon-seeded` once whole, and then moved into place, so a boot that fails or is cut short part-way copies afresh or finishes the move at the next boot rather than leave half a seed; a file written to the volume in between is kept over the image's. Once it holds anything else it is never seeded again; empty it to seed it afresh. A read-only volume is never seeded, nor is a volume under a project's own `init.sh`.
- **Sharing:** services of one project that mount the same volume share its directory. While it still waits for its seed, those launched together boot one after another, so one fills it at a time. Instances of one global project each have their own.
- **Lifetime:** `pontoon down --purge` removes the project's volumes with its logs; `pontoon down --purge VM` leaves them. Removing a volume from `volumes` leaves its directory.
- **Names:** lowercase letters, digits, `-` and `_`, starting with a letter or digit. A volume is `{}`, or `{disk: SIZE}` for a disk volume.

Volume mounts are checked as other mounts are: no source of the project may lie inside, or be reached through, a writable source, so a writable mount of a directory holding the state directory cannot be combined with a volume.

#### Disk volumes

A volume with `disk` is a disk image rather than a directory: a local ext4 filesystem in the guest, for data a 9p share serves poorly, such as a cache of many small files, a SQLite database, or a server that sizes itself by `df`:

```yaml
volumes:
  bazel: {disk: 50g}

services:
  cache:
    layers: [bazel-remote]
    mounts:
      - {source: {volume: bazel}, target: /var/lib/bazel-remote, read_only: false}
```

- **Storage:** `$XDG_STATE_HOME/pontoon/<project>/volumes/<name>.img`, a sparse file of the size given, `64m` to `16383g`, which takes host space only as the guest writes it. The first launch that mounts it writes an empty ext4 with a journal there, itself, so neither the host nor the image needs mkfs. `df` in the guest shows the volume's own size and use.
- **Durability:** the guest's flushes reach the host's disk, and the journal keeps the filesystem consistent however the VM ends: after QEMU is killed, the next mount replays it. `stop`, `restart`, `rm -s` and `down` first have the guest's agent run `sync` in every VM that mounts anything writable, so what it wrote reaches the host before QEMU stops; `kill` does not.
- **One VM's:** a disk volume is mounted read-write by one service's VM; a second mount of it, or `read_only: true`, is refused, and QEMU's lock on the image stops a second QEMU opening it. VMs share what it holds over the network, as one cache VM serves many runners.
- **Size:** fixed when the image is made. A launch whose `disk` differs from the image's size is refused; remove the image to start the volume again empty at the new size.
- **Seeding:** as a directory volume's, while it holds nothing but `lost+found`, keeping owners and modes, with the volume's root taking the target directory's, and finished at the next boot the same way when a boot is cut short.
- **Directory or disk:** a volume declared one way whose name the state directory already holds the other way is refused rather than started empty.
- **In the guest:** mounted `noatime,discard`, so blocks the guest frees go back to the host; on a filesystem error the volume goes read-only. A project `init.sh` mounts the virtio disk whose `/sys/block/vd*/serial` is `pontoon-<tag>` for each `TAG:TARGET` of `mount.disk`.
- `pontoon doctor` counts disk volumes with scratch disks against the state directory's free space; QEMU pauses a guest whose writes find the host's disk full.

### Environment

As in docker compose, an image takes configuration it was not built with from its environment at run time. A service's `environment` and `env_file` reach every service its init starts (`svc.pre`, `svc.start`), the console shell, `pontoon shell`, `pontoon exec` and healthchecks:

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

Precedence follows compose: `environment` over `env_file`, a later `env_file` over an earlier one. Names must be shell identifiers, since the guest's `sh` exports them. Pontoon adds `PONTOON_PROJECT_DIR`, `/<project>` (a global project's instance), the guest directory mounts without a `target` go under, to every service; setting it in `environment` or an `env_file` is an error.

Values in `pontoon.yml` interpolate `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:?error}`, `${VAR?error}`, `${VAR:+replacement}` and `${VAR+replacement}`, from the shell environment and then a `.env` file beside `pontoon.yml`. `.env` only feeds interpolation; it does not reach VMs on its own. A variable with no value becomes an empty string with a warning. `$$` is a literal `$`, so a healthcheck that should expand a variable in the guest writes `$$VAR`, and a shell command substitution is `$$(...)`; any other `$` is an error.

Dotenv files (`.env` and `env_file`) take `KEY=VALUE` lines, an optional `export ` prefix, `#` comments (after whitespace on an unquoted value), literal single-quoted values, and double-quoted values with `\n`, `\t`, `\r`, `\\`, `\"` and `\$` escapes; quoted values may span lines. Unquoted and double-quoted values interpolate from earlier keys in the file and then the project's variables. A bare `KEY` passes that variable through.

`pontoon config` prints each service's resolved `environment`, `env_file` merged in, unmasked, as `docker compose config` does; treat its output as holding any secrets the environment holds.

The environment is not built into the initrd. Pontoon writes it at each launch to `.pontoon-env` in the VM's 9p share (`$XDG_RUNTIME_DIR/pontoon/<project>/<vm>/share/`, mode 0600), and the stdlib init sources it after mounting the share and deletes it. A changed value therefore takes effect on the VM's next `up`, `start` or `restart`, without `pontoon build`. Values never go on the kernel or QEMU command line, which every host user can read in `ps`. `up` does not recreate a running VM whose environment changed; it names the VMs and the `pontoon restart` that applies it. A project `init.sh` that replaces the stdlib init reads the same file to support `environment`.

### Secrets

A project names the secrets a service asks for; it cannot say where one comes from. The host's own `$XDG_CONFIG_HOME/pontoon/config.yml` (`~/.config/pontoon/config.yml`; the caller's under sudo) defines each secret's source, and a profile there grants secrets to whatever project runs under it:

```yaml
# pontoon.yml
services:
  proxy:
    layers: [base, proxy]
    secrets: [claude-token]       # delivered at /run/secrets/claude-token
```

```yaml
# ~/.config/pontoon/config.yml
version: 1
secrets:
  claude-subscription:
    keychain: {account: default, credential: claude-subscription}
  db-password:
    file: ~/.local/share/pontoon/secrets/db-password   # absolute, or under ~/
  api-key:
    environment: API_KEY          # read from pontoon's own environment at launch
profiles:
  personal:
    grants:
      claude-token:                    # the name a service lists; delivered at /run/secrets/claude-token
        secret: claude-subscription    # a key under top-level secrets
```

A [directory mapping](#global-projects)'s `profile` selects the profile; outside every mapping, `PONTOON_PROFILE` does. Nothing in a project (`pontoon.yml`, `.env`, `-f`) can. Without one, a VM that asks for a secret is refused before anything launches or stops, and so is one asking for a name the profile does not grant. A profile selection that does not hold (a profile `config.yml` does not define, or one conflicting with a mapping) fails every `up`, `start` and `restart`, whether or not a VM asks for a secret. Each grant is keyed by the name a service lists and names the host secret that fills it, so the same project gets a different token under `work` than under `personal`. Exporting `PONTOON_PROFILE` in a shell grants that profile's secrets to every unmapped project started from it. `config.yml`, when it exists, is read by every command that loads a project, and refused unless it is owned by the user or root and writable by no one else. It takes `version: 1`, `secrets`, `profiles`, `projects` and `directories`, as the [configuration design](docs/design/configuration/README.md) describes.

`keychain` looks the item up in the desktop keychain (Secret Service) with `secret-tool lookup`, matching every attribute given plus `application` `pontoon`. Pontoon always adds that attribute and no configuration can set it: `secret-tool store --label=... application pontoon account default credential claude-subscription`. A keychain lookup needs the login session's D-Bus, so it fails under sudo; launch VMs as the user. An `environment` source, like `PONTOON_PROFILE` itself, must be in pontoon's own environment, which sudo clears unless told to keep it.

A `pontoon.yml`'s `mounts` can expose any host directory to a VM, including `~/.config/pontoon` and the files `file` sources read. Pontoon does not refuse that yet, so run only projects you trust. A global project's are checked: none may hold `~/.config/pontoon`, a `file` secret's source or the kernel, nor be writable inside `~/.config/pontoon`. In every project, no mount source may lie inside, or resolve through, another writable mount source, where a guest could plant a link; nor may the kernel or a granted `file` secret, checked before every launch. A `file` secret is opened by its resolved path, without following a link.

`pontoon config` shows the selected `profile` and, under `secrets`, each name a service asks for with the secret and kind of source granted for it, or `null`; never a value or where it is kept.

Every `up`, `start` and `restart` reads each secret a launching VM asks for from its granted source before it stops or launches anything, so a source that cannot be read leaves running VMs running and stops the launch. A running VM keeps the copy it booted with; `pontoon restart` gives it the current one. Neither the value nor where it is kept is ever printed (errors name the secret in `config.yml` and its kind of source), and the value never goes on a command line. It is read into the VM's runtime directory, which must be on tmpfs, in pages locked against swap as they fill and excluded from core dumps, moved into the VM's 9p share at launch, and wiped and removed once that VM has booted. Secrets are delivered byte for byte, up to 65,535 bytes each. A pontoon killed before a VM boots leaves that VM's staged secrets, mode 0600, on tmpfs until its next launch or a reboot.

In the guest, the stdlib init moves each to `/run/secrets/<name>`, mode 0600 on a root-only `ramfs` that never swaps and disappears when the VM stops, before any service starts. A VM whose init leaves a secret in the share fails its launch; a project `init.sh` that replaces the stdlib init must copy them from `/mnt/share/.pontoon-secrets/` itself.

### Global projects

The host's `config.yml` can keep project definitions under `projects`, each the shape of a `pontoon.yml`, and map directories to them under `directories`. Every project command run in a mapped directory, or anywhere under it, uses that mapping; the directory needs no `pontoon.yml`:

```yaml
# ~/.config/pontoon/config.yml
version: 1
secrets:
  claude-subscription:
    keychain: {account: default, credential: claude-subscription}
profiles:
  personal:
    grants:
      claude-token: {secret: claude-subscription}
projects:
  analysis:
    inputs:
      data: {type: directory}       # a value from each mapping
      reports: {type: directory}
    services:
      shell:
        layers: [analysis]          # ~/.config/pontoon/layers/analysis
        secrets: [claude-token]
        mounts:
          - {source: {input: data}, read_only: true}       # /exports-2026/data
          - {source: {input: reports}, read_only: false}   # /exports-2026/reports
directories:
  ~/exports/2026:
    project: analysis
    instance: exports-2026          # the project name: runtime files, logs, bridges, CIDs
    profile: personal
    inputs:
      data: ~/exports/2026/data
      reports: ~/exports/2026/reports
```

- **Selection:** the mapping of the nearest mapped ancestor of the working directory applies, wherever under it pontoon runs; the mapped directory is the instance's workspace, the directory `vm_cp` copies from. Directories are compared with symbolic links resolved, and two keys naming one directory are an error, as are two mappings naming one instance. Moving a directory means changing its mapping.
- **Authority:** a `pontoon.yml` under a mapped directory is ignored, with a warning. `-f FILE` bypasses mappings: the file runs as an unmapped project, granted only what `PONTOON_PROFILE` selects. Under a mapping, `-p`, `PONTOON_PROJECT_NAME` and `PONTOON_PROFILE` may repeat the mapping's instance and profile but not name others. A conflicting `-p` or `PONTOON_PROJECT_NAME` fails every command; a conflicting `PONTOON_PROFILE` fails those that read grants (`up`, `start`, `restart`, `config`, and MCP tools that launch), while `ps`, `logs`, `stop` and `down` still work. A mapping without `profile` grants nothing.
- **Volumes:** a definition declares `volumes` as a `pontoon.yml` does; each instance keeps its own, under its own state directory.
- **Inputs:** a definition declares its `inputs`, each `{type: directory}`; each mapping gives every declared input an absolute directory (or one under `~/`), and no others. `mounts` refer to them as `source: {input: NAME}`, and one without a `target` lands at `/<instance>/NAME`. A `pontoon.yml` cannot declare inputs.
- **Paths:** relative paths in a definition (`layers/<name>`, `defaults.kernel`, `build.directory`, `env_file`, mount sources, a layer's `binary`) resolve from the directory holding `config.yml`. Without `build.directory`, images build to `$XDG_CACHE_HOME/pontoon/build/<definition>` (`~/.cache/pontoon/...`), named by the definition's key under `projects`, so its instances share them. 
- **Home:** a `directories` key, an input and a secret's `file` may start with `~/`. `~` is the home the password database gives the configuration's owner (the caller under sudo), never `$HOME`, which sudo can leave as root's. Nothing else is expanded there, `$VAR` included: a mapping grants a profile, and an unset variable would widen what it grants to. `~user`, and any path holding `.` or `..`, are refused.
- **Interpolation:** values in a definition interpolate from pontoon's own environment only. No `.env` is read: the workspace is the guest's to write. A definition's `exports` and `inputs` are read as written, `$` included: every project that attaches to an export reads it from `config.yml`, whatever its own environment holds.
- **Refused or not read:** a definition with `name` is refused (the mapping's `instance` names it); any `init.sh` beside `config.yml` is not read: global projects boot the stdlib init.

`pontoon config` shows the `mapping` (the `config.yml`, definition and mapped directory; `null` for a `pontoon.yml`), and `up`, `start`, `restart` and `ps` begin with a line naming them, such as `config: ~/.config/pontoon/config.yml → analysis (mapped from ~/exports/2026)`. A global project is selected through a mapped directory, not by name, with two exceptions: a shared project (below) is selected by `-p NAME` from anywhere, and outside every mapped directory, `pontoon -p INSTANCE ps` and `pontoon -p INSTANCE down` act on the instance a mapping in `config.yml` still names, when `config.yml` owns that instance's runtime directory, so a moved directory's instance can still be stopped.

A `directories` key may hold one `*` in its last component. Each directory it matches maps to its own instance, named by `instance` with `{name}` replaced by the matched part made a valid name, and its inputs may start with `{dir}`, the matched directory:

```yaml
directories:
  ~/src/widget-*:                    # every worktree beside the repository
    project: development
    instance: widget-{name}          # widget-feature-x for widget-feature-x
    profile: work
    inputs: {workspace: "{dir}"}
```

`*` matches at least one character and no hidden directory, and the match is made with symbolic links resolved, so a link to a directory elsewhere does not match. The nearest mapped ancestor still decides; where a pattern and a written-out directory map the same directory, the written-out one wins. Two patterns matching one directory, and a derived instance that another mapping or matching directory also takes, are errors when pontoon runs there.

### Shared projects and attachments

A global project with `exports` is a shared project: it runs as one instance named by its key, for no directory and with no profile, and is selected with `pontoon -p NAME` from anywhere. An export is of one of two types: `http-proxy`, an intercepting proxy run by the stdlib `http-proxy` layer, which pontoon builds from the source it carries, or `tcp`, any service on named TCP ports (see [TCP exports](#tcp-exports)). A consumer, global or a `pontoon.yml`, asks for an export under `attachments`, lists the attachment on each service that uses it, and takes its outputs into the environment:

```yaml
projects:
  shared-egress:
    networks:
      wan: {subnet: 10.214.11.0/24, egress: true}
    services:
      proxy:
        layers: [http-proxy]
        networks: {wan: {ipv4_address: 10.214.11.1, gateway: 10.214.11.254}}
    exports:
      http:
        service: proxy
        type: http-proxy
        port: 3128                             # the default
        network: {subnet: 10.254.0.0/24}       # the default; isolation and access take only their defaults
        credentials:
          api-token:                           # sentinel replaced only on requests here
            host: api.anthropic.com            # port 443 by default
            header: Authorization
            scheme: Bearer
  development:
    attachments:
      outbound: {project: shared-egress, export: http, start: if-needed}
    services:
      shell:
        layers: [development]
        attachments: [outbound]
        environment:
          HTTPS_PROXY: {attachment: outbound, output: url}
          SSL_CERT_FILE: {attachment: outbound, output: ca_bundle_path}
          API_TOKEN: {attachment: outbound, output: sentinel, binding: api-token}
profiles:
  work:
    attachments:
      shared-egress.http:
        bindings: {api-token: work-api}        # the export's credential → a key under secrets
        access_log: {bodies: true, max_age_days: 365} # what the proxy logs of these consumers' requests
```

- **Attaching:** each `up`, `start` and `restart` of a consumer VM starts the shared project's export service if it is not running, or waits for one another `pontoon` is still starting to boot and pass its healthcheck, then gives the VM its own port on the export's segment: an address, a MAC, and a sentinel for each credential its profile binds, generated for that launch. A shared project that is neither running nor built refuses the launch before `restart` stops anything; `pontoon -p NAME build` builds it. The profile that selects the consumer must grant the export; each of the export's credentials it binds to a secret is one the consumer may use. The secret is read then, staged in locked memory, and moved into the proxy VM's RAM, never the consumer's. The VM gets the segment as an interface after its networks, with no gateway.
- **Isolation:** the segment's switch passes a consumer's frames only from its own MAC and address, and only ARP for the proxy and IPv4 TCP to the proxy's port (a `tcp` export's: its endpoints' ports); the proxy's reach a consumer only as ARP or TCP segments with ACK set from those ports, so the proxy opens no connection to a consumer. Consumers never share a segment, and none reaches anything but the export's ports, over IPv6 or otherwise. The proxy identifies a consumer by its address.
- **Credentials, not destinations:** the proxy forwards every request as sent. It replaces a sentinel with its secret only on a request from the attachment the sentinel was generated for, to the destination and in the header its credential is bound to, inside TLS the proxy terminated; the sentinel anywhere else in a request's headers or URL (another host or port, another header, the path, plain HTTP) would carry the secret where it is not bound, so that request is refused and logged. Bodies are not scanned. Where the proxy, and so its consumers, can connect is decided by the shared project's networks: an `egress` network reaches the internet, an internal one only its own VMs. The proxy VM itself is reachable through the proxy (a request for its own address or `127.0.0.1`), except the proxy's flow protocol, which the proxy refuses to reach, in a request it forwards or a tunnel it passes unread; reachability rules are a separate topic.
- **Which tunnels are read:** the proxy decrypts every HTTPS tunnel unless the attachment names the hosts to read, as `intercept: [api.example.com, '*.blob.core.windows.net']` (a host or `*.suffix` each); a tunnel to any other host is then relayed as TCP, unread, and logged as `proxy passed tunnel` with the bytes each way. A client keeps its own TLS end to end there, so its pinned certificates, WebSockets and the like work as without a proxy. `intercept` must cover every credential the attachment is granted, or the attachment is refused, and an attachment that holds a sentinel gets no unread tunnel at all: the proxy refuses it (403, logged), since a sentinel sent inside one could leave. An attachment whose bodies are [logged](#access-log) cannot set `intercept`: the launch is refused, and the proxy reads every tunnel of such an attachment whatever its registration lists.
- **Outputs:** `url` is the proxy, `address` and `port` its parts, `ca_bundle_path` the guest path of the proxy CA's certificate, `sentinel` the value for `binding`. `pontoon config` shows where each comes from, never a value, and what the profile grants.
- **CA:** the proxy creates its CA on first start in `$XDG_STATE_HOME/pontoon/<shared project>/exports/<export>/ca/`, mounted into the proxy VM alone. A consumer gets the certificate only. `down --purge` of the shared project discards the CA.
- <a id="access-log"></a>**Access log:** `access_log` makes the proxy log a consumer's requests and responses to files on the host, which outlive the proxy, its VM and a reboot. It is set on the export, for every consumer, or on a profile's grant, which replaces the export's for the consumers that profile selects (`access_log: false` there logs nothing); a consumer's own files have no say in it. `{bodies, body_limit, max_age_days, max_size}`, each optional: without `bodies: true` only each request's method, URL, headers, status and sizes are logged; `body_limit` (bytes, or with `k`, `m`, `g`) logs that much of each body; `max_age_days` is the max age of a day's log, removed once it is older, and `max_size` (bytes, or with `k`, `m`, `g`) the max size of the consumer's log, the oldest days removed until it fits, both checked hourly, the current day never removed. The files are in `$XDG_STATE_HOME/pontoon/<shared project>/logs/access-<export>/`, owner-only, the one folder of the host that export's proxy VM sees. It is flat, each name starting with the attachment, `<instance>.<service>.<attachment>`, and a UTC day: `<attachment>.<YYYY-MM-DD>.jsonl` holds one JSON event a line (`request`, `response`, `body`, `failed`, `denied`, `tunnel`), those of one request sharing its `flow`; each body logged is a file of its bytes as they passed in `<attachment>.<YYYY-MM-DD>.bodies/`, made with the day's first body, and the `body` event's `file` is its path from the folder; `<attachment>.policy.json` is the policy applied. A logged consumer's request that cannot be logged (the directory full or unwritable, under 64 MiB free) is refused with 503 `access log unavailable`; a body's file cut short by a write error says so in its `body` event. A header in which the proxy put a credential is logged as its binding's name; everything else a consumer sends, its own tokens and cookies included, is logged as sent, so treat the directory as secret. `down --purge` of the shared project keeps an access log that holds something; remove it by hand.
- **Revocation:** `stop` and `down` of a consumer revoke its attachments; the shared project keeps serving the rest. `stop` or `down` of an export's service while consumers are attached, running or still launching, is refused unless `--force`, which cuts them off; a consumer's next `up` starts the shared project again and gives its running VM its attachment back. A restarted proxy is given every live attachment back before its launch completes, and refuses every request until then.
- **Logs:** each proxy event names the attachment (`<instance>.<service>.<attachment>`) and consumer instance; see [examples/shared-egress](examples/shared-egress/README.md). Body capture (`PROXY_CAPTURE_BODIES`) is the shared proxy's setting: every consumer's bodies land in the shared project's log, kept after `down` unless `--purge`.
- **Flows:** `PROXY_FLOWS_LISTEN` on the export's service, a port on the proxy VM's loopback, serves the proxy's flow protocol: every consumer's requests as they happen, with their headers and, under `PROXY_CAPTURE_BODIES`, their bodies. Publish the port with [`ports`](#services); `pontoon flows`, the `proxy_flows` and `proxy_flow` MCP tools and the web UI (`crates/pontoon-proxy-ui`) are clients of it, and `crates/pontoon-proxy/proto` holds the messages and a client for any other. `just proxy-ui` serves the web UI on the host (it needs `cargo-leptos` and the `wasm32-unknown-unknown` target); [examples/shared-egress](examples/shared-egress/README.md#read-requests-as-they-happen) shows how to point it at a proxy. The flows are held in the proxy VM's memory (`PROXY_FLOWS_MEMORY_MB`, 16 by default; the oldest go first) and written nowhere. A header carrying a credential the proxy put in is shown as the binding's name, never its value. A flow holds the first 16 KiB of its path and of each header value, and 64 KiB of each message's headers; what it leaves out it says, and the request itself is forwarded whole. See [examples/shared-egress](examples/shared-egress/README.md#read-requests-as-they-happen).

#### TCP exports

A `tcp` export shares a service as it is: a build cache, a package registry mirror, a database. It names each port consumers may reach under `endpoints`, with the scheme and path of its URL; pontoon gives the service its address on the export's segment and nothing else, and the service learns nothing of its consumers. Every consumer attached reaches the same service, so what one writes the others read:

```yaml
projects:
  ci-caches:
    networks:
      wan: {subnet: 10.214.12.0/24, egress: true}
    volumes:
      bazel: {disk: 50g}
      npm: {disk: 20g}
    services:
      cache:
        layers: [bazel-remote, npm-cache]
        networks: {wan: {ipv4_address: 10.214.12.2, gateway: 10.214.12.254}}
        volumes: [bazel:/var/lib/bazel-remote, npm:/var/cache/npm-cache]
        kernel_args: {svc.start: "bazel-remote,npm-cache"}
        healthcheck: {test: [CMD, nc, -z, 127.0.0.1, '9092']}
    exports:
      ci:
        service: cache
        type: tcp
        network: {subnet: 10.254.1.0/24}       # the default is 10.254.0.0/24, as for any export
        endpoints:
          bazel: {port: 9092, scheme: grpc}    # scheme http, path empty, unless named
          npm: {port: 4873, path: /}
          node: {port: 4874}
  runner:
    attachments:
      cache: {project: ci-caches, export: ci, start: if-needed}
    services:
      runner:
        attachments: [cache]
        environment:
          MOON_REMOTE_HOST: {attachment: cache, output: url, endpoint: bazel}
          npm_config_registry: {attachment: cache, output: url, endpoint: npm}
profiles:
  ci:
    attachments:
      ci-caches.ci: {}                         # granted, with no credentials to bind
```

- **Endpoints:** each has its own `port`; `url` and `port` outputs name one with `endpoint`, even when the export has one, so adding another later breaks no consumer. `address` is the service's address on the segment. A `tcp` export takes no `port` or `credentials`, and its attachments no `intercept`.
- **Readiness:** the export's service must have a `healthcheck`. A consumer's launch that starts the shared project, or finds it still starting, waits until it passes, so the consumer's first connection finds the service listening.
- **One service:** every endpoint is a port of the export's one service. Ports on other VMs of the project are other exports.
- **TCP alone:** consumers reach the endpoints over IPv4 TCP; UDP, and so QUIC, does not cross the segment.

### Networks

A network carries Ethernet frames between its VMs' QEMUs over Unix sockets in the project's runtime directory. It creates no host interface, needs no privilege, and leaves nothing behind after `pontoon down` or a reboot. The host has no address on it and cannot reach its VMs over IP; `pontoon exec`, `shell`, `console` and `cp` reach them over their own channels. Set `egress: true` to give the network's VMs the internet (see [Internet egress](#internet-egress)), and `host: true` to put the network on a host bridge instead (see [Host networks](#host-networks)).

A VM's interfaces are `eth0`, `eth1`, ... in the order of its `networks`. The stdlib init gives each its `ipv4_address`, installs a default route via the attachment's `gateway` (one attachment at most may set one), and adds static routes from a `net.route` kernel arg (`DEST=GW,DEST=GW`):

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

An `ipv4_address` and a `gateway` are plain IPv4 addresses, and a `subnet` is an `ADDRESS/PREFIX`. An address lies inside its network's `subnet`, when the network sets one, and on a network with `egress` or `allow` is not `.254`, which is the gateway's. Without a subnet the address is taken as a `/24`.

That is all pontoon configures in the guest's network stack. Forwarding, NAT and firewalling belong to the image: a router's own layer sets `net.ipv4.ip_forward` and installs its iptables rules, typically from a start script named in `svc.pre`, so the rules are in force before any service starts, with values such as the WAN interface taken from `environment`. [`examples/nat-office`](examples/nat-office/) is a worked router; [`examples/agent-sandbox`](examples/agent-sandbox/) puts an agent behind a gateway that allowlists its DNS and egress and logs its TLS traffic decrypted. An image that wants a firewall installs one, ufw or its own iptables or nft rules; the kernel `build-kernel` builds carries what they need: NAT, connection tracking (`/proc/net/nf_conntrack`, `-m conntrack`, `-m state`, nft `ct state`), the matches and targets ufw's default rules load for IPv4 and IPv6, and nft's `inet` family. [`examples/two-sites`](examples/two-sites/) filters statefully. A project `init.sh` that replaces the stdlib init can instead read its own `kernel_args` from `/proc/cmdline`.

Each VM interface is a Unix datagram socket its QEMU binds, mode 0600: `net<index>.sock` in the VM's runtime directory, or on an egress network `<vm>.sock` in the network's ports directory (`.net/<network>.ports` in the project's runtime directory), which holds nothing else. A network of one or two VMs without egress is wired directly: each QEMU sends its frames to the other's socket. Any other network has a switch: a `pontoon` process of its own (`pontoon __switch`, a few MB) that every VM on the network sends to, learning each MAC's port and forwarding to it, or flooding, as a bridge does; it takes frames only from the network's own VM sockets. The launch that first needs a switch starts it; `pontoon up` starts it again if it has stopped under running VMs, and replaces it when the network's VMs, its allowed destinations or anything else the switch was started with have changed, saying which. `pontoon stop`, `rm -s` and `down` stop the switch of a network none of whose VMs still runs, and a switch exits by itself once its socket is removed, as when logind removes the runtime directory. `pontoon ps` shows each network's wiring, its switch's pid and, on an egress network, its gateway's.

A network is a plain Layer 2 segment, as an unmanaged switch is: a VM on it can send frames from any MAC and answer ARP for any address, so it can impersonate or intercept another VM on the same network, and nothing breaks loops, so a guest that bridges two of its interfaces floods both networks. Isolation is between networks: a VM reaches another network only through a VM routing between them.

A switch sends to each VM from a socket of its own. A Unix datagram is charged to its sender until the VM reads it, which lets about 93 full-size frames be in flight, fewer when `net.unix.max_dgram_qlen` is lower. What does not fit waits in the switch, up to 8 MiB per VM, served fairly across connections, and goes out as the VM reads. Past that bound the switch drops from the VM's busiest connection, which TCP resends, so a DNS reply behind a download still arrives. A VM that takes nothing for a second has what waits for it, and what arrives, dropped until it reads again, so it holds up no other VM. Every drop is counted by cause in the switch's log. An egress network's gateway is not subject to those drops: it is held back instead (see [Internet egress](#internet-egress)). systemd hosts set `max_dgram_qlen` to 512; the kernel's own default, which busybox and OpenWrt hosts keep, is 10, enough to slow bulk transfers. `pontoon doctor` warns below 512; `sysctl -w net.unix.max_dgram_qlen=512` raises it.

`mtu` sets the largest IP packet a network carries, from 1280 to 65535; without it, 1500. Each VM's interface on the network takes it from its virtio device, so no init or image sets it, and an egress network's gateway sends and takes packets that large. The guest has no segmentation offload, so a larger MTU means fewer frames for the same data: through the gateway, a 1-vCPU guest sent and received two to three times as fast at 65520 as at 1500. Its connections out of the gateway are the host's own sockets, so the MTU stops at the gateway and never reaches the internet. On a network with an `mtu` above 1500 each of the switch's sockets asks for room for 16 frames, which the kernel caps at `net.core.wmem_max`. A link or host network takes no `mtu`.

A running VM keeps the wiring it was launched with. A VM added to a two-VM network, `host` set or cleared on a network, or VMs launched by a pontoon older than socket networks, leave running VMs wired otherwise than the configuration says; `up`, `start` and `restart` then refuse to launch a VM beside them and name the `pontoon restart` that relaunches them together.

Link networks connect exactly two VMs with a direct socket between their QEMUs (no bridge):

```yaml
networks:
  wire:
    link: true
```

The socket is one end of a Unix socketpair pontoon makes as it launches the two VMs, handed to each QEMU by descriptor. It has no path, so no other process can connect to it, and nothing listens on TCP. Because a running QEMU cannot be handed a new end, both VMs of a link launch together: `pontoon up`, `start` or `restart` of one end alone is refused, with the command that starts both. They may still sit in different `depends_on` tiers of the same launch. [`examples/two-sites`](examples/two-sites/) joins two routers with one.

#### Internet egress

A network with `egress: true` reaches public IPv4 addresses, NATed, as a Docker network does. It needs a `subnet`. It comes in two forms, with different trades:

- **Host egress** (`host: true` as well; see [Host networks](#host-networks)): a bridge with the kernel's NAT, so a VM's TCP runs end to end with the kernel's own flow control. It needs `CAP_NET_ADMIN`, gives the VMs no host resolver, and denies private space. Where you have root, use it; it is the one to run in production.
- **The switch's own gateway** (the default): needs no privilege, no other program and nothing configured on the host. A VM's TCP ends at the gateway, in user space, and is carried on from there by a socket of the host's; the budgets below apply.

Either way the VMs route through the subnet's `.254` address:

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

`.254` is the network's switch itself. It answers ARP for `.254` from the MAC `9a:55:9a:55:9a:55`, ends each VM's TCP connection there, and carries every connection, UDP flow and ping on through an ordinary socket of the user pontoon runs as. Nothing is configured on the host, and neither privilege, user namespaces nor another program is needed. `pontoon ps` shows the network as `switch pid=N gateway: built in`.

What a VM may reach is decided once for each new connection, UDP flow or ping:

- A destination in private, CGNAT, loopback, link-local, multicast or reserved space (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`), in the network of one of the host's own addresses, or in the network's own subnet is denied. The VM is answered with ICMP "communication administratively prohibited", so a connection to a denied address fails at once and does not time out. The host's addresses are reread every 10 seconds, and connections already open to an address the host has since taken are reset.
- DNS (TCP or UDP port 53) sent to `.254` is carried to the first nameserver in the host's `/etc/resolv.conf`, a local stub such as `127.0.0.53` included, so names resolve through the host's resolver. A change of that nameserver is followed within a second. Every other port of `.254` is refused, and `.254` answers ping.
- Every other IPv4 destination is connected as asked. IPv6 and other IP protocols are not carried.

So a VM reaches neither the host's loopback, nor its LAN, nor a service bound to one of its addresses, nor another project, and nothing outside reaches the network: no host port is forwarded into it. The carried connections are the host's own sockets, so an allowed destination is reached by whatever route the host takes to it: a public address the host routes into a VPN or split tunnel is reachable. Ping to the internet needs `net.ipv4.ping_group_range` to cover a group of the user (`pontoon doctor` warns when it does not).

A VM that reads more slowly than a server sends holds back its own downloads and nothing else. The switch sends a VM at most 1 MiB of TCP data and 16 KiB of datagrams ahead of what the VM has taken; the rest stays in the host's sockets, where the server sees a full window and slows down. Nothing is dropped to make room, and other VMs' connections are not delayed.

Each egress network has these budgets:

| Budget | Value |
|---|---|
| TCP connections, per VM | 1024, of which 256 may be opening |
| UDP flows, per VM | 1024, each closed after 30 seconds idle |
| New connections, UDP flows and pings, per VM | 1000 a second, 1024 at once |
| Buffer memory | 256 KiB each way per connection (1 MiB on a network whose `mtu` is over 1500), 16 KiB once half the budget is used; 64 MiB per VM and 128 MiB per network |
| Sockets, per network | 4096, or what the limit on open files leaves when that is lower (`pontoon doctor` warns) |

What exceeds a budget is refused or dropped and counted. The network's log has a line whenever the counts change: flows denied by policy, refused at `.254`, turned away over a budget, pings without a ping socket, and frames a VM had no room for. An idle switch holds about 2 MB of memory.

The switch reads frames from untrusted VMs, so once its sockets are open it confines itself, as far as the kernel offers. It sets `no_new_privs` first. With Landlock it reads only the directories of the host's resolver file, writes and executes nothing, binds no TCP port (Landlock ABI 4), signals no other process (ABI 6), and connects to no path-named Unix socket outside the network's ports directory (ABI 9), where the VMs' network sockets are and nothing else: not to a VM's monitor, agent or console socket. Before ABI 9 the kernel does not restrict such a connect. Then a seccomp filter ends the switch at any system call outside the list it makes (`crates/pontoon/src/switch/seccomp.rs`). `PONTOON_SECCOMP=off` in the environment of the `pontoon` that starts the switch leaves the filter out, and `PONTOON_SECCOMP=trap` logs each call outside the list in the network's log and makes it, which is how the list is checked after a change and is no confinement. `pontoon doctor` reports the Landlock ABI of the host and whether it has seccomp filters, and the network's log says what a running switch is held to.

Pontoon does not configure DNS in the guest: an image on an egress network names `.254` (or any resolver it can reach) in its own `/etc/resolv.conf`. A VM whose `gateway` is this `.254` gets `net.dns=<.254>` on its kernel cmdline, naming the resolver its network provides, and the stdlib `http-proxy` and `github-runner` layers use it unless their service's `PROXY_NAMESERVER` or `RUNNER_NAMESERVER` names another.

`egress` with `internal` or `link` is refused.

#### Allowed destinations

`allow` lists TCP destinations a network's VMs reach though egress would deny them, such as one port of a host on the LAN: `ADDRESS:PORT`, `ADDRESS/PREFIX:PORT` or `NAME:PORT`. A name is resolved by the host's resolver, so it may be one only the LAN's DNS knows: `network up` writes host rules for the addresses it resolves to then, and a launch gives the switch and the VMs the addresses it resolves to then. A VM on the network resolves the name to those addresses from its `/etc/hosts` (`net.hosts` on its kernel cmdline), with no resolver of the LAN's opened to it. A name that changes address is followed at the next `network up` and launch; one that does not resolve fails them. On a network with a switch, that launch replaces the switch to give it the new addresses, which ends the connections the network's running VMs have open through its gateway, and those VMs keep the name's old address in `/etc/hosts`, which the new switch no longer opens, until they are restarted. With `egress: true` they are reached besides the internet; without it, the network reaches them and nothing else. Either way the network needs a `subnet` with a `.254`, and works in both forms, host routing and the switch's gateway.

The exception belongs to the network, not to a VM: on a host network it is keyed on the bridge a frame arrives by, which no VM on another network can choose, whatever source address it sends. So give the VM that needs it a network of its own, beside the one it shares:

```yaml
networks:
  runners:
    subnet: 10.231.0.0/24
    host: true
    egress: true
  upstream:            # the cache alone
    subnet: 10.232.0.0/24
    host: true
    allow: ["hyper0.lan:9080"]
services:
  cache:
    networks:
      runners: {ipv4_address: 10.231.0.5, gateway: 10.231.0.254}
      upstream: {ipv4_address: 10.232.0.5}
```

A VM on such a network whose default route is elsewhere gets a route to each allowed destination through the network's `.254` (`net.route` on its kernel cmdline). Only TCP is carried, and never to the host itself: its own addresses stay shut, as with egress; reach a VM from the host with [`ports`](#services) instead. The VM holding the exception must not forward for the others (`net.ipv4.ip_forward` stays 0, the kernel's default, which the stdlib init leaves alone; Docker in the VM turns it on), or a VM on its other network could route through it. An entry that is not a TCP destination is refused, and so is `allow` with `internal` or `link`.

#### Host networks

A network with `host: true` is a Linux bridge on the host, `pb<hash>-<network>`, with a TAP per VM interface on it (see [Projects](#projects)). The host takes the subnet's `.254` address on the bridge and can reach the VMs, so a program on the host, wallhack for one, joins the network; `internal: true` gives the host no address on it. Creating bridges and TAPs needs `CAP_NET_ADMIN`. `sudo pontoon network up` creates them, owned by the invoking user, and `sudo pontoon network down` removes them; a `pontoon up`, `start` or `restart` run with `CAP_NET_ADMIN` (as root, or with a file capability on the installed binary, `setcap cap_net_admin+ep`) creates any that are missing itself. Without it, a launch whose TAPs are missing is refused with the command that creates them. Either also finishes a bridge or TAP that an interrupted run left down, off its bridge or without its address. The bridges and TAPs stay until `network down` or a reboot.

On a host network, `egress: true` is host routing instead of the switch's gateway: `network up` turns on `net.ipv4.ip_forward` and puts the rules in three chains of the project's own (see [Projects](#projects)), each jumped to from the top of filter `FORWARD`, filter `INPUT` or nat `POSTROUTING`. Traffic from the network's bridge with a source in its subnet is accepted out of the interfaces the host's default routes use, and masqueraded there; so is TCP to a destination its [`allow`](#allowed-destinations) lists, ahead of the drops, with or without `egress`. Everything else is dropped: private, CGNAT, loopback, link-local, multicast and reserved destinations, the networks of the host's own addresses, other bridges, connections to the host itself (including `.254`), and any connection into the network that is not a reply. The bridge and its TAPs have IPv6 off. The rules leave Docker's chains, `DOCKER-USER` included, untouched; a jump at the top of `FORWARD` runs before Docker's `DROP` policy. `network up` rebuilds the chains from the topology each time, and reads the default routes then: run it again after the host's uplink changes. It builds each chain under a second name (`-NEW` after it), jumps to that ahead of the one in force, then removes the old chain and gives the new one its name, so running VMs are never without the drops while it runs; one that was interrupted leaves whole rules in force, and the next `network up` or `network down` clears what it left. With no default route, as when a boot runs it before DHCP has given one, egress is blocked until it runs again; a host that runs it at boot needs its network-online to wait for the default route (with ifupdown, `auto` rather than `allow-hotplug`), and `pontoon doctor` says when the host has none. `network down` removes the chains and their jumps and leaves `ip_forward` on. The rules shut the host, so a host network provides no resolver and its VMs get no `net.dns`: an image names a public resolver itself, and the stdlib `http-proxy` and `github-runner` layers use `1.1.1.1` unless their service's `PROXY_NAMESERVER` or `RUNNER_NAMESERVER` names another. A private resolver, the host's or the LAN's, is denied with the rest of private space, as are the connections to any name that resolves into it.

`PONTOON_IPTABLES=false` keeps `network up`, `network down` and a launch that creates host networks from touching iptables and `ip_forward` at all, as Docker's `"iptables": false` does; bridges and TAPs are made as before, and egress host networks get no egress. It is a property of the host rather than the topology, so it is an environment variable; `sudo` drops it unless given on its command line: `sudo PONTOON_IPTABLES=false pontoon network up`. Host egress needs the `iptables` command (the nf_tables one where pontoon has only `CAP_NET_ADMIN` rather than root). Pontoon runs the first one in `/usr/sbin`, `/usr/bin`, `/sbin` or `/bin` that no group or other user can write, never one found through `PATH`, with an environment of only `PATH` and `LC_ALL=C`, and passes `CAP_NET_ADMIN` to that process alone.

### Packet capture

Set `capture` on a VM's network attachment and every frame that NIC sends or receives goes to a pcap, on every kind of network. QEMU dumps the frames down a pipe to a capture process pontoon runs beside it, as the same user, so neither capturing nor reading needs root. The process restamps each frame with the host's clock as it arrives, so a pcap lines up with logs and with other VMs' captures; QEMU's own stamps are its virtual clock, which stops while the host sleeps. A slow disk does not hold the VM up: up to 64 MiB of frames per interface wait in memory, and past that frames are left out of the pcap and the VM's log says how many.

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
| `packages` | Packages to install, by the base distribution's names: `apk` on Alpine, `apt-get` on Debian |
| `configs` | Files to copy from the layer directory into the image |
| `alpine` | The Alpine release the layer builds on, for a layer that installs one era's software (an old OpenSSH from Alpine 3.1); every VM naming the layer builds on it |
| `debian` | The Debian release the layer builds on, as `alpine` names an Alpine one; a layer names one base or none. apt's lists are not in the image, so a `run` command that installs more runs `apt-get update` first |
| `run` | Commands to execute during the Docker build |
| `sources` | Files in the layer directory that its `run` commands read at `/layer`, such as a program's source and lock files, which the image does not get. Each of the layer's `run` commands mounts them there, writable, with changes discarded, so a build can compile a program and remove its toolchain in one step |
| `start` | Shell script run at VM boot: as a background service when the layer is named in the `svc.start` kernel arg, and to completion, before services start, when it is named in `svc.pre` |
| `binary` | Host binary to inject (`path/to/bin -> /dest/in/vm`). A relative path is taken from the directory holding `pontoon.yml`. `${VAR}` in the path takes the shell's value, else the one under `build.env` in `pontoon.yml`; an unset variable is an error. |
| `runtime_memory` | Memory the layer's service takes once started, beyond the image's files (`50m`): data it writes, shared memory, process heap. The guest root is RAM, so `pontoon doctor` subtracts it from the VM's free memory when the layer is named in `svc.start` or `svc.pre`. |

Layers are resolved in order: local `layers/` directory first, then the stdlib layers shipped with pontoon. Later layers override earlier ones for the same destination path.

### Stdlib Layers

Pontoon ships these layers. Several are weak on purpose, as targets in a lab: they listen on every address with default credentials or none, as listed. Don't use them where that matters.

| Layer | Contents |
|---|---|
| `base` | iproute2, iptables, iperf3, socat, tcpdump |
| `ssh` | OpenSSH server; root's password is `password` |
| `ssh-hardened` | SSH with restricted config |
| `redis` | Redis server, on every address with protected mode off |
| `memcached` | Memcached, as root on every address |
| `postgres` | PostgreSQL; set `POSTGRES_PASSWORD` (required unless `POSTGRES_HOST_AUTH_METHOD` is `trust`), `POSTGRES_USER` (default `postgres`), `POSTGRES_DB` (default the user) and `POSTGRES_HOST_AUTH_METHOD` (default `scram-sha-256`) in `environment`, as for the official image |
| `mariadb` | MariaDB |
| `prometheus` | Prometheus monitoring |
| `samba` | Samba file server, with user `admin`, password `admin123` |
| `tinyproxy` | Tinyproxy HTTP proxy |
| `caddy` | Caddy, as a TLS edge and reverse proxy in front of the project's VMs. It runs the Caddyfile named by `CADDY_CONFIG` (default a placeholder at `/etc/caddy/Caddyfile`), so a project mounts a directory holding its Caddyfile, and any certificates, and points `CADDY_CONFIG` there; the rest of the service's `environment` reaches caddy, for `{$VAR}` in the Caddyfile. Its data directory is `/var/lib/caddy`, in RAM, so it starts empty each boot |
| `http-proxy` | pontoon's intercepting proxy, for an `http-proxy` export; built from source pontoon carries. It resolves through `PROXY_NAMESERVER`, else its kernel cmdline's `net.dns` (an egress network's `.254`, which forwards to the host's resolver), else `1.1.1.1`, as on a host network, and captures bodies with `PROXY_CAPTURE_BODIES` (a byte limit per body, or `-1` for all; unset is off), both set in the service's `environment` |
| `vsftpd` | FTP server, anonymous login allowed, with a sample `/ftp/salaries.txt` |
| `dante` | SOCKS proxy |
| `github-runner` | An ephemeral GitHub Actions runner on Debian (the runner is glibc-only): one job per boot, from a just-in-time config the host mints and passes as `GH_RUNNER_JIT` in the service's `environment`; the runner runs as `pontoon` without the config in its environment, and its exit resets the VM, ending its QEMU, for the host to `down` and start the next. Without the config the VM stays up for debugging. It resolves through `RUNNER_NAMESERVER`, else its kernel cmdline's `net.dns` (an egress network's `.254`), else `1.1.1.1`, as on a host network, and says which on the console; status lines go to the console log. The runner version is pinned, with its SHA-256, and updates itself when GitHub asks. As on a hosted runner, the tool cache is `/opt/hostedtoolcache` (`RUNNER_TOOL_CACHE`, `AGENT_TOOLSDIRECTORY`), in the image and writable by jobs, and holds Temurin 21 (`JAVA_HOME_21_X64`), so `actions/setup-java` with `java-version: 21` resolves it there instead of downloading it; `pontoon build --refresh` installs the current one. The JDK adds about 350 MB to the image, which `root: disk` keeps out of the VM's memory (see [Disk root](#disk-root)), and the layer sets aside 1 GB of `runtime_memory` for the runner and its jobs. Other job tooling belongs in a layer of the project's own. A job's checkout and build are in the runner's `_work`, under `/opt/actions-runner` on the VM's root, so it is `root: disk` that gives jobs a hosted runner's disk, on its [`scratch`](#services) disk; a `scratch` disk at `/home/pontoon` under a RAM root holds only what jobs write to the `pontoon` user's home. With `RUNNER_CACHE_URL` (an `actions-cache` server's URL), jobs' caches go there instead of GitHub's: the layer patches the runner's worker at boot so that the job message no longer overrides `ACTIONS_RESULTS_URL`, and says on the console whether the patch held; a runner self-update brings an unpatched worker, whose jobs use GitHub's cache again. See `examples/github-runner` |
| `actions-cache` | A GitHub Actions cache server for `github-runner` VMs (falcondev-oss's github-actions-cache-server, pinned by image layer digest; linux/amd64): `actions/cache`, setup-* `cache:` and BuildKit `type=gha` save and restore on this VM, scoped per repository and branch as at GitHub. It listens on `:3000`; `API_BASE_URL` defaults to `http://<the VM's first address>:3000`. The cache is `ACTIONS_CACHE_DIR` (`/var/lib/actions-cache`): mount a volume there. On a 9p volume set `CACHE_MAX_SIZE_BYTES`, since the server's default limit measures the host's filesystem. It checks each job's token with GitHub and forwards the results requests that are not the cache's (artifacts) to GitHub, so it needs egress, and runners pointed at it need it up. It resolves through `CACHE_NAMESERVER`, else `net.dns`, else `1.1.1.1` |
| `bazel-remote` | A shared build cache on Bazel's remote cache protocol, gRPC on `:9092` and HTTP on `:8080`, for moon (`MOON_REMOTE_HOST=grpc://<address>:9092`), Bazel and other REAPI clients; every VM that reaches it reads and writes, with no credentials. The cache is `BAZEL_REMOTE_DIR` (`/var/lib/bazel-remote`), `BAZEL_REMOTE_MAX_SIZE` GiB (10), stored `uncompressed` (moon's default) unless `BAZEL_REMOTE_STORAGE_MODE` says `zstd`; mount a volume there. bazel-remote's other `BAZEL_REMOTE_*` settings pass through |
| `npm-cache` | A pull-through cache of the npm registry on `:4873` (`http://<address>:4873/` as `npm_config_registry` for npm, `pnpm_config_registry` for pnpm 11 and later, which ignores `npm_config_*`, and `YARN_NPM_REGISTRY_SERVER` for yarn 2+) and of nodejs.org's releases on `:4874` (proto's node `dist-url`, `NVM_NODEJS_ORG_MIRROR`), on nginx: a tarball or Node.js build crosses the internet once and is served from the cache after, filled as clients ask. Tarballs and a Node.js release's files are kept for good, nodejs.org's index files, directory listings and `latest*` aliases for 10 minutes, metadata for 5 minutes and then checked with the registry by ETag before it is served again (stale only while the registry is down), and gzipped to clients that ask; a request carrying `Authorization` goes to the registry and its response is not kept, so a private package is never served to a client without the credentials; tarball URLs in metadata point back at the cache (at `NPM_CACHE_URL`, for one behind a gateway that terminates TLS), and each response says `X-Cache-Status`. The cache is `NPM_CACHE_DIR` (`/var/cache/npm-cache`), capped at `NPM_CACHE_MAX_SIZE` (`20g`, a whole number of `m` or `g`), a quarter of it for the Node.js releases and the rest for the registry; mount a disk volume there, or it lives in RAM. Needs egress |
| `python`, `nodejs`, `php`, `ruby`, `java`, `go`, `dotnet` | Language runtimes from the VM's Alpine release: Python 3 with pip, Node.js with npm, PHP 8.4, Ruby, a headless OpenJDK 21 JRE, the Go toolchain, and the .NET 10 runtime (`dotnet` pins Alpine 3.23, the first to package it) |

## CLI Reference

Commands follow `docker compose` conventions where applicable. Global options: `-f FILE` (`--file`, `--compose`) selects the `pontoon.yml`, `-p NAME` (`--project-name`) the project name.

`pontoon` with no command, or `pontoonx [VM]`, launches the project's VMs that are not running (with a VM named, just that one and what it depends on), then opens a terminal in that VM, else the project's default one: `pontoon up [VM] && pontoon shell [VM]`. It needs a terminal to run on. With no command and no project found, it fails, asking for a command.

### Lifecycle

| Command | Description |
|---|---|
| `pontoon up [vm ...]` | Start all or specific VMs, with the VMs they `depends_on`. Reports, but never stops, running VMs whose initrd, kernel or environment changed. |
| `pontoon down [--purge] [--force] [vm ...]` | Stop all or specific VMs, revoke their attachments, and remove their runtime files. `--purge` also removes their logs and captures, and, without VM names, the project's [volumes](#volumes). Naming VMs leaves the rest of the project's runtime files in place. Without names it also stops former VMs, those of services the topology no longer has; one can also be named. An export's service with consumers attached is stopped only with `--force`. |
| `pontoon restart [vm ...]` | Restart all or specific VMs, in `depends_on` order like `up`. |
| `pontoon stop [--force] [vm ...]` | Stop VMs, keeping their runtime directories (`ps` shows them exited), and revoke their attachments. An export's service with consumers attached is stopped only with `--force`. |
| `pontoon start [vm ...]` | Start VMs that are not running, stopped or never created, without the VMs they `depends_on`. |
| `pontoon kill [-s\|--signal SIGNAL] [vm ...]` | Send a signal to VMs (default: SIGKILL). |
| `pontoon rm [-s\|--stop] [vm ...]` | Remove stopped VMs' runtime directories, keeping logs and captures. A named VM that is running is refused unless `-s` stops it first. With no names, running VMs are left alone, and `rm -s` stops and removes every VM. |

### Build

| Command | Description |
|---|---|
| `pontoon build [--refresh] [vm ...]` | Build per-VM initrds from layer definitions, for all or specific VMs. One pontoon builds in a project's build directory at a time, under a lock on its `build.lock`; another, an `up` included, says so and waits. Each base image (`alpine:<release>`, `debian:<release>-slim`) is pinned to the digest it resolved to, with the time, in the build directory's `bases.lock.json`; the Dockerfile starts from that digest, and its package step upgrades the base's packages from fresh indexes before installing the layers', so a build reuses both from Docker's cache and changes only when a layer does. `--refresh` resolves the named VMs' bases again and stamps the package step with the new time, which reruns it: current base image, current packages, security updates included. `up` never refreshes. A base that cannot be resolved builds unpinned with a warning; a refresh that cannot resolve one fails. Each initrd's `image-<vm>.json` beside it records its base, digest, refresh time and a digest of its installed-package database, so a refresh reports whether a VM's packages changed; `pontoon ps` shows a running VM's `image=` age and `pontoon doctor` each built VM's base and age, both flagged past 14 days. |
| `pontoon build-kernel [--no-cache]` | Build the guest kernel, with its config beside it as `<name>.config`, to `defaults.kernel`, or, for a project that names none, to the kernel every such project shares: `$XDG_CACHE_HOME/pontoon/kernel/<key>/vmlinuz` (`~/.cache/...`), where `<key>` digests the build definition pontoon carries, so a pontoon whose kernel definition changed builds and boots its own rather than an earlier one's. Kept, not rebuilt, while that file exists; `--no-cache` rebuilds it, and the old kernel stays until the new one is built. Building the shared kernel removes those of other definitions but the most recently built one. |

### Inspection

| Command | Description |
|---|---|
| `pontoon ps [vm ...]` | Show VM status (running, exited, not created, orphaned) and other projects with running VMs. Without names it also lists former VMs: those still running for services the topology no longer has. |
| `pontoon logs [vm ...] [--lines N]` | Print one VM's console log, or stream several interleaved (all VMs and the MCP audit log if none specified). Control characters are shown as `\xNN`. |
| `pontoon config` | Dump parsed configuration as JSON. |
| `pontoon doctor` | Check prerequisites, build state, and memory sizing. |
| `pontoon version` | Print pontoon version. |

### Interaction

| Command | Description |
|---|---|
| `pontoon flows [--follow] [--json] [FLOW [request\|response]]` | The requests through the project's proxy, read from its [flow protocol](#shared-projects-and-attachments): every flow held, oldest first; with `--follow`, those and then each as it ends; with a flow's number, that flow and its headers; with `request` or `response` after it, that body as sent. `--json` prints JSON. To a terminal, control characters are shown as `\xNN`. |
| `pontoon exec [-u USER] [--timeout N] VM COMMAND [ARG ...]` | Run a command inside a VM through its exec agent, as the `pontoon` user unless `-u` names another (`-u root` for root), with a default timeout of 30s. Options go before `VM`; everything after it is the command. Several words reach the guest as separate arguments; a single word is run as a shell command line, so `pontoon exec web 'ls \| wc -l'` pipes. Exits with the command's exit status, 128+N if signal N ended it, or 255 if the agent could not be reached, the command did not start, or it outlived its timeout; with 0 once nothing reads its output any more, as under `| head`. Output to a terminal shows control characters as `\xNN`. |
| `pontoon shell [-u USER] [-w DIR] [VM] [-- COMMAND [ARG ...]]` | Open a terminal of your own in a VM (with no VM: the one named `default`, else the only VM), running a login shell, or `COMMAND`. It runs as the service's [`console`](#services) user in its `workdir` unless `-u` or `-w` says otherwise: root, in its home, when the service sets none. pontoon exits with the shell's status (128+N for signal N), or 255 if it could not open the terminal. Refused when the VM is not started or stdin is not a terminal. |
| `pontoon console [VM]` | Attach to a VM's one serial console (with no VM: the one named `default`, else the only VM); Ctrl-] detaches. Refused when the VM is not started. |
| `pontoon cp SRC DEST` | Copy a file between the host and a VM through its 9p share; one side is `VM:PATH`. Copies into a directory keep the file's name. Runs as root in the guest; links the guest leaves in the share are refused, not followed. |

`pontoon shell VM` opens a terminal in a VM, as `docker exec -it` does. Each run gets a pseudo-terminal of its own in the guest, through the agent, with the host terminal's size, which it follows. A VM carries up to 8 at once, and `exec`, `cp` and healthchecks go on working meanwhile. Everything typed goes to the guest, Ctrl-] included: there is no detach key. A shell ends when you leave it, or when pontoon or its terminal goes away, which hangs up what runs in it; nothing persists yet. For work that must outlive the terminal, use the console's tmux session and [`boot`](#services) windows, which `pontoon console` reaches. The session stays on the terminal's main screen, so its scrollback and a host tmux's copy mode keep working, and the modes the guest set are reset when it ends. The guest's output is filtered as the console's is. `TERM` is the host's when it is a plain name, else `xterm-256color`. `pontoon exec` remains the way to run a command without a terminal. A VM started by a pontoon without terminal ports needs a restart first, and an image built by one needs a rebuild.

`pontoon console VM` attaches to a VM's serial console, as `docker attach` does; Ctrl-] detaches. A VM has one console, shared by everyone attached to it, and it is the rescue path: it works without the agent, under any init. Run inside tmux, it leaves that tmux alone: its prefix keeps working, so a tmux in the guest needs a prefix of its own (`set -g prefix C-a`, as for any nested tmux). The session runs on the terminal's alternate screen: detaching resets the modes the guest set, such as mouse tracking, and brings back the screen from before. Attaching sends the guest no keystroke; it makes a tmux on the console redraw, and a shell shows its prompt on the first key. The guest's output passes escapes for line editing and colour but drops OSC, DCS, SOS, PM and APC strings, which could set the terminal's title or clipboard. Input from a pipe is sent as it is, and pontoon exits once the guest has been quiet for a second after it ends. `console.sock` itself is a plain Unix socket any client can connect to.

Everything the console prints is also in the VM's `console.log`, which `pontoon logs` reads. A helper process per VM (`pontoon __console-log`) writes it from a pipe whose write end only QEMU holds, and moves it to `console.log.1` each time it reaches 16 MiB, replacing what is there (the previous boot's log, or this boot's earlier output); the new log's first line is a `[pontoon: ...]` note of the move, and `pontoon logs VM` (one VM) and `vm_logs` continue into `console.log.1` when the new log holds fewer lines than asked for. A guest that prints without end therefore holds at most 32 MiB of disk. If the helper exits, the console goes on working and its output is not logged; before boot, that leaves `up` without the boot line it waits for, so the launch fails at the boot timeout.

### Network

| Command | Description |
|---|---|
| `sudo pontoon network up` | Create the bridges, TAPs and egress rules of the project's `host: true` networks. |
| `sudo pontoon network down` | Remove them. |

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
| `proxy_flows` | The most recent requests through the project's proxy, oldest first, as JSON, optionally one consumer's; needs the proxy's [flow protocol](#shared-projects-and-attachments) served (`PROXY_FLOWS_LISTEN`, published with `ports`). |
| `proxy_flow` | One of those requests by id: its headers, and with `body` one of its bodies, which the proxy holds while `PROXY_CAPTURE_BODIES` is set. |

All VM-targeting tools accept a VM name or IPv4 address. Each call and its result are appended to `mcp-audit.log` in the project's state directory, one line each, which `pontoon logs` follows alongside the VMs. At 16 MiB the log moves to `mcp-audit.log.1`, replacing what is there, so the two hold at most 32 MiB and the newest entry.

An MCP client has root in every guest: it chooses the user `vm_exec` runs as, and `vm_cp` writes as root. pontoon does not restrict what it runs inside a VM.

## Architecture

Each VM runs as a QEMU `microvm` process with KVM acceleration. No legacy timers or interrupt controller; ACPI tables describe the IOAPICs and a PCIe host bridge, and every virtio device sits on its bus with MSI-X interrupts. A custom `defaults.kernel` needs `CONFIG_ACPI`, `CONFIG_PCI`, `CONFIG_PCI_MSI`, `CONFIG_PCI_MMCONFIG` and `CONFIG_VIRTIO_PCI`, as Firecracker's guest kernels have, and finds no devices without them; it may be a bzImage or an uncompressed ELF `vmlinux` (PVH boot). One whose `<name>.config` beside it lacks any of these is refused before anything is stopped or started; `pontoon build-kernel --no-cache` rebuilds it. Initrds are padded to whole 4 KiB pages: QEMU loads a PVH kernel's initrd to end in the page that holds the ACPI tables, and an unpadded one could overwrite them. Boot time is under 1 second for most VMs. `pontoon-agent net` has each interface poll briefly for more frames before taking the next interrupt (`napi_defer_hard_irqs` 2, `gro_flush_timeout` 10 µs), which lifts a 1-vCPU VM's receive rate at MTU 1500 by a third without adding latency.

The rootfs is packed as a gzip-compressed cpio archive (initramfs). The kernel decompresses it into a tmpfs root at boot, capped per VM at what its `memory` leaves once the kernel (~22 MB) and 15 MB of headroom are set aside (layers' `runtime_memory` counts data their services write, which is on the root), but never below the unpacked image plus a quarter and 8 MB: a full root fails writes with ENOSPC before the guest runs out of memory, and `df /` reports the cap. `pontoon doctor` shows it. A custom `defaults.kernel` older than 6.18, which cannot take the cap (`initramfs_options`), or whose version pontoon cannot read from its header, gets an uncapped `ramfs` root, as every VM did before. Bulk data belongs on a [`scratch`](#services) disk. An init script runs as PID 1, has `pontoon-agent net` configure networking from kernel command line parameters over rtnetlink, exports the service environment from the 9p share, and starts the services named in `svc.start`. Pontoon carries a stdlib init in its binary (source: `crates/pontoon/assets/profiles/stdlib/init.sh`); a project overrides it with `vm/init.sh` or `init.sh` next to its `pontoon.yml`. A project init must start `/sbin/pontoon-agent` for `exec`, `cp` and healthchecks to reach the VM, and runs `/sbin/pontoon-agent net` for its network, as no Debian image has `ip`. The stdlib init is portable POSIX sh and calls no `busybox`, `ip` or `poweroff`; on a boot failure it prints `PONTOON_BOOT_FAILED_V1` and resets through `/proc/sysrq-trigger`.

### Disk root

A service with `root: disk` keeps its image off the VM's memory, for images too big to hold there, such as `github-runner`'s with its JDK. `pontoon build` writes the image as an uncompressed, read-only EROFS file, `root-<vm>.erofs` in the build directory, with `mkfs.erofs` from Debian's `erofs-utils` in a Docker build, so the host needs nothing more than for any build. Every VM of the service opens that one file read-only as a virtio disk, so the host's page cache holds one copy of what they read, and each guest reads in only the files it uses, into page cache it can reclaim. Each image is stored once, in `erofs/` in the build directory under the SHA-256 of the rootfs it was made from, and `root-<vm>.erofs` is a hard link to it: services whose builds come out identical, such as several runners with the same layers, share one file on disk and in the page cache, and an unchanged rootfs is not made into an image again. A rebuild links the new image into place, and removes images no service links to any more; running VMs keep reading the one they started with until they stop.

The VM boots a small initramfs holding the guest agent alone, as `/init`. It finds the image's disk (serial `pontoon-root`) and the scratch disk (`pontoon-scratch`), mounts the image as the lower layer of an overlay whose upper layer is `.pontoon-root` on the scratch disk, binds the scratch disk's `data` directory at `scratch.target` (a symbolic link in the image on the way there is followed inside the image, as the running VM follows it), moves the overlay over `/` and runs the image's own `/init`, the stdlib init or the project's. Everything the VM writes, anywhere, goes to the scratch disk, which pontoon formats empty at every launch, so nothing outlives the VM. A change to a file of the image copies the whole file up first: `chown -R` over a large tree writes all of it to the scratch disk. The kernel command line carries `root.scratch=TARGET` instead of `mount.scratch`, so an init does not mount the disk again; `df /` reports the scratch disk. A failure prints `PONTOON_BOOT_FAILED_V1` and fails the launch, as the stdlib init does, as with a custom `defaults.kernel` that lacks EROFS or overlayfs. The image takes one more of the VM's 31 virtio devices.

`pontoon doctor` leaves the image out of a disk-root VM's memory estimate and still counts its layers' `runtime_memory`. A VM's files are no longer held in RAM, though the guest still caches what it reads, until it needs the memory back. Changing `root` makes `up` rebuild the service.

Communication with VMs uses these channels, each a Unix socket in the VM's runtime directory that only its user can reach:
- **ttyS0** (serial console, `console.sock`): an interactive shell; everything it prints goes to `console.log`, capped as [described above](#interaction)
- **pontoon.agent** (virtio-serial port, `agent.sock`): the exec agent, a ~570 KB static binary (`crates/pontoon-agent`) the stdlib init starts. `pontoon exec`, `pontoon cp`, healthchecks and the MCP exec tools send it framed requests; it runs each command as the requested user in its own process group, streams stdout and stderr back with bounded buffers, and reports an exit code, a signal or a timeout. `pontoon build` compiles it in a pinned `rust:alpine` stage and puts it in every layered initrd.
- **pontoon.term0** to **pontoon.term7** (virtio-serial ports, `term0.sock` to `term7.sock`): one terminal of `pontoon shell` each. The agent opens a pseudo-terminal for the user asked for and relays it as frames; the host closing the port hangs the terminal up, and what is left of its shell's process group is killed two seconds later.

The agent port serves one connection at a time, and a connection lasts one command, so pontoon processes queue for it on a lock file beside its socket (`agent.sock.lock`). A terminal holds its port for as long as it is open, so `pontoon shell` takes the first terminal port whose lock file is free and refuses when all 8 are held.

### QEMU hardening

Each QEMU runs as the user pontoon runs as (under sudo, the caller) and is started with:

- **`-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`:** QEMU's seccomp filter, in force from start-up: QEMU cannot start programs, change its user, or change its scheduling priority or CPU affinity, and obsolete system calls are refused. `pontoon doctor` fails when the installed QEMU was built without seccomp.
- **`mem-merge=off`:** guest memory is not offered to the kernel's same-page merging (KSM), whose shared pages let one process time its way to another's memory.
- **`dump-guest-core=off`:** guest memory, and the secrets delivered into it, stay out of QEMU's core dumps.
- **`-cpu host,-vmx,-svm`:** the host's CPU without nested virtualisation, so no guest can run KVM of its own or reach the host's nested-KVM code.

`pontoon doctor` warns when swap is on disk: guest memory can be swapped out there and outlive the VM. Swap in RAM (zram) or none keeps it off disk.

### Memory Sizing

`pontoon doctor` estimates boot memory requirements per VM:

```
doctor: memory
  [ok] db: 144m ram, 38.0m rootfs → ~67m free at boot, ~29m once serving (kernel + rootfs + 55m postgres); root capped at 107m, ~69m of it free
  [ok] web: 64m ram, 12.9m rootfs → ~23m free at boot, ~29m once serving (kernel + rootfs); root capped at 27m, ~14m of it free
```

At boot the kernel (~22 MB), the compressed initrd held during decompression and the decompressed rootfs in its tmpfs root are all in memory; once serving, the compressed initrd is freed and each started layer's `runtime_memory` is taken. A VM needs at least 15 MB free at both points, and doctor names the memory that gives it.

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
| `VM is not started (no agent port at ...)` | The VM has no `agent.sock`: it is not running. |
| `agent busy: pid N has held ... for over Ns` | Another pontoon process (often a running `pontoon mcp`) is still using that VM's agent. |
| `agent did not answer ...` | The port is open but no agent greeted: the guest has not started it yet, or a project init does not start it. |
| `command killed at its Ns timeout` | The command outlived `--timeout` and the agent killed its process group. |
| `command did not start: ...` | The agent could not start it, such as for an unknown user. |

## Docker Compose Comparison

| Docker Compose | Pontoon | Notes |
|---|---|---|
| `docker compose up` | `pontoon up` | Reports VMs with a changed initrd, kernel or environment; `pontoon restart` recreates them |
| `docker compose down` | `pontoon down` | Keeps logs, captures and volumes; `--purge` removes them, as `down -v` does volumes |
| `docker compose restart` | `pontoon restart` | All or specific VMs |
| `docker compose stop` | `pontoon stop` | |
| `docker compose start` | `pontoon start` | |
| `docker compose kill` | `pontoon kill` | |
| `docker compose ps` | `pontoon ps` | Read from pidfile locks and `/proc` |
| `docker compose logs` | `pontoon logs` | |
| `docker compose exec` | `pontoon exec` | Via the guest exec agent |
| `docker compose exec` with a TTY | `pontoon shell` | A terminal of its own per run, via the guest agent |
| `docker compose attach` | `pontoon console` | The VM's serial console |
| `docker compose cp` | `pontoon cp` | Single files, via the 9p share |
| `docker compose rm` | `pontoon rm` | Removes runtime directories; no prompt |
| `docker compose build` | `pontoon build` | Builds initrds, not images |
| `docker compose config` | `pontoon config` | Interpolated, with each service's resolved environment |
| `docker compose version` | `pontoon version` | |
| — | `pontoon doctor` | Prerequisite and memory checks |
| — | `pontoon` / `pontoonx [VM]` | `up`, then `shell` |
| — | `pontoon build-kernel` | The guest kernel |
| — | `pontoon flows` | Requests through a shared proxy |
| — | `pontoon mcp` | MCP server for AI agents |
| — | `pontoon network up/down` | Bridges and TAPs of `host: true` networks |

## License

MIT
