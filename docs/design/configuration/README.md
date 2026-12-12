# Global projects and attachments — design proposal

[config.proposed.yml](config.proposed.yml) describes two directory-selected VM
instances using one shared HTTP proxy project. It is a schema sketch, not a
runnable example; [examples/shared-egress](../../../examples/shared-egress/README.md)
is the runnable one. The [JSON Schemas](../../../schemas/README.md) formalize
its structure; [project.proposed.yml](project.proposed.yml) shows a standalone
project. The CLI implements all of it: global `secrets`, profiles' `grants`
and `attachments`, `projects` with directory `inputs`, `exports` and
`attachments`, service `mounts` and `attachments`, attachment outputs in
`environment`, and `directories`, including patterns; see the
[README](../../../README.md#global-projects). Layers stay names, resolved
under `layers/` beside `config.yml`, rather than the paths sketched here.
"Implementation decisions" below records what this proposal left open.

## Objects and ownership

`projects` contains ordinary project definitions. `shared-egress` owns its
proxy VM and upstream network. `development` defines a VM with a workspace
input and an attachment request. Each directory mapping gives that definition
a distinct instance name, input values, and profile.

An export describes how consumers may attach to a service. An attachment is a
runtime relationship owned by the consumer, with provider-side registration.
The HTTP proxy export is the first proposed integration. Arbitrary registration
scripts and a general plugin interface are outside this proposal.

Profiles contain grants to named exports, binding the exports' credentials to secrets.
They do not define VM topology. Secret aliases resolve to host-side files;
secret bytes reach only the trusted proxy, never the consumer VM or resolved
configuration output. Workload and provider names in the YAML are user data.

## Proposed command behavior

From `/home/alice/Projects/work/widget`, `pontoon config` would show the
`widget-work` instance, its source configuration, selected profile, workspace,
and dependency on `shared-egress`. Secret values and generated sentinels would
be redacted. Validation would report missing layers, secrets, or grants.

`pontoon up` would ensure `shared-egress` is ready, allocate an isolated
attachment, register its credential bindings with the proxy, then
start the consumer VM. Generated outputs would supply the proxy URL, guest CA
bundle path, and sentinel. The CA bundle would be mounted before VM startup.
A failed registration would prevent consumer startup and release allocations
made for that attachment.

The personal directory would create `widget-personal`, reuse the same proxy
VM, and register a different identity, sentinel, and secret binding.

`pontoon down` would stop only the selected instance and revoke its attachment.
The shared project would remain running. An explicit shutdown of the shared
project would report active consumers and refuse unless disruption was
explicitly requested (`--force`). Under a mapping, `-p` may only repeat the
instance's name, or name a shared project; a directory-mapped definition is
not selected by name.

## Selection and authority

For a globally mapped directory, the host mapping selects both the definition
and profile. A local `pontoon.yml` cannot silently override that selection.
Unmapped directories retain local file discovery. An explicit `-f` selects a
project definition but cannot supply its own trusted grants or secret registry.
A project file cannot activate a profile. As implemented, a local
`pontoon.yml` under a mapping is ignored with a warning, `-f` bypasses
mappings (its file gets only what `PONTOON_PROFILE` selects), and under a
mapping `PONTOON_PROFILE` may only repeat the mapping's profile. The exact CLI
for explicit profile selection and directory activation remains to be designed.

Mappings use canonical directory paths and the nearest matching ancestor.
The mapped root supplies the workspace, including when invoked from a nested
directory. Moving a checkout requires changing its mapping. Conflicting
canonical mappings are errors. Canonicalization alone does not prevent path
replacement races; runtime mounting needs its own path handling.

The global registry, referenced layers, and credential files must be outside
consumer-writable mounts. Workspace access grants no permission to modify
those files. Profiles help the host operator select grants; they do not isolate
processes running as that same host user. A guest must not receive the host
management interface or unrestricted access to the host CLI.

## Proxy attachment contract

The host controller registers each attachment through an authenticated
management channel inaccessible to consumer VMs. Registration identifies the
consumer, its credential bindings, and generated sentinels.

Each attachment has a network identity enforced outside the guest. The shared
proxy VM may have separate interfaces or another enforced transport boundary;
all consumers must not simply join one unrestricted bridge. Network filtering
permits only the attachment's proxy endpoint, including enforcement against
IPv6 and direct-egress bypasses.

Credential replacement requires a matching attachment identity, destination,
header, and sentinel. A sentinel cannot select another consumer's credentials.
The provider binds each credential to its destination, and the profile binds
credentials to secrets; a consumer cannot rebind either. Proxy loss fails closed. Restart recovery
must restore valid registrations before consumer traffic is accepted.

Events should identify the consumer instance and attachment, destination,
decision, response status, and timing, including denied requests.
Credentials, sentinels, and authorization headers must be redacted.

## Implementation decisions

**Per-attachment network identity.** The proxy VM cannot gain an interface per
consumer: microvm devices are virtio-mmio, with no hotplug and a fixed
set of transports. Each export instead has one segment, a socket network whose
switch is pontoon's own `__switch` process: the proxy VM's interface is its
first port, and each consumer VM's attachment interface is a port of its own,
a Unix datagram socket only that consumer's QEMU binds. The switch isolates
ports rather than bridging them: a consumer port passes only frames with that
attachment's MAC and IPv4 address that are ARP for the proxy or unfragmented
TCP to the proxy's port; the proxy's frames go only to the port whose MAC (or,
for an ARP request, address) they are for; nothing is flooded and nothing is
learned. The proxy's frames reach a consumer only as ARP or TCP from the proxy's
port, so a proxied request for a consumer's address opens nothing there.
IPv6, other protocols, other destinations and every
consumer-to-consumer frame are dropped outside the guests. No other service
may join an export's segment. An attachment's
identity is therefore its address, which the proxy uses to find its
registration. The consumer gets no gateway, and the segment carries nothing
but the proxy's port, so a consumer has no direct-egress path unless its own
project gives it another network.

**Management channel.** No new transport. The host registers an attachment
through the proxy VM's existing share and exec agent, the channel `pontoon
exec` and `cp` use: a virtio-serial port and a 9p share whose host ends are in
the provider's 0700 runtime directory, reachable by no other VM. The
registration (credential destinations, sentinels) and the bound secrets are
built in the proxy VM's runtime directory beside its share, out of the
guest's reach, the secrets in locked, undumpable memory on tmpfs; renamed
into the share in one step, so nothing is written through a path the guest
can change; and moved by one exec into a root-only ramfs at `/run/pontoon-proxy/attachments/<address>/`,
then wiped from the host. Revocation removes that directory. The proxy reads
the registration on every request, so a revoked or unknown address is refused
at once, and an unregistered one gets 403.

**Restart reconciliation.** The provider's runtime directory keeps a registry
of attachments (no secrets), which the segment's switch reads its ports from
(on `SIGHUP` and when the directory changes). Each launch of an export's
service gives the proxy every registration whose consumer VM still runs,
re-reading its secrets through the consumer's profile as `config.yml` now
has it, and drops the rest, before the launch reports done; until then the
proxy refuses everything. Registrations live in guest RAM, so a proxy process
that restarts inside its VM keeps them. A forced stop of the shared project
discards the registry; each consumer keeps its own record of its attachment,
so its next `up` starts the shared project and registers it again with the
address it booted with.

**Credentials, not policies.** By the owner's direction, the proxy protects
credentials and nothing else; this replaces the `policies` (`default: deny`,
`allow` lists) sketched in the proposal. An export defines `credentials`,
each bound to one destination (`host`, `port`) and `header` (with an optional
`scheme`); a profile's grant binds some of them to secrets; a consumer's
`sentinel` output names one. The proxy forwards every request as sent, and
intercepts every tunnel so it can see sentinels, unless the attachment names
the hosts to intercept (`intercept: [host, '*.suffix']`): a tunnel to any
other host is then relayed as TCP, unread, which an attachment holding a
sentinel is never given. It replaces a sentinel only
on a request from its attachment to its credential's destination, in its
header, inside intercepted TLS; the sentinel anywhere else in a request's
headers or URL (bodies are not scanned), or headed anywhere else, including
as the tunnel's host, is the one refusal, since it would carry the secret
where it is not bound, and every refusal is logged with its reason. Where
consumers may connect is not the proxy's concern but the shared project's
networks' (an `egress` network, or none); this step adds no allowlist
elsewhere, and the proxy VM's own addresses, loopback included, stay
reachable through it. A tunnel to an intercepted host that is not TLS
fails; one relayed unread carries whatever it carries. The proxy keeps at most 64 leaf certificates, least recently used
going first, so no consumer can exhaust its memory by naming hosts.

**Sentinels and CA.** Sentinels are generated per attachment launch and secret
input. The proxy generates its CA on first start into a directory under the
provider's state directory, mounted writable into the proxy VM alone; pontoon
copies only the certificate, read without following links, into each
consumer's share. This keeps X.509 code out of the pontoon binary.

**Proxy shipping.** The stdlib `http-proxy` layer names `pontoon-proxy` as its
binary; `pontoon build` builds it in Docker from source embedded in pontoon,
as it builds the guest agent, only for VMs whose layers need it. Embedding the
3 MB static binary would triple pontoon's size on 128 MB hosts; the source
adds tens of KB.

**Selection.** A shared project is selected with `-p NAME` from anywhere and
cannot be mapped to a directory; no mapping's instance may take its name.
`start` takes only `if-needed`. `stop` and `down` of an export's service with
live consumers need `--force`.

**Lifecycle locking.** Allocation and replay take a lock on the provider's
registry; concurrent lifecycle commands are otherwise unlocked, as they are
for every project.

Automatic subnet allocation (`subnet: auto`) is not implemented: the
attachment segment defaults to `10.254.0.0/24` and the other networks name
their subnets.
