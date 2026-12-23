# Managed rootless Podman and Docker clients

## Authority and scope

This is one shared, rootless Podman engine, not a rootful daemon and not a
privileged command broker. Its operating-system identity is `devops:devops`.
The installer creates the system account with a locked password,
`__INSTALLER_PATH_DIR_USR__/sbin/nologin`, no supplementary groups, and no SSH access (`DenyUsers`).
It does not create `podsvc`, install container SSH keys, or grant container
management through sudo. Existing desktop administrator rights are unchanged.

Every member of the existing `devops` group can fully control this engine via
its Unix socket. This is intentionally a **trusted operator group**, not
read-only access or multi-tenant isolation. The API can execute arbitrary code
as the service UID, read files that UID can access, and control all shared
containers and secrets. Because the service's primary group is `devops`, this
also includes existing group-shared DevOps files. No-login prevents account
logins; it cannot prevent code execution intentionally provided by the API.
Do not expose the socket to untrusted containers or users. Rootless operation
reduces host privilege; it is not protection against kernel vulnerabilities.

The NSS home field is `/nonexistent`, and that path must not exist.
`useradd --system --no-create-home` copies no skeleton. The former
`__INSTALLER_PATH_DIR_DATA__/accounts/devops` layout is rejected rather than retained as a disguised
home. A linger record, `user@<uid>.service`, runtime user bus, and systemd-user
runtime state are forbidden. PID 1 starts the API directly as `User=devops`;
there is no devops login or PAM session. Immutable configuration is root-owned
under `__INSTALLER_PATH_DIR_ETC__`; only explicit runtime and pool-storage leaves belong to devops.
Direct systemd/Quadlet administration remains an administrator operation.

## Layout and native configuration

| Path | Purpose | Owner / mode |
| --- | --- | --- |
| `/nonexistent` | Passwd home sentinel; it must not exist | absent |
| `__INSTALLER_PATH_DIR_ETC__/podman-devops/server/containers` | Authoritative engine, storage and registry config | root:devops 0750; files 0640 |
| `__INSTALLER_PATH_DIR_RUN__/podman-devops` | Volatile system-service runtime; never `__INSTALLER_PATH_DIR_RUN_USER__/<uid>` | devops:devops 0710 |
| `__INSTALLER_PATH_DIR_RUN__/podman-devops/podman.sock` | Native Libpod and Docker-compatible API | devops:devops 0660 |
| `__INSTALLER_PATH_DIR_POOL__/podman` | Protected persistent root | root:root 0711 |
| `__INSTALLER_PATH_DIR_POOL__/podman/storage` | Images and writable container layers | devops:devops 0700 |
| `__INSTALLER_PATH_DIR_POOL__/podman/volumes` | Named volume data | devops:devops 0700 |
| `__INSTALLER_PATH_DIR_POOL__/podman/networks` | Persistent Netavark network definitions | devops:devops 0700 |
| `__INSTALLER_PATH_DIR_POOL__/podman/libpod` | Persistent engine metadata | devops:devops 0700 |
| `__INSTALLER_PATH_DIR_POOL__/podman/tmp` | Image/build temporary data on pool storage | devops:devops 0700 |
| `__INSTALLER_PATH_DIR_POOL__/podman/xdg-data` | Explicit non-home XDG data | devops:devops 0700 |
| `__INSTALLER_PATH_DIR_POOL__/podman/xdg-cache` | Explicit non-home XDG cache | devops:devops 0700 |
| `__INSTALLER_PATH_DIR_POOL__/podman/workspace` | Operator-shared build and bind-mount workspace | devops:devops 2770 |
| `__INSTALLER_PATH_DIR_ETC__/podman-devops` | Client config, server config and layout manifest | root:devops 0750 |

`__INSTALLER_PATH_DIR_POOL__` retains its existing group access but gains the sticky bit (3775),
preventing group members from replacing root-owned Podman/Incus pool roots.
The installer never recursively chowns container layers or volume contents.
Subordinate UID/GID mappings are allocated through shadow-utils, checked for
collisions with other ranges and real accounts, recorded, and checked at boot.
Do not change those mappings after storing container data.

Volatile namespace handles, the ephemeral registry-policy copy, and runtime
locks intentionally stay under `__INSTALLER_PATH_DIR_RUN__`; putting those objects on durable pool
storage would be incorrect. Registry credentials stay in each client's own
home. The only pool-shared files meant
for direct desktop manipulation are in `workspace`.

PID 1 delegates the API service cgroup; rootless Podman manages its child
cgroups through `cgroupfs` on unified cgroup v2. The engine also uses crun,
Netavark and a managed kernel veth uplink. `auto`
selects native OverlayFS on approved local filesystems (ext4, XFS, Btrfs, F2FS);
explicit `btrfs` requires Btrfs. Actual rootless storage initialization must
succeed at boot; there is no silent switch to vfs, another path, or rootful
execution. Remote/network filesystems are rejected. XFS must support d_type;
the runtime probe, not filesystem naming alone, decides actual compatibility.
Published non-privileged ports remain subject to the existing host firewall;
no host bridge forwarding exception or low-port sysctl relaxation is added.
Registry TLS verification and the packaged security defaults remain enabled.
Use fully qualified image names; no ambiguous search-registry fallback is set.

## Managed rootless network contract

Netavark owns the container bridges, DNS service and per-container namespace
attachments. The broker owns only the kernel-veth uplink of Netavark's shared
rootless network namespace. A lease is for that namespace, not for each
container: the number of running workloads is not the number of broker leases.
The `slirp4netns` network command selector is an upstream helper ABI, not a
request to run a slirp packet-processing process. The adapter supplies the
fixed `tap0` uplink name using a kernel veth; the configurable desktop sandbox
interface name is independent. Existing Netavark bridges and interfaces are
not renamed or removed. The rootless engine remains responsible for published
ports, and the managed broker remains responsible for uplink firewall and NAT.

Both adapter and broker AppArmor profiles allow receipt of the narrow
Netavark namespace mount leaf. The broker authenticates the Unix peer,
validates that exactly one network namespace FD was transferred, verifies
namespace ownership, rejects the host namespace, and tracks stable
device/inode identity. It never substitutes a client-supplied filename or PID
for a rejected FD. Truncated ancillary data includes possible LSM denials;
inspect the correlation ID and kernel `file_receive` audit records instead
of disabling enforcement.

Pending socket handshakes have a bounded capacity and deadline and do not
block while waiting for request data. Network/firewall mutations remain
serialized. A Podman lease becomes ready only after the uplink is initialized
and the broker owns its monitored socket. Genuine external route loss does
not require restarting the engine; route and lease recovery are event-driven.
The packet path is in the kernel rather than in a per-container Python proxy.
The default DNS address is the slirp ABI resolver address `10.0.2.3`, handled
by the broker's existing DNS rules and dedicated resolver.

The supported contract is arbitrary OCI workloads on the managed IPv4
Netavark bridge path, including the default bridge, named bridges, ordinary
builds, Compose and pod/shared-network namespaces. These are acceptance
targets, not a claim that every image or Podman option has been tested.
`--network=none` intentionally receives no managed uplink. Direct alternative
slirp/pasta modes, host networking, arbitrary externally supplied namespaces,
rootful macvlan/ipvlan, and IPv6 egress are outside this broker's supported
contract; there is no automatic privileged or alternate network fallback.
The trusted engine operator's ability to select other Podman options is not
a security boundary enforced by this adapter.

Deploy the broker, shared policy/client modules, Podman adapter and
AppArmor profiles together through the managed publication path. Updating
only one endpoint can leave the old interface or descriptor contract active.
Use an approved idle maintenance window; do not change unrelated storage
or cgroup state to repair namespace receipt.

## Packages and minimum version

The addon installs `podman`, `docker-cli`, `docker-compose`,
`golang-github-containers-common`, `conmon`, `crun`, `uidmap`, `netavark`,
`aardvark-dns`, `catatonit`, `python3`, `iproute2`, `nftables`,
`util-linux`, and `systemd-resolved`.
Podman **5.8.6 or newer** is checked explicitly: the managed restart unit uses
upstream's boot-state filter and native `stop --service` behavior. Debian Forky
currently provides that version family. This is not a backport for Bookworm or
Trixie's older Podman. Package versions are resolved by the existing installer;
this change does not add a new container package repository.

Docker support means the genuine Debian Docker CLI and Compose plugin talking
to Podman's Docker-compatible API. It does **not** install dockerd, Docker
Swarm, a privileged Docker socket, or claim complete Docker/BuildKit API parity.
BuildKit/Bake defaults are disabled for ordinary compatible build paths.
Buildx-specific workflows, plugins and Docker-only extensions require separate
compatibility review. Direct Buildah, `podman unshare`, local mounts and other
non-remote Podman operations cannot be proxied by this API; they are deliberately
not disguised with sudo aliases.

## Installation and boot lifecycle

The late hook stages root-owned assets and runs `podman-devops-host setup` in
the offline target. The desktop account must already exist. The hook adds that
account to `devops` and refreshes its shell assets, even when the selected Podman role content
is selected. No service is started inside the installer chroot.

At boot, `podman-devops-bootstrap.service` verifies the manifest, locked
system account, subordinate mappings, permissions and storage identity, starts
the system-level `podman-devops.socket`, and queries the actual API for rootless
mode, delegated cgroupfs on cgroup v2, storage paths/driver (including the
volatile runroot), and Netavark. The root-side bootstrap additionally verifies
the service cgroup's real ownership, domain type, empty parent and enabled
child CPU, memory and PID controllers. The
API service has a root-only `ExecStartPre` that repeats the read-only invariant
check before PID 1 drops directly to `User=devops`. No linger or user manager is
created.

The system socket activates the API without any desktop login. API restarts use
`KillMode=process` so unrelated container scopes are not killed. The boot/shutdown
unit restores `always` containers and eligible `unless-stopped` containers;
manually stopped `unless-stopped` containers remain stopped. Shutdown uses the native service stop mode as the same locked account with
exactly the server's storage/configuration environment. The remote start
command still goes through the shared API; the service-only stop flag is not
sent to the remote CLI. The restart unit is ordered after bootstrap and the API, but does not
propagate their stop/restart jobs. Its start precondition requires successful
bootstrap; routine bootstrap revalidation or API maintenance does not stop
workloads. Native shutdown retains the rootless subordinate-ID helpers and
the service's existing hard stop timeout. A stop failure or timeout requires
inspection of remaining workloads; it is not proof of clean shutdown.
The rootful `podman.service/socket` and `docker.service/socket` are masked.
They are not an error fallback. Do not unmask them to repair a client problem.

Account/configuration/storage failures are fatal and logged, not swallowed.
Bootstrap retries are spaced 30 seconds apart; subprocess and service deadlines
bound a single attempt. API crash restarts have a start-rate limit. This is
reconciliation on boot/service start, not a continuous integrity monitor.
The root helpers use non-unlinked flock files, no-follow file access, safe
parent checks, atomic replace+fsync for managed files, and explicit child
cleanup. Setup requires a quiescent target, without unrelated concurrent account
provisioning. Existing conflicting identities or stores require migration.

Resource accounting/limits are on the delegated `podman-devops.service`
cgroup, including its rootless container children, not a service-user slice or
user manager. Systemd 254+ places the API in its `podman-api` subgroup. Before
executing Podman, the unprivileged service entrypoint enables CPU, memory and
PID controllers for child cgroups, plus IO and cpuset when available. It
refuses a populated, non-domain or insufficiently delegated parent instead
of disabling limits, moving existing workloads or using root. The final exec
preserves the socket activation descriptors and PID. The engine's explicit `Slice=system.slice` makes
`/system.slice/podman-devops.service` the stable delegated parent. Confirm it
with `systemctl show -p ControlGroup --value podman-devops.service`. The shell
and client wrappers expose this as `PODMAN_SERVICE_CGROUP_PARENT` for
standalone `--cgroup-parent` and Compose `cgroup_parent` interpolation. It is
not a native Podman environment option, and ordinary clients do not need it.
Rootless Podman cgroupfs can omit the OCI cgroupsPath even with delegation.
The server-only crun runtime adapter fills only a missing Linux cgroupsPath
at create/run with `/system.slice/podman-devops.service/libpod-<id>`, after
checking the real delegated parent and controllers. Native crun then creates
and manages the cgroup. Native Podman, Docker, Compose and direct API callers
share this default without request rewriting or an extra API daemon. Existing
explicit paths (including pod and split placement) remain unchanged; native
disabled-cgroup requests are passed through. No user manager is introduced.
The adapter is unprivileged, stages no cgroup itself and is included in the
root-owned provisioning manifest; bootstrap verifies the selected runtime.
It is not a new authorization boundary for trusted API operators or a promise
of aggregate pod-level limits. Other explicitly selected OCI runtimes retain
their native behavior. Fuzzel and explicit-parent aliases remain compatible. Defaults: CPUWeight 100,
IOWeight 100, TasksMax 8192, MemoryHigh 70%, MemoryMax 85%. Weight is relative,
not a fixed CPU/IO cap. Memory percentages refer to host RAM, not free RAM;
set smaller values in the host profile for shared/low-memory machines. Per
container defaults include a 2048 PID limit and 16 MiB capped k8s-file logs.
Operators can set tighter workload-specific limits. Journal events and service
logs are available; this is not fine-grained per-operator API auditing.

Do not add `NoNewPrivileges`, empty capability sets, `PrivateUsers`, or similar
blanket restrictions to the engine system service: subordinate-ID helpers need
their normal setuid behavior. The root bootstrap has its own restrictive
systemd sandbox. Container isolation remains the engine/runtime's job.

## Ordinary desktop commands (no sudo)

Open a new desktop session after group membership changes. The shell fragment
`__INSTALLER_PATH_DIR_ETC_SKEL_DESKTOP__/.profile.d/71-devops-de.sh` exports the client-native variables
`CONTAINER_HOST`, `DOCKER_HOST`, `CONTAINERS_CONF`, `PODMAN_COMPOSE_PROVIDER`,
`REGISTRY_AUTH_FILE`, `DOCKER_CONFIG`, `DOCKER_BUILDKIT`, and `COMPOSE_BAKE`.
It leaves the desktop HOME, XDG_RUNTIME_DIR and D-Bus address intact. Its
`PODMAN_*_ROOT` and `PODMAN_SERVICE_*` values are documented path metadata, not
invented native engine configuration variables. Server-side
`CONTAINERS_STORAGE_CONF` and storage overrides are not exported to clients.

Server runner roles use separate locked identities (`ci-github` and
`ci-gitlab`), private rootless sockets and shared-server-policy-owned
`/pool/podman` graphroots and image-transfer scratch. The server DevOps role
uses `srv-devops` and its own rootless store; the primary account receives
operator configuration without joining a runner group or receiving a host
management socket. The shared server profile owns provider identities,
`/pool/podman` paths and runner workload budgets. Concrete profiles may
override those names deliberately, but shipped profiles do not duplicate the
family defaults. Budgets leave enough CPU, task, and memory headroom for
compilation inside the selected Debian-derived job images.

The `__INSTALLER_PATH_DIR_USR_LOCAL_BIN__` wrappers also configure GUI/non-login callers themselves.
They exec native binaries, preserving stdin/stdout, signals and exit status.
Common conflicting engine selectors are cleared, endpoint overrides are
rejected at the managed entry point, and an unavailable or incorrectly owned
socket produces a clear failure rather than starting a personal/rootful store.
An intentional separate engine requires an explicit `__INSTALLER_PATH_DIR_USR__/bin/...` invocation.

```sh
podman info
podman ps --all
podman build -t localhost/myapp:dev .
podman volume create app-data
podman network create app-net
podman run -d --name app --restart=unless-stopped \
  --cgroup-parent="$PODMAN_SERVICE_CGROUP_PARENT" \
  --network app-net --volume app-data:__INSTALLER_PATH_DIR_VAR_LIB__/app localhost/myapp:dev
podman logs --tail 100 --follow app
podman stop app
podman start app

docker version
docker ps -a
docker build -t localhost/myapp:dev .
docker compose up -d
docker-compose ps
podman compose ps
labwc-podman-menu
```

Local build contexts are sent through the API. **Bind-mount source paths are
resolved by the service account on the host**, not magically made readable
because the desktop client can read them. For shared source mounts:

```sh
umask 0002
mkdir -p __INSTALLER_PATH_DIR_POOL__/podman/workspace/myapp
cd __INSTALLER_PATH_DIR_POOL__/podman/workspace/myapp
# Put source and the Compose file here; use group-readable/writable permissions.
# Never chmod the entire desktop home or expose the service user's bus.
```

Named volumes are preferable for container-owned persistent data. Root in a
rootless container maps to devops; other container IDs map into its subordinate
ranges. `--userns=keep-id` refers to the engine identity, not the desktop UID.
Registry authentication remains client-owned: use `podman login` / `docker login`
with a password prompt or `--password-stdin`, not credentials in argv. The two
clients may keep separate native credential files. Do not mount those files or
the API socket into untrusted containers.

Compose and direct API deployments can omit `cgroup_parent` and still use the
managed default. An explicit native `cgroup_parent`/`HostConfig.CgroupParent`
remains supported; the compatibility metadata is exported by the client
wrappers, not required by the server. Do not force a parent on a pod member
or disabled/split cgroup request. A native acceptance run must verify the
actual kernel cgroup and resource limits rather than the request's parent field.
Do not export a fictitious `PODMAN_QUADLET_ROOT`: the locked service has no
user manager; native Quadlet requires a separately designed local engine.

Aliases include `prun`, `pcreate` (standalone with the explicit parent),
`pps`, `pimages`, `pvolumes`, `pnetworks`, `pbuild`, `plogs`,
`pstats`, `pcompose`, `pinfo`, and `pcontainers`, in addition to the three client
names. They are conveniences; scripts should use the installed client wrappers.

## Fuzzel

`labwc-podman-menu` manages containers, images, volumes and networks; it offers
pull, run, local builds, Compose deployment, logs, inspection, stats and events.
Selections are mapped to validated IDs/names. Free-form text never becomes a
shell program. Destructive actions require explicit confirmation and never
implicitly force-delete running containers or prune all storage. Long-running
or interactive actions use a visible terminal. Errors are shown and exit codes
are retained. A private runtime flock prevents duplicate menus.

## Incus remains a separate trust boundary

The existing Zabbly package source, `__INSTALLER_PATH_DIR_POOL__/incus` dir storage, packaged Web UI,
and confined per-user `incus` access remain in place. This refactor does not add
the desktop or devops service account to `incus-admin`. Incus is a privileged
host daemon, **not** the rootless Podman engine. The desktop uses its existing
`incus` group and `unix.socket.user`; bootstrap alone uses the admin socket.

The rewritten `incus-host` parses a strict scalar configuration schema
rather than sourcing shell or constructing YAML. It checks package/socket
contracts, prepares only top-level storage, serializes bootstrap with flock,
then reconciles the storage pool, managed bridge and unprivileged default
profile separately. An existing pool no longer hides a missing bridge/profile.
Mismatched drivers, sources, network settings and privileged defaults fail
without resetting data. ETag-protected profile updates preserve unrelated
settings. Only 404 means missing; 409 is re-read and verified; 412 triggers a
bounded re-read/retry. API calls, asynchronous operations and readiness have
deadlines. Remote HTTPS API exposure is not silently adopted.

`--validate-config` is read-only and does not call the daemon.
`--prepare-install` prepares storage but never starts Incus in a chroot.
The restricted broker remains ordered after successful bootstrap. A failure
is visible through `incus-host.service`, with spaced retries.

## Diagnostics, maintenance and migration

Ordinary users can inspect their engine with `podman info`, `podman events`,
`podman system df`, and `systemctl status podman-devops-bootstrap.service`.
An administrator can inspect detailed service logs and perform repairs:

```sh
journalctl -b -u podman-devops-bootstrap.service
journalctl -b -u podman-devops.service -u podman-devops-restart.service
systemctl status podman-devops.socket podman-devops.service podman-devops-restart.service
__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/podman-devops-host check
systemctl restart podman-devops-bootstrap.service
journalctl -b -u incus-host.service
__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/incus-host --validate-config
```

Those maintenance commands are root operations where necessary, **not** part
of daily container management. Bootstrap uses one aggregate readiness budget
and does not reload PID 1 or reset unit failures during normal activation.
After an intentional offline unit change, reload systemd explicitly during
maintenance. Inspect and repair an activation-limit failure before explicitly
resetting the affected unit; do not clear all manager failures. Do not directly edit hashed server config and
expect bootstrap to accept it. Change the source templates/profile, stop the
engine's workloads and system units in an approved maintenance window, and
rerun offline `setup` with the intended resource options. Runtime/mount ordering
and the immutable storage identity are verified again before activation.

Legacy `podsvc` installations or nonempty unmanaged stores are intentionally
refused. There is no in-place account rename, destructive store reset, automatic
UID remapping or recursive chown. Before moving an existing host, export image
artifacts and declarative deployment definitions, make application-consistent
volume backups, record secrets/networks and stop workloads. Restore into a
fresh devops engine with the new mappings and test ownership and application
recovery. A host administrator must explicitly retire the old account, bridge,
sudo grants and units after backups; simply unpacking this repository is not a
live-host migration. Keep the old environment available until recovery passes.

## Acceptance on an installed target

Repository tests do not replace a real Forky installation. Use a prepared,
authorized isolated target after first boot and run the included
`tools/podman-incus-smoke.py` as its desktop user; the script enforces the
repository isolation gate. By default it only reads live state.
`--exercise --image REGISTRY/IMAGE@sha256:DIGEST` explicitly permits temporary
build/run/volume/network/Compose fixtures. Use an approved image containing
`/bin/sh` and basic tools (`cat`, `id`, `mkdir`, `touch`, `sleep`, `readlink`). The
exercise checks live kernel memory, CPU and PID limits for explicit-parent
and omitted-parent Podman, Docker and Compose containers plus a raw Docker
compatibility API request over the fixed Unix socket. It compares each
omitted-parent container's inspected cgroup and init PID with the actual
kernel cgroup, tests independent placement, live limit updates, stats,
pause/resume and stop/start/restart, and checks that owned cgroups disappear
when the temporary workloads are removed. It also exercises no-conmon and a
network-none pod with two independent resource-limited members sharing the
same network namespace and a local approved-image infra container. It
reproduces the hardened omitted-parent service shape
used by the GitLab MCP server: an explicit non-root keep-id mapping, read-only
root filesystem, private tmpfs mounts, a test secret uploaded over the API,
writable named state and a read-only group-readable shared workspace fixture.
No real application credentials or existing volumes are used. Add `--network-exercise` with an approved image
also containing Python 3 runnable by an arbitrary unprivileged UID. This
checks simultaneous default and named bridges, hardened read-only non-root
workloads, Aardvark container-name DNS and TCP, ephemeral IPv4 loopback-only
port publication, network-none isolation and connectivity while another
container stops. The script never prunes unrelated objects. Review cleanup
failures rather than treating them as success.

Additionally exercise multiple named bridges, a container attached to multiple
bridges, pods sharing their network namespace, outbound IPv4 TCP/UDP and DNS
through the managed uplink, route change/reconnect, and a denied namespace FD
under enforced AppArmor. Use isolated fixtures and approved pinned images;
the optional local TCP fixture does not establish external egress or pod
compatibility by itself.

Also verify a cold reboot without a desktop login, preservation of running
`unless-stopped` workloads and non-revival of manually stopped ones, API restart
without workload loss, inaccessible sockets from an unrelated account, actual
AppArmor denials, cgroup resource accounting, storage on the intended mounted
pool, and restricted Incus launch/network behavior. Test each supported
filesystem, architecture and host profile before fleet rollout.

## Upstream references (checked 2026-09-06)

- Podman API/socket security and Docker compatibility: https://docs.podman.io/en/latest/markdown/podman-system-service.1.html
- Native configuration: https://github.com/containers/common/blob/main/docs/containers.conf.5.md
- Storage configuration: https://github.com/containers/storage/blob/main/docs/containers-storage.conf.5.md
- Boot/shutdown behavior: https://github.com/containers/podman/blob/v5.8.6/contrib/systemd/system/podman-restart.service.in
- Service stop flag: https://github.com/containers/podman/blob/v5.8.6/cmd/podman/containers/stop.go
- Client-side login credentials: https://github.com/containers/podman/blob/v5.8.6/cmd/podman/login.go
- Incus Unix-socket authorization: https://linuxcontainers.org/incus/docs/main/authorization/
- Forky Podman package: https://packages.debian.org/forky/podman
- Standalone Docker client: https://packages.debian.org/forky/docker-cli
- Compose package: https://packages.debian.org/forky/docker-compose

## System-service correction (2026-09-10)

The locked `devops` UID intentionally has no `systemd --user` manager. The
bootstrap does not call `loginctl`, create linger state, connect to a user bus,
invoke a PAM user-switch helper, or stage anything under `.config/systemd`.
Rootless Podman runs in the dedicated
PID-1 unit `podman-devops.service` with a system socket under
`__INSTALLER_PATH_DIR_RUN__/podman-devops`; therefore system-wide desktop user units such as PipeWire
and WirePlumber are never loaded for this service account. Its clean remote API
probe runs as root and therefore cannot open a devops PAM session. The bootstrap
retains `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`,
and narrow `__INSTALLER_PATH_DIR_RUN__` write exceptions. Real installed-target startup/reboot
acceptance remains required.

Managed CLI dispatch now accounts for separate-valued global options before
checking common endpoint overrides. For example, `podman --log-level debug ps`
works without treating `debug` as the subcommand; appending `--url=...` before
`ps` is rejected. Docker's `--config DIR` and Compose's `-f FILE` are handled in
the same way. Arguments after the subcommand are passed through unchanged.
The wrapper is an operator-safety guard, not an authorization boundary against
users who can directly execute the native binaries. Inherited `DOCKER_TLS` is
cleared for the fixed local Unix socket, along with the existing context/TLS
selectors. Registry credentials and desktop identity remain client-owned.
