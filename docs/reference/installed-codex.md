# Codex installation identity and authentication

[Repository overview](../../README.md)

> Detailed material migrated from the former root README. Historical incident descriptions, version/count claims and implementation descriptions are context, not verification of the current revision. Use the affected source and skill contract for development; run acceptance only as the operator.

When `/run/media/$USER/warehouse` is already mounted and its `extra` directory
exists and is writable, the Codex wrapper exposes that directory and its nested
files read/write in the sandbox. It checks the existing mount ID, pins the
directory, and uses Bubblewrap's `--bind-fd` support (0.11 or newer) to preserve
its identity. Directory probes use `O_PATH` and reject untriggered automounts
at every ancestor before traversing further. Missing, unmounted, inaccessible or unsafe media is skipped;
this optional workspace is never a precondition for launching Codex. The wrapper never
mounts a host volume or creates host mountpoint directories. The surrounding
`/run/media` tree remains private; working directories within the exposed tree
are preserved. AppArmor grants the primary desktop account's exact tree, with
normal filesystem permissions and read-only volume flags still applying.

Codex installation UUID overrides are opt-in and persistent for the physical
directory from which the wrapper is launched. `--new-uuid` generates a random
UUID and atomically saves it for that directory. Later launches reuse that UUID
until another `--new-uuid` replaces it. Without a saved override, the wrapper
leaves `$CODEX_HOME/installation_id` native and does not generate a spoofed UUID.

```sh
cd /home/mcramer/Workspace/debian-preseed-de
codex --new-uuid --profile default  # Create or rotate this directory's UUID.
codex --profile default             # Reuse it; otherwise use the native ID.
codex --new-uuid login              # Rotate it and run an explicit login.
```

Wrapper switches (`--new-uuid`, `--no-bwrap`, `--isolated-network`) form a prefix
before native options/subcommands. A literal `--` ends wrapper option handling;
prompt text and child command arguments are never treated as wrapper switches.
Desktop Codex CLI and app-server launches always enroll via the native MN2
managed-network broker according to `/etc/labwc/managed-apps/applications.d/codex.lua`
and receive a sealed broker-issued `/etc/resolv.conf` before payload execution.
`--isolated-network` is an explicit topology assertion requiring the selected
profile to provide a private or isolated namespace (failing closed if the
selected profile conflicts). The server-role Codex wrapper remains independent
and does not use the desktop broker. The normal
persistent ChatGPT sandbox also uses its configured managed-network profile and disables
Electron's proxy transport. Both retain their other sandbox boundaries;
filtered D-Bus IPC and the local Unix app-server socket transport are not
outbound HTTP proxies. Host routing, DNS, VPN and firewall policies still apply.
The project key is the physical launch directory, not a Git-root search or a
native `--cd` option: symlink aliases share an identity, while subdirectories,
renamed directories and separate checkouts have separate keys.

State is stored outside the project tree in private mode `0700`
`/data/codex/runtime/project-identities`, using mode `0600` records keyed by a
SHA-256 digest of the directory path. Ordinary launches create no mapping.
Saved UUIDs are copied into anonymous memory; Bubblewrap mounts a disposable,
writable mode `0644` copy at `$CODEX_HOME/installation_id`. Codex `0.159.0`
opens this file read/write and normalizes its mode even for a valid UUID, so a
read-only mount fails at startup with `Read-only file system (os error 30)`.
Changes to the launch copy do not update the saved project record or native ID;
the normal sandbox masks the project-state directory. Existing native ID
contents are preserved. If a spoofed launch needs a mount target before the
native ID exists, it initializes an independent native default once; other
projects continue to use that default.

Normal launches, including the managed app-server, bind an existing, private
`$CODEX_HOME/auth.json` read-only after the writable runtime mounts. They require
login first and cannot persist token refreshes or logout through that file.
An explicit leading `login` subcommand allows authentication writes inside the
full sandbox, including `codex --new-uuid login`. `codex --no-bwrap ...` opts
out of filesystem sandboxing only (retaining host filesystem access and writable
authentication state) while still enforcing the selected managed-network profile
and broker-issued DNS before execution. `--no-bwrap` remains prohibited for the
managed app-server service.

The ChatGPT app wrapper reads the same project mapping for its selected working
directory and mounts a disposable writable copy after its persistent directory
mounts. It never rotates or creates project mappings. When none exists, it uses
the native installation ID without a separate mount, allowing native initialization.
