# Build and source verification (manual user only)

[Repository overview](../../README.md)

> Detailed material migrated from the former root README. Historical incident descriptions, version/count claims and implementation descriptions are context, not verification of the current revision. Use the affected source and skill contract for development; run acceptance only as the operator.

The user alone runs the full procedures below. Agents may optionally use safe, scoped syntax/lint/format checks on affected authored files, but never execute tools/, Make, tests, semantic compiler checks, generation, installer or runtime code. Source publication does not wait for checks or acceptance.

### Optional GitLab source checks

`source-syntax` is an optional manual job. Only a pipeline created through the GitLab web interface is eligible. To check a branch, select **Build > Pipelines > New pipeline**, choose the branch and create the pipeline, then click **Play** on `source-syntax`. Review the job result directly. A skipped or failed job is non-blocking for the pipeline. Agents never create, play, retry, wait for or poll CI. [.gitlab-ci.yml](../../.gitlab-ci.yml)

The job requires an isolated amd64 Docker/Kubernetes runner and network access to the pinned Debian image and signed archive snapshots. It uses a shallow checkout and one deterministic, sorted tracked-file inventory with at most four workers and bounded per-parser/job timeouts. No package installation on a host, build, tests, generators, runtime imports, artifact publication or tracked repository writes. The isolated job prepares ignored `.build/validation/bin` and private `.build/validation/tmp` for parser children. Package setup is confined to the disposable CI image. Maintain the image digest and snapshot timestamps together when updating checker dependencies.

Coverage: Bash and POSIX shell syntax (Dash and BusyBox), error-level ShellCheck, Python AST, LuaJIT text-only parsing, JSON, YAML, TOML and XML. Shell templates are parsed as authored; unresolved template lint/structured rendering, XML DTDs, fixtures, private inputs and generated products are excluded/deferred explicitly. Unsupported formats (including Nim/C/C++ semantic compilation, Perl compile-time code, AppArmor and nftables runtime/semantic checks) are not claimed checked. The same manually played job also checks repository skill frontmatter, portable `agents/metadata.yaml`, local resource links, Python script/fixture ASTs, Dash helper syntax and inert templates without executing the scripts. Failure diagnostics are reported, not source contents; successful checks are silent unless --summary is requested. This job does not enforce a new global formatting style or qualify native builds/installation.

For a specific affected file, optional local parsing uses already prepared tools. From the repository root, source the [session setup](../agent-development.md) first (without Git initialization for operator read-only work):

```sh
. .agents/skills/git-work-task/scripts/session.sh &&
    /usr/bin/python3 -I -B .agents/skills/preseed-tools/scripts/source_check.py path/to/file
```

Missing tools are reported; agents do not install them or run the full `--all` scope. Formatting is permitted locally on affected authored files only. No mandatory check phase.

### Full generation and acceptance (user only)

From the repository root, the user may run the production-input regeneration and static audit sequence after preparing an authorized isolated environment and private scratch:

```sh
python3 -B tools/validate_placeholder_registry.py --refresh
python3 -B tools/validate_placeholder_registry.py
make build
python3 -B tools/post_change_check.py
```

Development-only guidance excluded from source capture does not itself require regeneration. `make offline` builds an offline catalog/snapshot when needed; `make profile` is a separate interactive profile-management operation, not a mandatory validation gate. See the [operator validation contract](../../.agents/skills/preseed-tools/references/user-validation.md).

The reviewed build captures source bytes once and overwrites the same generated
files directly in `d-i/forky/` and `d-i/trixie/`. It creates no release or
publication directories. Both suite copies bind the same captured source
identity, bootstrap, manifest and payload. It does not rewrite classes, fragments, profiles,
APT settings or target assets, run tests, collect host inventories or switch a
served pointer. Do not hand-edit generated products or preseeds.

The full repository retains the developer placeholder JSON and its validation.
Runtime payloads omit only `catalog/placeholder-registry.json`; the complete
`placeholder-registry.tsv` remains authenticated runtime input for base-stage
staging and final owned-file diagnostics. The offline source snapshot uses the
same exclusion. See the current [installer configuration and source publication contract](../../.agents/skills/preseed-installer/references/source-contracts.md).

`make profile` first offers creation or deletion. Creation asks for filesystem,
desktop/server/both, optional Duo/Trio variants and a one-to-five-character host
name. Deletion lists registered profiles and removes selected host environments,
both suite classes and selection registrations after confirmation. Neither action
rewrites `repo.env` or creates per-file aliases. A
normal profile is protected while either corresponding Duo/Trio variant remains;
the command offers to include those variants and delete them first. Both actions
validate the complete candidate before writing, and support a no-write preview.
See [host profiles and installed policy](../../d-i/debian/hosts/README.md) and [storage ownership](../../.agents/skills/preseed-storage/SKILL.md).

`make offline` publishes one flat `offline/payload.tar.gz` containing the source
tree and `official.json`, `vendors.json`, `git.json` and `http.json`. Its private
ordinary-disk work directory comes from `DIR_OFFLINE_WORK` in the repository
contract; `OFFLINE_WORK_DIR` or the tool's `--work-dir` option overrides it.
It does not use the system temporary directory or host APT state. Catalog
completeness flags describe unresolved external metadata and dependencies;
successful serialization alone does not make an incomplete catalog complete.

The user's audit parses changed source as data, checks shell syntax and
ShellCheck errors, renders declared placeholders, and compares the current
source, archive, manifest, release receipt and both preseeds. Serialization and
syntax checks do not prove boot, storage preservation, package solving, GUI,
service, firewall or hardware behavior. Tests, fixtures, managed imports and
native checks remain unexecuted. Read [the execution boundary](../../docs/test-isolation.md).

## Roles and deployment

The suite preseed is `d-i/forky/preseed.cfg` or `d-i/trixie/preseed.cfg`. Boot
any supported d-i installer image and provide the selected preseed over HTTP,
HTTPS, or a local file. Select
exactly one desktop tier, or one or more server roles; pass explicit site,
network and host-profile classes. For example:

```text
classes=site/lab;role/desktop/base;network/dhcp;profile/desktop/btrfs-de
classes=site/lab;role/server/github-actions;role/server/gitlab-cicd;network/dhcp;profile/server/btrfs-srv-flex
```

Every server role lists OpenSSH server packages. Every concrete host profile
declares `SSH_SERVER_ENABLE`; on desktops, `true` also adds the suite-owned
SSH package fragment before pkgsel. `false` prevents SSH activation.
Encryption, driver branches and storage policy remain separate. All Btrfs roles
include CrowdSec. `TIMESHIFT_ENABLE=true` in a Btrfs host profile installs and
configures snapshots and managed GRUB-Btrfs; `false` installs neither.
Timeshift has no class selector. F2FS requires the explicit
`snapshots=none` exception; dualboot preservation is quarantined before partman.
Server accounts use Bash-only skeleton files. Only server DevOps receives
`.profile.d/71-devops-srv.sh`.

The mutable checkout products are not a live serving root. After the static
audit, an operator can review and activate one complete served tree with
`tools/release_pointer.py`; preview is the default and `--apply` is explicit.
The previous complete tree and transaction evidence are retained outside the
checkout for rollback. Flat suite URLs require active installers to finish
before switching the served tree; a pin mismatch stops acquisition safely.
See the [installation overview](installation-overview.md) and [security authority and recovery contract](../../.agents/skills/preseed-security/references/authority.md). No publishing, enrollment or deployment
is performed by repository generation or static inspection.

### Launcher navigation

Win+S opens Search Applications. Search uses the same visible GIO application
catalog and reviewed dispatch as the categorized main menu, and includes Back.
Win+Backspace cancels the focused fuzzel picker and returns to its previous menu
one step; it also returns from Search Applications to the main menu. Root menus
close when there is no parent. Win+Alt opens Computer Management, and Win+M opens
Spotify. Fuzzel owns the Back shortcut while its overlay has keyboard focus.

For current source owners, see [Calendar](../../.agents/skills/preseed-calendar/references/owner.md), [managed-network](managed-network.md) and [host profiles](../../d-i/debian/hosts/README.md). Preserve actual clock/popup, local calendar, credential and network policy contracts. Do not infer installed behavior from a historical record.
