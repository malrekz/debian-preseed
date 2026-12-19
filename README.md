# Debian Forky and Trixie unattended installation

Preseed, shared installer code and managed target configuration for Labwc desktops and headless servers. Forky and Trixie have separate authored classes, fragments and APT policies; implementation is shared in `d-i/debian/`.

**Installation can repartition disks.** Review the selected physical host, disk identities, role/class selection and protected credentials before deployment. Current source and generated product equality do not qualify an installation; the operator performs acceptance.

## Source layout

| Path | Ownership |
|---|---|
| `d-i/{forky,trixie}/classes/`, `fragments/`, `hooks/target/etc/apt/` | Suite/role package and archive policy |
| `d-i/debian/repo.env`, `hosts/installer/`, `hosts/profiles/` | Repository roots, runtime path contract and host profiles |
| `d-i/debian/hooks/installer/`, `scripts/` | Installer phases and shared/native implementation |
| `d-i/debian/hooks/target/` | Authored target policy and assets |
| `d-i/debian/tests/`, `tools/` | User-operated validation, fixtures and generation |
| `.agents/`, `AGENTS.md` | Development only; never installed |

## Development

Follow [AGENTS.md](AGENTS.md). See [Agent-neutral development](docs/agent-development.md) for initialization, scratch, portable skills and optional collaboration. Use the affected skill and [scoped commands](.agents/skills/preseed-tools/references/development-commands.md); do not load this README or the reference collection as startup context. Publish source incrementally to `work`. Only the operator merges, generates and accepts releases.

## Operational reference

- [Installation overview and network sharing](docs/reference/installation-overview.md)
- [Installer implementation and source ownership](docs/reference/installer-layout.md)
- [Archive and download management](docs/reference/archive-downloads.md)
- [Managed private networking, application firewall and D-Bus](docs/reference/managed-network.md)
- [Proxy limits and transport diagnostics](docs/reference/proxy-transport.md)
- [Installed Codex identity and authentication](docs/reference/installed-codex.md)
- [Operator build, verification, roles and deployment](docs/reference/operator-workflow.md)

For larger source READMEs, use the [section index](docs/development-reference-index.md), not a full read.

Additional focused references: [host profiles](d-i/debian/hosts/README.md), [deployment cache](docs/deployment-cache.md), [native archive formats](docs/native-archive-formats.md), [test isolation](docs/test-isolation.md). Dated migration/audit documents are historical evidence, not current implementation or acceptance authority.

## Build and source verification (manual user only)

The six generated files per suite (`preseed.cfg`, `source.sh`, `payload.tar.gz`, `payload.manifest`, `receipt.json`, `support-matrix.json`) form one release. Do not mix generations or edit generated products by hand. See [operator workflow](docs/reference/operator-workflow.md) for regeneration, verification, class selection and rollout.

[GitLab CI](.gitlab-ci.yml) is optional and human-only: create a web pipeline for the selected branch, then explicitly play `source-syntax`. No automatic pipeline or runner execution on pushes, merge requests, merges or schedules. The job checks authored syntax and skill-bundle structure, not native builds or installation.
