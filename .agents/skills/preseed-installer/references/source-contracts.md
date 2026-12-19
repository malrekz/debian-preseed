# Installer configuration and source publication

Read the specific path, membership, placeholder or phase contract for the changed owner.

## Configuration ownership

| Authored input | Authority |
|---|---|
| `d-i/debian/repo.env` | Repository defaults and shared parent-derived relative DIR_* roots |
| `d-i/debian/hosts/installer/runtime.env` | Installed-system paths, state and policy |
| `d-i/debian/hooks/installer/di.env` | d-i-only mounted target, temporary/runtime state, phase hooks, partman and logs |
| `hosts/profiles/`, `hosts/themes/` | Validated policy/overrides and appearance/marker data, not path roots |

Keep supported variable configuration in its owning contract. Stable internal filenames, fixed executable paths and documented Debian/FHS/interpreter/package/AppArmor/systemd interfaces may be local constants. Do not duplicate shared roots, add FILE_* inventories, introduce aliases for every leaf, embed developer-machine paths, replace supported suite/profile/site choices or expose secrets.

Preseed, bootstrap and common adapters share the restricted AWK `source_load_repo_env` parser; reject executable syntax, unknown/duplicate/missing keys, undefined parents and unsafe relative paths. Never source/eval repo.env or load it on target. Installed programs receive concrete rendered configuration and never source installer input files. Keep credentials in protected inputs; indexes/configuration are public data.

## Runtime paths and renderer

- runtime.env is the single parent-first installed-path contract. Derive children from the nearest canonical parent; no repeated paths or aliases of aliases. After entering target use target-relative values, not a second mount prefix.
- Fixed standard roots: /etc, /bin, /sbin, /lib, /lib64, /usr, /var, /run, /tmp, /dev, /proc, /sys, /boot, /home, /root, /opt, /srv, /pool, /data. /usr owns binary, library, library-execution and share children; /usr/local owns project binary, administrative, library, library-execution and share trees. Distinguish /usr/libexec and /usr/local/libexec. GTK/XKB, Debian Python, unversioned project Python, Perl and hardware tuning each have one canonical root. Package, systemd, AppArmor, firstboot, installer state, logging, D-Bus, language and component subtrees derive from canonical parents.
- Derive process search paths in the consuming wrapper, not redundant aliases. Repository roots for target-side trees are acquisition paths, never installed roots. Keep installer-only state out of installed configuration.
- All project-owned target path tokens (`__INSTALLER_PATH_*__`) resolve once at the shared target-publication boundary from validated runtime.env. Apply to systemd units, wrappers, Python/Perl, desktop entries and AppArmor. Reject unresolved tokens; no ad-hoc substitutions, second renderer or replacement with literals just to satisfy a checker. AppArmor metadata does not redefine paths. Existing staging canonicalizes legacy absolute destination spellings; new callers pass canonical variables directly, exact package/FHS interfaces remain documented.

## Membership and affected consumers

Build captures physical root-relative source members (including .tmpl suffix), validates repository configuration and generates catalog/compiled/source-members.tsv; APT staging uses apt-assets.tsv. These indexes are membership data, not exported environment variables or authored path authority.

Resolve dynamic members against captured membership at the owning loader/publication boundary; preserve containment, direct-file, template, identity, ownership and mode checks. Diagnostic labels name actual physical root-relative member and line, remain advisory and never fetch or change successful operations into failures.

For a moved path or configuration/member change, inspect affected producers, consumers, renderers, hooks, payload/member lists, generated products and source labels. Cover relevant shell/Dash, Perl/Python/native, systemd, AppArmor, Waybar/Labwc, preseed/late-command, target-hook, assets and source fixtures. Replace stale variables and duplicate roots, update regression source, preserve phase/target boundaries and identify deferred generated products. Completion requires actual consumers to use the canonical contract.

## Placeholder registry

Every production input change invalidates the fingerprint. catalog/placeholder-registry.json and catalog/placeholder-registry.tsv are user-maintained products; preserve bytes.

- Before adding/moving scalar, path, theme marker or application grammar tokens, identify validated producer, exact consumers, phase, publication kind, syntax and final-target assertion. Edit authored source-family declarations consumed by tools/validate_placeholder_registry.py; no authority by matching spelling/search. Preserve required/fail-closed/final-target absence rules.
- Paired double underscores are reserved for real renderer tokens or declared language/package grammar. Use ordinary identifiers for internal sentinels, states and temporary names. Never invent scalar producers, hide/split tokens, relax parsing or extend global allowlists to suppress diagnostics.
- Operator refreshes and independently validates the registry, then runs the pure serializer and changed-file audit. No forged fingerprints or hand-edited products.

## d-i portability and build boundary

- d-i is restricted BusyBox/udeb. External stat is absent: never invoke it in preseed/bootstrap/early/base/late/finish, sourced modules, subshells or substitutions. Do not install/copy it or change PATH for it. Use canonical `installer_metadata_value PATH FIELD` from scripts/common/lifecycle.sh (also in bootstrap); explicitly check failure, type, ownership and mode. Single-hard-link requirement only for suitable non-directory objects, never directories. No GNU-only find options. A mounted-target path is still d-i context unless using the established target execution boundary.
- The external metadata executable guard in tools/check_shells.py covers installed shell helpers and embedded target snippets too. Use existing target GNU find single-path contract or native Python/Perl metadata APIs in target context. Native stat/lstat/fstat APIs and /proc/stat are not prohibited. Keep the restricted BusyBox fixture without external stat. User checks rendered preseeds and portability.
- Pure build overwrites only d-i/{forky,trixie}/{payload.tar.gz,payload.manifest,source.sh,receipt.json,support-matrix.json,preseed.cfg}; common.cfg, classes, fragments and suite/family APT trees are authored. tools/build.py excludes AGENTS.md/AGENTS.override.md during member capture; tools/validate_placeholder_registry.py excludes the same during source walk. .agents/, inert skill templates and root docs are outside captured sources. Preserve equivalent direct staging and registry exclusions. Never execute generation as an agent.
