# Native transfer migration: validation and rollout notes

> Source/operating reference only; read the affected section. Follow root AGENTS.md. Optional scoped non-executing syntax/lint/format checks are allowed; operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

This source migration replaces the legacy compz workflow and the HTTP/BitTorrent
Python download workflows with native Nim TUI owners, integrated into the existing
native compiler and target publication paths. Maintained codec/protocol engines
remain subprocesses; this is not a new archive parser or BitTorrent implementation.
LuaJIT evaluates an embedded, bounded download tuning policy with no Lua libraries.
YouTube remains the existing yt-dlp workflow; the labmgmt entry runs in the current
terminal rather than asking the graphical managed-session dispatcher to launch a
second terminal. Telegram remains a separate menu action.

## Security and behavior

The shared C guard uses Linux openat2, account identity and mount checks, a private
0700 destination-relative workspace, mandatory Landlock ABI >= 3, a restricted
child environment and descriptor-relative no-replace publication. Archive workers
are additionally denied socket creation. This avoids the failing Bubblewrap /usr
mount operation. The new boundary is not equivalent to a full mount namespace or
the retired compz AppArmor profile; review the target threat model before release.
Directories and mount roots must be owned and not group/world writable; symlink
components and unexpected mount crossings are refused. A filesystem unable to
provide the required private staging or no-replace operation fails closed.

Archive Manager's expanded format registry and native Mozilla LZ4 worker are
now described in `native-archive-formats.md`. The format adapters cover the
requested standard archives, single-file compression streams, compound TAR
filters, comic containers, prepared package containers and SquashFS. RAR
creation requires the existing proprietary encoder. 7z and ZIP support AES
encryption; OpenPGP symmetric envelopes use GnuPG. Safe extraction still
rejects links and special files; split-volume creation, nested batch extraction
and universal file-format support are not promised. Download operations use
aria2 for HTTP(S), local torrents and v1/hybrid magnets; v2-only torrents are not
supported. The old queue/history/resume-management UI is not reproduced. Failed
jobs can leave a private workspace for diagnosis. Post-operation tree limits do
not provide a live aggregate quota. Third-party terminal output is not completely
sanitized. No performance benchmark is claimed.

## Evidence and outstanding target validation

The editing environment is an isolated ChatGPT container, not the target Debian
host. GCC 14.2 syntax checks of the shared guard and a compiled C fixture were
performed; non-root destination policy, symlink rejection, no-overwrite publication
and fail-closed sandbox behavior were checked. A standalone GnuPG round trip with
the selected S2K settings worked, not a full sandboxed archive-manager round trip.
The native compilation inventory resolves both owners. Python AST and shell syntax
checks and deterministic placeholder-registry generation are source-level checks.
Nim 2.4.2, GCC 16.2, GTK 4.24, LuaJIT development dependencies and the full codec
and protocol engines were not available in this container. Its outer syscall policy
also prevents successful Landlock admission. No end-to-end target build, actual
Wayland session, successful archive or torrent sandbox operation, or installer boot
is verified. This is a source implementation candidate, not an accepted release.

On an explicitly approved Debian development checkout, the human developer compilation
helper can check both new owners without installing dependencies:

```
python3 -B tools/nim_compile_test.py --owner archive-manager --owner download-manager --no-install-deps --verbose --strict-diagnostics
```

Then use a disposable target fixture under the repository isolation rules to test
round trips for every advertised format, password failures, malicious archive paths,
links and special entries, disk exhaustion, interrupted operations, local HTTP(S),
torrent and magnet transfers, mounted removable media, restrictive filesystem
failures and the real labmgmt session. Complete the full native matrix and installer
publication validation before deploying. No live system was modified or published.

The first migration iteration regenerated both suite products. See the expanded
archive-format validation record for this follow-up.
