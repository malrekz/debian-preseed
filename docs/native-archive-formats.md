# Archive Manager: expanded native format adapters

> Source/operating reference only; read the affected section. Follow root AGENTS.md. Optional scoped non-executing syntax/lint/format checks are allowed; operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

This iteration continues the native transfer tarball rather than the retired
Python compz implementation. The installed owner remains `archive-manager`,
launched in the current `labmgmt` terminal. No unrelated desktop subsystem or
Download Manager policy is redesigned.

## Registry and codec contract

`archive_formats.nim` is the format/alias registry; `archive-manager.nim` owns
TUI orchestration and explicit argument vectors, not compression algorithms.
`archive_mozlz4.c` implements Mozilla's 8-byte magic, little-endian 32-bit
uncompressed length and raw LZ4 block using liblz4. The worker bounds both
compressed and decompressed allocations (256 MiB uncompressed), rejects invalid
headers and incorrect decoded sizes, and writes binary output only to stdout.
Mozilla LZ4 is a different physical format from a standard LZ4 frame. No Python
runtime, shell command construction, runtime downloads or codec auto-install
is used by the manager. The two auto-detect fallbacks use established engines.

| Format | Create | Extract / list / verify engine |
| --- | --- | --- |
| 7z, FLZMA2, ZIP | pinned authenticated 7zz | 7zz |
| CB7 (CP7 alias), CBZ | 7zz with explicit 7z or ZIP format | 7zz |
| RAR, CBR | Debian `rar` (non-free) | `unrar`, or pinned 7zz if unavailable |
| TAR, CBT, CPIO newc | libarchive bsdtar | libarchive bsdtar |
| TAR + bzip2, gzip, LZ4, lzip, LZMA, lzop, XZ, Zstandard | bsdtar filters | bsdtar filters |
| TAR + bzip3, lrzip, rzip | private TAR intermediate plus explicit codec | explicit codec, then bsdtar |
| bzip2, bzip3, gzip, LZ4, lzip, LZMA, lzop, XZ, Zstandard | single-file codec, stdout to exclusive staged file | matching codec; no member table |
| lrzip, rzip | seekable single-file codec, explicit staged output | matching codec; no member table |
| mozlz4/jsonlz4/baklz4 | native liblz4 worker | native liblz4 worker; no member table |
| ZPAQ, ZPAQFranz | `zpaq`, `zpaqfranz` | corresponding journal reader/test |
| EROFS | `mkfs.erofs` (LZ4, LZ4HC, Zstandard, DEFLATE, libdeflate, MicroLZMA or plain) | `fsck.erofs` / `dump.erofs` |
| SquashFS | `mksquashfs` | `unsquashfs` |
| SNAP | prepared tree with meta/snap.yaml, unsigned SquashFS | `unsquashfs` |
| APK, DOCX, JAR, OXT, XPI | Info-ZIP repack of prepared tree | 7zz |
| EPUB, ODT | Info-ZIP, stored first mimetype entry, remaining tree | 7zz |
| FBZ | ZIP of a single .fb2 file | 7zz |
| Other supported containers | not promised; choose native reader fallback | 7zz or libarchive auto-detection |

Canonical output extensions use standard names such as `.tar.bz3`, `.tar.gz`,
`.tar.lrz`, `.tar.lz`, `.tar.lzo`, `.tar.rz`, `.tar.zst`. The registry recognizes
long equivalents (`.tar.bzip3`, `.tar.gzip`, `.tar.lrzip`, `.tar.lzip`,
`.tar.lzop`, `.tar.rzip`, `.tar.zstd`) and common short aliases. `.cp7` is a
compatibility alias for `.cb7`, not a separate compression algorithm.
ZPAQFranz writes `.zpaq` (the same archive family); `.zpaqfranz` and the
requested `.zpaqfranq` spelling select the Franz reader. Whether a historical
codec accepts an unusually named file is subject to that codec; rename it to
its canonical extension or use the manual reader selection if needed.

EROFS creates standalone images from an admitted source directory. The first
compatible LZ4 choice favors random read performance; other algorithms are
selected explicitly and require support in the installed erofs-utils build.
The canonical extension is `.erofs` (also `.erofs.img`); generic `.img` files
can be opened by selecting EROFS manually. Creation normalizes image ownership
to root and omits xattrs; extraction is unprivileged, omits xattrs and uses the
same audited private-stage publication as the other archive formats. Listing
shows superblock information and root directory contents. Verification uses
`fsck.erofs --extract` without writing output. Neither extraction nor inspection
mounts the image; no FUSE, external blob device, incremental image or Android
sparse-image conversion is provided. Filesystem images with links, special
files or unsupported metadata may be rejected by the existing safety policy.

Package repack is not a package builder. Input must already contain the package
structure. APK/DOCX/XPI checks are shallow structural checks, not schema,
application, signing, or installability validation. EPUB and ODT have their
required mimetype ordering/storage handling. Repacking signed APK, JAR, XPI or
other signed content may invalidate its signature; no signing is performed.
Additional ZIP aliases (XLSX/PPTX, ODS/ODP, WAR/EAR) are readable as containers,
not separate package builders. `--formats` reports whether the expected engine
file exists; it does not prove codec functionality or license entitlement.
RAR's encoder is proprietary and was already selected in the desktop profiles.
ZPAQ encryption is not exposed because the available CLI passes secrets in argv.
7z/ZIP AES-256 and OpenPGP encryption remain available via terminal passwords.

## Security and performance

The existing Linux Landlock ABI >= 3 admission, seccomp socket denial, trusted
engine ownership, restricted environment, signal forwarding and resource
limits remain mandatory. No unconfined fallback. stdout redirection is selected
by the supervisor (exclusive descriptor-relative creation, or /dev/null for
stream verification). ZIP repacks may use the admitted input directory as
child cwd but writes remain limited to the stage. For extraction all engines
use a dedicated payload subtree. Any intermediate TAR is removed before
publication; the supervisor requires exactly that one output subtree, audits
ownership, file types, hardlinks, set-ID bits, count/depth and size, then uses
`renameat2(RENAME_NOREPLACE)` from stage to destination. Existing destination
files are not overwritten. The prior download destination policy is unchanged.

Standard TAR filters use libarchive directly; ordinary raw streams use direct
output, not memory copies or an intermediate file. bzip3, lrzip and rzip TAR
workflows intentionally use private, seekable intermediate files for reliable
codec integration. Those workflows need additional disk space. Mozilla's legacy
block format is necessarily bounded in memory. Worker parallelism is capped at
four where explicitly supported; no throughput benchmark is claimed.

The current conservative source/extraction policy refuses symlink/hardlink,
special-file and mounted-subtree inputs, and refuses links/special entries in
published output. This means some valid filesystem images or real-world
packages cannot be extracted unchanged. No general split-volume support,
recursive nested extraction, live aggregate quota, complete filename-display
sanitization or atomic archive editing is claimed. A failed operation may retain
its private workspace for diagnosis. Listing is not integrity verification;
stream tests decode, journal/7zz/RAR tests use their own integrity commands,
and TAR/CPIO/SquashFS verification extracts and audits into private staging.
Formats without checksums cannot provide end-to-end cryptographic integrity.

## Production integration and validation

Both desktop-suite base/medium/full selections include the archive codec tools.
The archive owner adds liblz4 to the existing native compiler pkg-config and
Debian development package inventory; the publisher stages the registry and C
worker and includes them in the native cache fingerprint. The manual compile
tool derives dependencies from that same compiler inventory.

Use the repository's controlled isolated fixture boundary for runtime tests.
For manual user compile-only acceptance on an approved Debian development checkout:

```
python3 -B tools/nim_compile_test.py --owner archive-manager --owner download-manager --no-install-deps --verbose --strict-diagnostics
```

On an isolated non-root target with the installed codecs and enabled Landlock,
run `archive-manager --formats` to check availability. Round-trip each writer
against an independently generated archive and compare hashes; exercise files
with spaces, empty files, nested directories, extension aliases, wrong
passwords, corrupted/truncated inputs, malicious traversal/link/special entries,
intermediate-file collisions, no-overwrite publication, full disks, signals,
and mounted removable media. Verify EPUB/ODT ZIP mimetype entry order/method
with an independent ZIP parser. Test ZPAQFranz-created `.zpaq` in its own reader.
Test real EROFS, SquashFS and SNAP images and document any rejected filesystem features.
The source regression fixture checks registry/dependency closure and defines
Mozilla LZ4 independent fixture and round-trip tests plus output-publication
adversarial cases. These native tests require the approved isolated environment.

The editing container is not a Nim 2.4.2 / GCC 16.2.0 target and cannot establish
target Landlock admission. Source-level checks and deterministic installer
serialization are separate evidence. No successful full codec matrix, installed
runtime or performance benchmark is asserted.

### Recorded continuation checks

The continuation source audit checked 55 canonical/requested suffix spellings,
all three EROFS command paths, native compiler/publisher module closure, all six
desktop profile package selections, changed Python syntax, strict GCC C17
syntax of the guard and Mozilla LZ4 worker, and the publisher shell syntax.
The placeholder registry refreshed and checked with 3,626 production entries.
The deterministic suite build completed with 2,920 members per payload; both
payloads were independently opened and the six native transfer source files
were compared byte-for-byte against the checkout. The previous complete
source tarball was compared against this tree: no source files were removed.
No native compiler, EROFS engine round-trip, or installed sandbox execution
was claimed by these static checks. The new isolated EROFS fixture covers
LZ4, LZ4HC, plain images, nested files, spaces, empty files, verification,
listing and extraction; it is not evidence of a test that has already run.

Reference CLI contracts consulted:
- https://manpages.debian.org/trixie/erofs-utils/mkfs.erofs.1.en.html
- https://manpages.debian.org/trixie/erofs-utils/fsck.erofs.1.en.html
- https://manpages.debian.org/trixie/erofs-utils/dump.erofs.1.en.html
- https://erofs.docs.kernel.org/en/latest/mkfs.html
- https://manpages.debian.org/trixie/libarchive-tools/bsdtar.1.en.html
- https://manpages.debian.org/trixie/zpaq/zpaq.1.en.html
- https://manpages.debian.org/unstable/rzip/rzip.1.en.html
- https://manpages.debian.org/unstable/lrzip/lrzip.1.en.html
- https://manpages.debian.org/trixie/squashfs-tools/unsquashfs.1.en.html
