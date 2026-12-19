# Archive and download management

[Repository overview](../../README.md)

> Detailed material migrated from the former root README. Historical incident descriptions, version/count claims and implementation descriptions are context, not verification of the current revision. Use the affected source and skill contract for development; run acceptance only as the operator.

Run `labmgmt` in your existing desktop terminal and select **Archive Manager**,
**Download Manager**, **YouTube Downloader** or **Telegram Fetch**. The first
two are compiled native Nim owners. They do not start a second managed GUI
terminal or weaken graphical session admission. YouTube retains the existing
managed yt-dlp implementation and its configuration/plugin menu.

`archive-manager` has an explicit native format registry with creation,
extraction, listing, verification and runtime codec availability reporting
(`archive-manager --formats`). It supports 7z/LZMA2, Fast-LZMA2, ZIP, RAR,
CPIO, TAR and all supported compound TAR filters; standalone gzip, bzip2,
bzip3, lrzip, LZ4, lzip, LZMA, lzop, rzip, XZ and Zstandard streams; Mozilla
LZ4 blocks; ZPAQ/ZPAQFranz; CB7/CBR/CBT/CBZ; and SquashFS and EROFS. EROFS supports standalone
image creation (LZ4/LZ4HC, Zstandard, DEFLATE, MicroLZMA or plain),
inspection, full data verification and mount-free extraction. Prepared APK,
DOCX, EPUB, JAR, ODT, OXT, XPI, SNAP and FB2/FBZ containers can be repacked;
this is not application compilation, document generation or package signing.
RAR creation requires the installed proprietary RAR encoder. Unrecognized
formats can be explicitly opened with 7-Zip or libarchive. Compound suffixes
are suggested before single-stream suffixes, and the operator can override
that suggestion. AES-256 7z/ZIP and symmetric OpenPGP encryption remain
available without passwords in argv or saved configuration. Extraction rejects
links, special files, and unsafe publication; split-volume and automatic nested
extraction remain unsupported. See `docs/native-archive-formats.md` for the
format/codec contract and target acceptance checklist.

`download-manager` supports HTTP(S) files, local .torrent files and BitTorrent
v1/hybrid magnets via the packaged aria2 engine. A bounded embedded LuaJIT
policy controls transfer tuning. It accepts an existing user-owned, non-shared
writable directory in the account's home or on an actual mounted volume under
`/run/media/<account>/`. It refuses system paths, symlink components, traversal,
unmounted media directories and nested mount crossings. It uses a private
same-filesystem workspace, no-overwrite publication, and preserves nonempty
failed workspaces for manual recovery; resumable-job management and v2-only
torrents are not implemented. Filesystems that cannot enforce private staging
permissions are rejected.

Both owners require Linux Landlock ABI >= 3, enabled in the existing GRUB
security policy. The archive engine additionally denies socket creation. A
failed kernel admission never falls back to unconstrained execution. The user runs
`python3 -B tools/nim_compile_test.py --owner archive-manager --owner download-manager --no-install-deps --verbose --strict-diagnostics`
on the target build host before deployment. See `docs/native-transfer-migration.md`
for the validation status and migration limitations.

For a quieter terminal, add `--hide-gcc-warnings` (also works with
`--verbose`). It suppresses individual GCC warning messages only in the
terminal; GCC warning collection, counts, invocation logs, report files,
compiler errors and `--strict-diagnostics` remain intact. In verbose quiet
mode GCC errors are summarized after the owner completes.

The managed qBittorrent desktop entry starts the native Nim `labwc-qbittorrent`
owner in a session service. Its shared native supervisor owns the authenticated
lease, namespace pin, peer-port updates and cancellation; the payload gate owns
the filtered session and system D-Bus endpoints. The former Python launcher,
namespace adapter and argument sealer are test-only references. It requires a mounted `/run/media/<user>/bittorrent` volume before
creating storage or its private profile; missing media fails the launch.
The launcher's TCP/UDP listener, both kernel DNAT forwards and the selected desktop role's
firewall overlay use the profile's `LABWC_QBITTORRENT_PORT`. Ports are canonical
decimal integers in `1024..65535`; the default is `50309`. The current P15s
profile selects `50308`. Forward both TCP and UDP from the router to the same
selected port on the system's LAN address.

qBittorrent runs in a private Bubblewrap network with an install-rendered
static private address, `10.203.0.194` on `eth0` by default. Its subnet, interface
names and reserved slot (48 in the default policy) come from `hosts/installer/identity.env`.
The launcher selects the active IPv4 Internet route, excludes loopback and
Tailscale, and pins kernel-routed outbound traffic and both host peer listeners
to that route's source address. Both forwards must succeed before the payload
starts. An explicit readiness gate prevents payload execution on startup-pipe
EOF; failed setup also kills the pinned namespace. A bounded startup lock
serializes concurrent first launches, and later requests use the existing
application's local IPC socket.
The installer renders the complete native qBittorrent configuration into the
root-owned `/etc/qbittorrent/qBittorrent.conf.d/10-security.conf`
asset, including `Session\BlockPeersOnPrivilegedPorts=true`, the selected peer
port, storage paths, and the private `eth0` namespace binding. The launcher only
validates and copies that rendered file into the persistent profile before a new
instance; it does not render or merge native qBittorrent keys at runtime. A
ten-second route-loss grace period lets the pinned lease survive a short carrier
or USB adapter recreation while still revoking it for a route replacement or
prolonged outage.
Relaunch after changing the route or VPN. Router forwarding works when the
Internet route uses the router connection; a VPN route needs forwarding at its
own public endpoint. This forwarding contract requires IPv4. DNS uses an extra
dnsmasq loopback listener, which caches queries and sends misses to Stubby
for authenticated DoT and DNSSEC validation. DHT, PeX, LSD, automatic port mapping and the Web UI remain disabled;
HTTPS tracker certificates are checked and normal tracker failover is used.

Managed qBittorrent launches use Qt's built-in Fusion style to avoid the supplied
Adwaita focus-paint crash. Its direct and Bubblewrap AppArmor profiles share the
same runtime grants for read-only disk classification metadata in sysfs,
account-owned process metadata and account-owned terminal I/O. Mounted torrent
storage needs no raw block-device access. Disk devices and writable sysfs are
not exposed to the torrent payload. The root network service constructs veth
interfaces through netlink; it does not use a TUN/TAP device.
