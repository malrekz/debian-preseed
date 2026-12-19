#!/usr/bin/python3
"""Installer-only compiler for authenticated repository-owned Nim helpers.

Invoked inside the target chroot in a freshly published root-owned private
workspace. No APT, network, boot/service operations or external downloads.
"""
import ast
import ctypes
import contextvars
import functools
import hashlib
import hmac
import json
import re
import shlex
import tempfile
import os
from pathlib import Path
import platform
import stat
import struct
import subprocess
import sys
import types
from unittest.mock import patch

RUNNER = 'waybar-reference'
FIXED_UUID = '0123456789ab4def8123456789abcdef'
MAX_ARTIFACT = 16 * 1024 * 1024
MAX_CACHE_RECORD = MAX_ARTIFACT + 256
LOCAL_CACHE_BUDGET = 256 * 1024 * 1024
LOCAL_CACHE_ENTRIES = 128
# Bump when an existing binary no longer satisfies the fresh-build admission
# contract, even if its sources and compiler arguments have not changed.
CACHE_ADMISSION_REVISION = b'native-owner-admission-v2'
CACHE_ROOT = Path('__INSTALLER_PATH_DIR_VAR_LIB__/installer-native-cache-v1')
HEX = re.compile(r'[0-9a-f]{64}')

# These owners publish non-executable development artifacts only.
APPEARANCE_CANDIDATES = {
    'appearance-capture': 'capture',
    'appearance-cli': 'cli',
    'appearance-greeter': 'greeter',
    'appearance-worker': 'worker',
    'appearance-editor': 'editor',
    'appearance-wallpaper': 'wallpaper',
    'appearance-extension': 'extension',
}
HARDWARE_OWNERS = {
    'hardware-broker': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/hardware-tuningd',
    'hardware-worker': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/hardware-tuning-worker',
    'hardware-policy': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/hardware-tuning-policy',
    'hardware-nvidia': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/nvidia-tuning-policy',
    'hardware-client': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-hardware-tuning',
    'hardware-config': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/hardware-tuning-config',
}
HARDWARE_DEFINES = {
    'hardware-worker': 'hardwareWorker',
    'hardware-policy': 'hardwarePolicyOwner',
    'hardware-nvidia': 'hardwareNvidiaBootstrap',
}
# One ABI inventory for ordinary/native hardware compilation and artifact keys.
NATIVE_PKGCONFIG = {
    'archive-manager': ('liblz4',),
    'download-manager': ('luajit',),
    'managed-network-validate': ('luajit',),
    'managed-network-ctl': ('luajit',),
    'managed-veth-broker': ('luajit', 'libbpf', 'libnftables'),
    'payload-gate': ('luajit',),
    'torrent-storage': ('glib-2.0',),
    'managed-lease': ('glib-2.0', 'luajit'),
    'podman-acquire': ('luajit',),
    'tomat-surface': ('gtk4-layer-shell-0', 'gtk4'),
    'tomat-config': ('luajit',),
    'tomat-hook': ('tomlplusplus',),
    'session-discover': ('gio-unix-2.0', 'luajit'),
    'session-dispatch': ('gio-unix-2.0', 'luajit'),
    'app-launcher': ('gio-unix-2.0', 'luajit'),
    'waybar-events': ('gio-unix-2.0',),
    'gvfs-monitor': ('gio-unix-2.0',),
    'power-profiles-adapter': ('gio-unix-2.0',),
    'waybar-state-writer': ('gio-unix-2.0',),
    'power-profile-menu': ('gio-unix-2.0',),
    'management-menu': ('gio-unix-2.0',),
    'maintenance-menu': ('gio-unix-2.0',),
    'ai-menu': ('gio-unix-2.0',),
    'ai-action': ('gio-unix-2.0',),
    'digital-assets-menu': ('gio-unix-2.0',),
    'firewall-menu': ('gio-unix-2.0',),
    'network-scan-menu': ('gio-unix-2.0',),
    'bluetooth-menu': ('gio-unix-2.0',),
    'podman-menu': ('gio-unix-2.0',),
    'adb-menu': ('gio-unix-2.0',),
    'waybar-popup': ('gio-unix-2.0',),
    'remote-desktop-menu': ('gio-unix-2.0',),
    'network-control-menu': ('gio-unix-2.0',),
    'users-groups-menu': ('gio-unix-2.0',),
    'desktop-session': ('gio-unix-2.0',),
    'terminal': ('gio-unix-2.0',),
    'main-catalog': ('gio-unix-2.0',),
    'main-launch': ('gio-unix-2.0',),
    'desktop-favorite': ('gio-unix-2.0',),
    'main-ui': ('gio-unix-2.0',),
    'fuzzel-frontend': ('gio-unix-2.0',),
    'brightness': ('gio-unix-2.0',),
    'output-monitor': ('libudev',),
    'output-engine': ('gio-unix-2.0', 'libudev'),
    'sandbox-supervisor': ('glib-2.0', 'luajit'),
    'torrent-launcher': ('glib-2.0', 'luajit'),
    'configured-supervisor': ('glib-2.0', 'luajit'),
    'hardware-client': ('gio-unix-2.0',),
}

APPEARANCE_PKGCONFIG = {
    'appearance-cli': ('gio-unix-2.0',),
    'appearance-editor': ('gtk4',),
    'appearance-extension': ('luajit',),
}


# Native calendar owners keep their source hierarchy; unlike the flat
# appearance closure, imports and C header paths are preserved exactly.
CALENDAR_CANDIDATES = {
    'calendar-coordinator': ('calendar/coordinator_main.nim', 'coordinator', ('glib-2.0',)),
    'calendar-ui': ('calendar/gtk_client.nim', 'ui', ('gtk4',)),
    # The layer-shell Wayland symbol interposer must load before GTK/Wayland.
    'calendar-popup': ('calendar/popup_main.nim', 'popup', ('gtk4-layer-shell-0', 'gtk4')),
    'calendar-popup-control': ('calendar/popup_control.nim', 'popup-control', ()),
    'calendar-network': ('calendar/network_main.nim', 'network', ('libcurl', 'gio-2.0', 'libsecret-1', 'libical', 'libxml-2.0')),
    'calendar-calix': ('calendar/calix_main.nim', 'calix', ('glib-2.0', 'sqlite3')),
    'calendar-notifier': ('calendar/notification_main.nim', 'notifier', ('gio-2.0',)),
    'calendar-phone': ('calendar/phone_main.nim', 'phone', ('libcurl',)),
    'calendar-sound': ('calendar/sound_main.nim', 'sound', ()),
    'calendar-extension': ('calendar/extension_main.nim', 'extension', ('luajit',)),
    'calendar-provision': ('calendar/provision_main.nim', 'provision', ('glib-2.0',)),
}
# Web-app registry and WPE engine are separate native owners.
WEBAPP_CANDIDATES = {
    'webapp-cli': ('web-apps/cli_main.nim', 'labwc-webapp', ('luajit', 'gio-2.0', 'glib-2.0', 'gobject-2.0', 'libpng', 'libjpeg', 'libwebp')),
    'webapp-manager': ('web-apps/manager_main.nim', 'labwc-webapp-manager', ('gtk4-layer-shell-0', 'gtk4', 'luajit', 'gio-2.0', 'glib-2.0', 'gobject-2.0', 'libpng', 'libjpeg', 'libwebp')),
    'webapp-runtime': ('web-apps/runtime_main.nim', 'labwc-webapp-runtime', ('wpe-webkit-2.0', 'wpe-platform-2.0', 'wpe-platform-wayland-2.0', 'gio-2.0', 'glib-2.0', 'gobject-2.0')),
}
WEBAPP_FEATURE_OWNERS = frozenset({
    'managed-network-validate', 'managed-network-ctl', 'managed-veth-broker',
    'app-launcher', 'session-discover', 'session-dispatch',
    'sandbox-supervisor', 'payload-gate', 'waybar', 'waybar-status',
})
WEBAPP_FLAT_INPUTS = {
    'session-dispatch': (
        'native_webapp_identity.nim', 'native_webapp_identity_glib.c',
        'native_webapp_literal.nim', 'native_webapp_preferences.nim',
        'native_webapp_registry.nim', 'native_webapp_registry_fs.c',
        'native_webapp_control_ipc.nim',
    ),
    'app-launcher': (
        'native_webapp_identity.nim', 'native_webapp_identity_glib.c',
        'native_webapp_literal.nim', 'native_webapp_preferences.nim',
        'native_webapp_registry.nim', 'native_webapp_registry_fs.c',
        'native_webapp_control_ipc.nim', 'native_webapp_prepare.nim',
    ),
    'sandbox-supervisor': (
        'native_webapp_identity.nim', 'native_webapp_identity_glib.c',
        'native_webapp_literal.nim', 'native_webapp_preferences.nim',
        'native_webapp_registry.nim', 'native_webapp_registry_fs.c',
        'native_webapp_runtime_policy.nim', 'native_webapp_control_ipc.nim',
        'native_webapp_supervisor.nim',
    ),
}
HIERARCHICAL_CANDIDATES = {**CALENDAR_CANDIDATES, **WEBAPP_CANDIDATES}
CALENDAR_MIN_ABI = {'gtk4': '4.10', 'glib-2.0': '2.68', 'gio-2.0': '2.68',
                    'libcurl': '7.85', 'libical': '3.0.20', 'libxml-2.0': '2.9.14',
                    'luajit': '2.1', 'gtk4-layer-shell-0': '1.0.4', 'sqlite3': '3.31',
                    'wpe-webkit-2.0': '2.54', 'wpe-platform-2.0': '2.54',
                    'wpe-platform-wayland-2.0': '2.54'}


# Debian development packages that provide the compiler's pkg-config ABIs.
# The manual build tool reads this literal table without importing the recipe.
PKGCONFIG_PACKAGES = {
    'tomlplusplus': 'libtomlplusplus-dev',
    'gio-unix-2.0': 'libglib2.0-dev',
    'gio-2.0': 'libglib2.0-dev',
    'glib-2.0': 'libglib2.0-dev',
    'gobject-2.0': 'libglib2.0-dev',
    'libudev': 'libudev-dev',
    'libbpf': 'libbpf-dev',
    'libnftables': 'libnftables-dev',
    'gtk4': 'libgtk-4-dev',
    'gtk4-layer-shell-0': 'libgtk4-layer-shell-dev',
    'wpe-webkit-2.0': 'libwpewebkit-2.0-dev',
    'wpe-platform-2.0': 'libwpewebkit-2.0-dev',
    'wpe-platform-wayland-2.0': 'libwpewebkit-2.0-dev',
    'luajit': 'libluajit-5.1-dev',
    'liblz4': 'liblz4-dev',
    'libcurl': 'libcurl4-openssl-dev',
    'libsecret-1': 'libsecret-1-dev',
    'libical': 'libical-dev',
    'sqlite3': 'libsqlite3-dev',
    'libxml-2.0': 'libxml2-dev',
    'libadwaita-1': 'libadwaita-1-dev',
    'pango': 'libpango1.0-dev',
    'libpng': 'libpng-dev',
    'libjpeg': 'libjpeg62-turbo-dev',
    'libwebp': 'libwebp-dev',
}


# The installed compiler remains root-owned and has no manual-mode CLI or
# environment override. A separate non-root development adapter may scope
# input admission to one private workspace for compile-only use.
_MANUAL_WORKSPACE = contextvars.ContextVar('manual_native_workspace', default=None)


def manual_workspace(path):
    uid = os.getuid()
    if (uid == 0 or uid != os.geteuid() or not path.is_absolute()
            or path.resolve(strict=True) != path or len(path.parents) < 6
            or path.parent.name != 'owners'
            or not re.fullmatch(r'run-[A-Za-z0-9_]+', path.parents[1].name)
            or path.parents[2].parts[-3:] != ('.build', 'validation', 'nim-run')):
        raise ValueError('manual native compile requires a private checkout validation workspace')
    root = path.parents[2]
    checkout = root.parents[2]
    if any(checkout.is_relative_to(Path(name)) for name in ('/tmp', '/var/tmp', '/dev/shm')):
        raise ValueError('manual native workspace is in prohibited temporary storage')
    device = checkout.lstat().st_dev
    for parent in (path, *path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError('indirect manual native workspace')
        if parent.is_relative_to(checkout):
            if info.st_uid != uid or info.st_dev != device or info.st_mode & 0o022:
                raise ValueError('unsafe manual native checkout or workspace ancestry')
            if parent.is_relative_to(root) and stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError('manual native workspace must be owned and mode 0700')
        elif info.st_uid not in (0, uid) or info.st_mode & 0o022:
            raise ValueError('unsafe manual native checkout ancestry')


def checked_file(path, maximum=65536):
    manual = _MANUAL_WORKSPACE.get()
    owner = 0
    if manual is not None:
        if not path.is_relative_to(manual) or path.resolve(strict=True) != path:
            raise ValueError('manual native build input escapes its private workspace')
        manual_workspace(manual)
        owner = os.getuid()
    for parent in path.parents:
        if manual is not None and not parent.is_relative_to(manual):
            # manual_workspace already verified the checkout/run ancestry.
            break
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner:
            raise ValueError('unsafe native build input ancestry')
        if info.st_mode & 0o022 and (manual is not None or parent != Path('/tmp')):
            raise ValueError('writable native build input ancestry')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
                or info.st_mode & 0o022 or not 0 < info.st_size <= maximum):
            raise ValueError('unsafe native build input')
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    if len(data) != info.st_size or identity(info) != identity(after) or identity(info) != identity(path.lstat()):
        raise ValueError('native build input changed')
    if (b'__' + b'INSTALLER_') in data or (b'__' + b'THEME_') in data or b'\0' in data:
        raise ValueError('unresolved native build input')
    return data


def appearance_build_inputs(work, kind, *, with_identity=False):
    raw = checked_file(work / 'appearance-build-inputs.tsv', 32768)
    selected, seen, selected_rows = [], set(), []
    for row in raw.decode('ascii').splitlines():
        fields = row.split('\t')
        if len(fields) != 3:
            raise ValueError('invalid appearance build inventory row')
        owner, source, leaf = fields
        if (owner not in APPEARANCE_CANDIDATES or
                not re.fullmatch(r'scripts/native/(?:labwc-appearance/[a-z][a-z0-9_]*\.(?:nim|nim\.tmpl|c|h)|desktop-picker-runtime\.nim)', source)
                or not re.fullmatch(r'[a-z][a-z0-9_]*\.(?:nim|c|h)', leaf)
                or leaf == 'source.nim' or (owner, leaf) in seen
                or (leaf == 'bounded_json.nim' and source != 'scripts/native/labwc-appearance/bounded_json.nim')):
            raise ValueError('unsafe or duplicate appearance build input')
        expected = source.rsplit('/', 1)[-1].removesuffix('.tmpl').replace('-', '_')
        if leaf != expected:
            raise ValueError('appearance build input rename differs')
        seen.add((owner, leaf))
        if owner == kind:
            selected.append(leaf)
            selected_rows.append(row)
    if len(seen) > 256 or not selected:
        raise ValueError('incomplete appearance build inventory')
    if with_identity:
        return selected, ('\n'.join(sorted(selected_rows)) + '\n').encode('ascii')
    return selected


def pkgconfig_failure(package, failure, detail):
    # Report the Debian development package, not the similarly named
    # executable package (for example sqlite3 vs libsqlite3-dev).
    development = PKGCONFIG_PACKAGES.get(package)
    message = f'Native dependency error: {package} {failure}'
    if development:
        message += f'; Debian development package: {development}'
        if _MANUAL_WORKSPACE.get() is not None:
            message += (' (install/update this package or rerun without '
                        '--no-install-deps)')
    if isinstance(detail, bytes):
        detail = detail.decode('utf-8', errors='replace')
    if detail:
        message += '; pkg-config: ' + '; '.join(
            line.strip() for line in detail.splitlines() if line.strip())
    return ValueError(message)


@functools.lru_cache(maxsize=32)
def require_pkgconfig_version(work, package, minimum):
    if minimum is None:
        return
    env = environment(work)
    # Capture the probe diagnostics once; the version query distinguishes a
    # missing .pc file/dependency from an ABI below the declared minimum.
    check = subprocess.run(['/usr/bin/pkg-config', '--print-errors',
                            '--atleast-version=' + minimum, package],
                           env=env, timeout=10, stderr=subprocess.PIPE, check=False)
    if check.returncode:
        detected = subprocess.run(['/usr/bin/pkg-config', '--print-errors',
                                   '--modversion', package], env=env, timeout=10,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  check=False)
        version = (detected.stdout.decode('utf-8', errors='replace').strip()
                   if detected.returncode == 0 else 'unavailable')
        raise pkgconfig_failure(
            package, f'requires >= {minimum}; pkg-config detected {version or "unavailable"} '
                     f'(status={check.returncode})',
            detected.stderr or check.stderr)
    if check.stderr:
        sys.stderr.write(check.stderr.decode('utf-8', errors='replace'))
        sys.stderr.flush()


@functools.lru_cache(maxsize=64)
def pkgconfig_output(work, package, query, minimum=None):
    """Reuse exact tool output only inside this private compiler invocation.

    The installer serializes package selection and compilation. Include the
    workspace in the key; never persist probe results across installations.
    """
    if query not in ('--modversion', '--cflags', '--libs'):
        raise ValueError('unsupported native pkg-config query')
    require_pkgconfig_version(work, package, minimum)
    result = subprocess.run(['/usr/bin/pkg-config', query, '--print-errors', package],
                            env=environment(work), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=10, check=False)
    if result.returncode:
        raise pkgconfig_failure(package, f'{query} failed (status={result.returncode})',
                                result.stderr)
    if result.stderr:
        sys.stderr.write(result.stderr.decode('utf-8', errors='replace'))
        sys.stderr.flush()
    return result.stdout


def native_pkgconfig(work, kind, query):
    for package in NATIVE_PKGCONFIG.get(kind, ()):
        minimum = ({'gtk4': '4.12', 'gtk4-layer-shell-0': '1.0.4'}.get(package)
                   if kind == 'tomat-surface' else '2.1' if package == 'luajit' else None)
        yield package, pkgconfig_output(work, package, query, minimum)


def appearance_pkgconfig(work, kind, query):
    for package in APPEARANCE_PKGCONFIG.get(kind, ()):
        minimum = {'gtk4': '4.10', 'luajit': '2.1'}.get(package)
        yield package, pkgconfig_output(work, package, query, minimum)


def appearance_input_fingerprint(work, kind, arch, *, with_artifact=False):
    """Admit and hash only the appearance owner's exact staged source closure."""
    selected, inventory = appearance_build_inputs(work, kind, with_identity=True)
    names = {'build.py', 'source.nim', 'appearance-build-inputs.tsv', *selected}
    # Reject foreign sources rather than compiling an undeclared module or
    # sharing the managed-application registry's private workspace contract.
    for path in work.iterdir():
        if path.suffix in {'.nim', '.nims', '.py', '.c', '.h', '.cpp', '.hpp',
                           '.lua', '.json', '.tsv', '.cfg'} and path.name not in names:
            raise ValueError(f'undeclared appearance build input: {path.name}')
    digest = hashlib.sha256()
    add_identity(digest, 'kind', kind.encode('ascii'))
    add_identity(digest, 'arch', arch.encode('ascii'))
    flags, cpu = native_tuning(work)
    add_identity(digest, 'cpu-flags', ' '.join(flags).encode('ascii'))
    add_identity(digest, 'cpu-target', cpu)
    # The complete inventory was admitted above, but only the selected
    # owner's rows affect this binary. Sibling inventory edits are not misses.
    add_identity(digest, 'appearance-owner-inventory-v1', inventory)
    for name in sorted(names - {'appearance-build-inputs.tsv', 'build.py'}):
        add_identity(digest, name, checked_file(work / name, MAX_ARTIFACT))
    return finish_input_fingerprint(work, digest, with_artifact=with_artifact)


def hierarchical_contract(kind):
    if kind in WEBAPP_CANDIDATES:
        return (WEBAPP_CANDIDATES, 'webapp-build-inputs.tsv',
                {'web-apps', 'session', 'application'})
    if kind in CALENDAR_CANDIDATES:
        return (CALENDAR_CANDIDATES, 'calendar-build-inputs.tsv',
                {'calendar', 'core', 'session', 'labwc-appearance'})
    raise ValueError('unknown hierarchical native owner')


def calendar_build_inputs(work, kind, *, with_identity=False):
    candidates, inventory_name, directories = hierarchical_contract(kind)
    raw = checked_file(work / inventory_name, 32768)
    selected, seen, selected_rows = set(), set(), []
    for row in raw.decode('ascii').splitlines():
        fields = row.split('\t')
        if len(fields) != 3:
            raise ValueError('invalid calendar build inventory')
        owner, source, relative = fields
        if (owner not in candidates or
                not re.fullmatch(r'[a-z-]+/[a-z][a-z0-9_]*\.(?:nim|c|h)', relative)
                or relative.split('/', 1)[0] not in directories
                or source != 'scripts/native/' + relative or (owner, relative) in seen):
            raise ValueError('unsafe or duplicate calendar build input')
        seen.add((owner, relative))
        if owner == kind:
            selected.add(relative)
            selected_rows.append(row)
    if len(seen) > 256 or candidates[kind][0] not in selected:
        raise ValueError('incomplete calendar build inventory')
    names = {'build.py', inventory_name, *selected}
    # The private build tree contains exactly the declared source files.
    # Reject foreign source files and indirect directories, including on hits.
    source_suffixes = {'.nim', '.nims', '.py', '.c', '.h', '.cpp', '.hpp', '.lua', '.json', '.tsv', '.cfg'}
    for path in work.iterdir():
        if path.name in {'cache-release', 'cache-test'}:
            continue
        if path.is_symlink():
            raise ValueError('indirect calendar build input')
        if path.is_dir():
            if path.name not in directories:
                raise ValueError('undeclared calendar build directory')
            for leaf in path.iterdir():
                if leaf.is_symlink() or not leaf.is_file() or leaf.relative_to(work).as_posix() not in names:
                    raise ValueError('undeclared nested calendar build input')
        elif path.suffix in source_suffixes and path.name not in names:
            raise ValueError('undeclared calendar build input')
    if with_identity:
        return sorted(names), ('\n'.join(sorted(selected_rows)) + '\n').encode('ascii')
    return sorted(names)


def calendar_pkgconfig(work, kind, query):
    for package in HIERARCHICAL_CANDIDATES[kind][2]:
        # The calendar UI uses gtk_calendar_set_date (GTK 4.20). The
        # separate layer-shell popup does not require that newer symbol.
        minimum = ('4.20' if kind == 'calendar-ui' and package == 'gtk4'
                   else '2.66' if kind in WEBAPP_CANDIDATES and package == 'gobject-2.0'
                   else CALENDAR_MIN_ABI.get(package))
        yield package, pkgconfig_output(work, package, query, minimum)


def calendar_input_fingerprint(work, kind, arch, *, with_artifact=False):
    digest = hashlib.sha256()
    add_identity(digest, 'kind', kind.encode('ascii'))
    add_identity(digest, 'arch', arch.encode('ascii'))
    flags, cpu = native_tuning(work)
    add_identity(digest, 'cpu-flags', ' '.join(flags).encode('ascii'))
    add_identity(digest, 'cpu-target', cpu)
    names, inventory = calendar_build_inputs(work, kind, with_identity=True)
    inventory_name = hierarchical_contract(kind)[1]
    add_identity(digest, ('webapp-owner-inventory-v1' if kind in WEBAPP_CANDIDATES
                          else 'calendar-owner-inventory-v1'), inventory)
    for name in names:
        if name not in (inventory_name, 'build.py'):
            add_identity(digest, name, checked_file(work / name, MAX_ARTIFACT))
    return finish_input_fingerprint(work, digest, with_artifact=with_artifact)


def environment(work):
    return {'PATH': '/usr/bin:/bin', 'HOME': str(work), 'TMPDIR': str(work),
            'TMP': str(work), 'TEMP': str(work), 'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}


HELP_BUILD_INPUTS = {
    'account.nim': 'scripts/native/session/account.nim',
    'application.nim': 'scripts/native/labwc-help/application.nim',
    'assets.nim': 'scripts/native/labwc-help/assets.nim',
    'bounded_json.nim': 'scripts/native/labwc-appearance/bounded_json.nim',
    'content.nim': 'scripts/native/labwc-help/content.nim',
    'contract.nim': 'scripts/native/labwc-help/contract.nim',
    'gtk_api.nim': 'scripts/native/labwc-help/gtk_api.nim',
    'gtk_shell.c': 'scripts/native/labwc-help/gtk_shell.c',
    'gtk_shell.h': 'scripts/native/labwc-help/gtk_shell.h',
    'help.css': 'scripts/native/labwc-help/resources/help.css',
    'help.gresource.xml': 'scripts/native/labwc-help/resources/help.gresource.xml',
    'lane.c': 'scripts/native/labwc-help/lane.c',
    'library_audit.nim': 'scripts/native/labwc-help/library_audit.nim',
    'lane.h': 'scripts/native/labwc-help/lane.h',
    'mailbox.nim': 'scripts/native/labwc-help/mailbox.nim',
    'manifest.nim': 'scripts/native/labwc-help/manifest.nim',
    'markup.nim': 'scripts/native/labwc-help/markup.nim',
    'navigation.nim': 'scripts/native/labwc-help/navigation.nim',
    'preferences.nim': 'scripts/native/labwc-help/preferences.nim',
    'private_state.c': 'scripts/native/labwc-help/private_state.c',
    'private_state.h': 'scripts/native/labwc-help/private_state.h',
    'reader_wire.nim': 'scripts/native/labwc-help/reader_wire.nim',
    'runtime_contract.nim': 'scripts/native/labwc-help/runtime_contract.nim.tmpl',
    'safe_fs.c': 'scripts/native/labwc-appearance/safe_fs.c',
    'safe_fs.h': 'scripts/native/labwc-appearance/safe_fs.h',
    'safe_fs.nim': 'scripts/native/labwc-appearance/safe_fs.nim',
    'search_index.nim': 'scripts/native/labwc-help/search_index.nim',
    'sha256_identity.nim': 'scripts/native/labwc-appearance/sha256_identity.nim',
    'state_store.nim': 'scripts/native/labwc-help/state_store.nim',
    'theme.nim': 'scripts/native/labwc-help/theme.nim',
    'unicode_bridge.c': 'scripts/native/labwc-help/unicode_bridge.c',
    'unicode_bridge.h': 'scripts/native/labwc-help/unicode_bridge.h',
    'unicode_text.nim': 'scripts/native/labwc-help/unicode_text.nim',
    'wire.nim': 'scripts/native/labwc-help/wire.nim',
    'workers.nim': 'scripts/native/labwc-help/workers.nim',
    'writer.nim': 'scripts/native/labwc-help/writer.nim',
}


def help_input_fingerprint(work, arch, *, with_artifact=False):
    raw = checked_file(work / 'help-build-inputs.tsv', 32768)
    observed = {}
    for row in raw.decode('ascii').splitlines():
        owner, source, leaf = row.split('\t')
        if owner != 'help-gtk' or leaf in observed or HELP_BUILD_INPUTS.get(leaf) != source:
            raise ValueError('invalid Help compiler input inventory')
        observed[leaf] = source
    if observed != HELP_BUILD_INPUTS:
        raise ValueError('incomplete Help compiler input inventory')
    names = {'build.py', 'source.nim', 'help-build-inputs.tsv', *observed}
    for path in work.iterdir():
        if path.suffix in {'.nim', '.nims', '.py', '.c', '.h', '.cpp', '.hpp', '.lua', '.json', '.tsv', '.css', '.xml', '.cfg'} and path.name not in names:
            raise ValueError('undeclared Help compiler input: ' + path.name)
    digest = hashlib.sha256()
    add_identity(digest, 'kind', b'help-gtk')
    add_identity(digest, 'arch', arch.encode('ascii'))
    flags, cpu = native_tuning(work)
    add_identity(digest, 'cpu-flags', ' '.join(flags).encode('ascii'))
    add_identity(digest, 'cpu-target', cpu)
    for name in sorted(names - {'build.py'}):
        add_identity(digest, name, checked_file(work / name, MAX_ARTIFACT))
    return finish_input_fingerprint(work, digest, with_artifact=with_artifact)


def help_pkgconfig(work, query):
    for package, minimum in (('gtk4', '4.10'), ('libadwaita-1', '1.6'), ('gio-2.0', '2.74'), ('pango', '1.50')):
        yield package, pkgconfig_output(work, package, query, minimum)


def load_reference(source):
    reference = types.ModuleType('waybar_reference')
    exec(compile(source, RUNNER, 'exec'), vars(reference))
    return reference


def literal(value):
    if not isinstance(value, str) or not value.isascii() or any(ord(char) < 32 for char in value):
        raise ValueError('non-ASCII or control character in fixed native command table')
    return json.dumps(value, ensure_ascii=True)


def desktop_literal(value):
    # Byte-accurate Nim strings; Unicode theme labels stay literal data.
    if not isinstance(value, str) or '\0' in value or len(value.encode('utf-8')) > 65536:
        raise ValueError('invalid native desktop constant')
    return '"' + ''.join(chr(byte) if 32 <= byte < 127 and byte not in (34, 92)
                         else '\\x%02x' % byte for byte in value.encode('utf-8')) + '"'


def literal_desktop_assignments(source, names):
    # Unlike load_reference, never import/execute the desktop frontend.
    # Only the small audited constant-expression grammar is admitted.
    values = {}
    def read(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return tuple(read(item) for item in node.elts)
        if isinstance(node, ast.Dict):
            pairs = [(read(key), read(value)) for key, value in zip(node.keys, node.values)]
            if len({key for key, _ in pairs}) != len(pairs):
                raise ValueError('duplicate desktop constant')
            return dict(pairs)
        if isinstance(node, ast.Name) and node.id in values:
            return values[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = read(node.left), read(node.right)
            if isinstance(left, tuple) and isinstance(right, tuple):
                return left + right
        if isinstance(node, ast.Call) and not node.keywords and isinstance(node.func, ast.Name):
            if node.func.id == 'set' and not node.args:
                return ()
            if node.func.id == 'frozenset' and len(node.args) == 1:
                arg = node.args[0]
                if (isinstance(arg, ast.Call) and not arg.args and not arg.keywords
                        and isinstance(arg.func, ast.Attribute) and arg.func.attr == 'split'):
                    return tuple(read(arg.func.value).split())
                value = read(arg)
                if isinstance(value, tuple):
                    return value
        raise ValueError('unsupported native desktop constant expression')
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in names:
                if name in values:
                    raise ValueError('duplicate native desktop constant owner')
                values[name] = read(node.value)
    if set(values) != set(names):
        raise ValueError('incomplete native desktop constant set')
    return values


def emit_maintenance_contract(source):
    values = literal_desktop_assignments(source, {
        'SYSTEM_GROUPS', 'SYSTEM_ACTIONS', 'RECOVERY_GROUPS', 'RECOVERY_CONFIRMATIONS'})
    system, recovery = values['SYSTEM_GROUPS'], values['RECOVERY_GROUPS']
    if not system or not recovery or len(system) > 16 or len(recovery) > 16:
        raise ValueError('invalid maintenance group count')
    def word(value):
        if not isinstance(value, str) or not 1 <= len(value) <= 256 or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError('invalid maintenance route')
        return desktop_literal(value)
    def vector(items):
        return '@[' + ', '.join(map(word, items)) + ']'
    def mapping(name, entries):
        return [f'proc {name}(label: string): string =', '  case label',
                *('  of ' + word(label) + ': ' + word(value) for label, value in entries.items()),
                '  else: ""']
    lines = ['# Generated from literal authored maintenance catalogs.',
             'const maintenanceCatalog = ' + desktop_literal(json.dumps(values, ensure_ascii=False, sort_keys=True)),
             'let maintenanceSystemGroups = ' + vector(system),
             'let maintenanceRecoveryGroups = ' + vector(recovery)]
    for name, groups in (('System', system), ('Recovery', recovery)):
        lines += [f'proc maintenance{name}Entries(group: string): seq[string] =', '  case group']
        for group, items in groups.items():
            labels = items if name == 'System' else [label for label, _ in items]
            if not labels or len(labels) > 64 or len(set(labels)) != len(labels):
                raise ValueError('invalid maintenance entries')
            lines += ['  of ' + word(group) + ': ' + vector(labels)]
        lines += ['  else: @[]']
    lines += mapping('maintenanceSystemAction', values['SYSTEM_ACTIONS'])
    lines += mapping('maintenanceRecoveryPrompt', values['RECOVERY_CONFIRMATIONS'])
    lines += ['proc maintenanceRecoveryAction(group, label: string): string =', '  case group']
    for group, entries in recovery.items():
        lines += ['  of ' + word(group) + ':', '    case label']
        for label, action in entries:
            if not re.fullmatch(r'[a-z0-9-]+', action):
                raise ValueError('invalid recovery action')
            lines += ['    of ' + word(label) + ': ' + word(action)]
        lines += ['    else: ""']
    lines += ['  else: ""']
    return '\n'.join(lines) + '\n'


def maintenance_smoke(release, work):
    values = literal_desktop_assignments(checked_file(work / 'reference.py'), {
        'SYSTEM_GROUPS', 'SYSTEM_ACTIONS', 'RECOVERY_GROUPS', 'RECOVERY_CONFIRMATIONS'})
    result = subprocess.run([str(release), '--catalog'], cwd=work, env=environment(work),
                            capture_output=True, timeout=5, check=True)
    if result.stdout != (json.dumps(values, ensure_ascii=False, sort_keys=True) + '\n').encode('utf-8') or result.stderr:
        raise ValueError('native maintenance catalog differs from authored reference')


def emit_bluetooth_contract(source):
    fields = {'NORMAL_ICON': 'normalIcon', 'ERROR_ICON': 'errorIcon',
              'UNAVAILABLE_GLYPH': 'unavailableGlyph', 'CONNECTED_GLYPH': 'connectedGlyph',
              'ENABLED_GLYPH': 'enabledGlyph', 'DISABLED_GLYPH': 'disabledGlyph'}
    values = literal_desktop_assignments(source, set(fields))
    lines = []
    for field, name in fields.items():
        value = values[field]
        if not value or len(value.encode('utf-8')) > 256 or ('__' + 'THEME_') in value or any(ord(c) < 32 for c in value):
            raise ValueError('invalid native Bluetooth theme value')
        lines.append('const ' + name + '* = ' + desktop_literal(value))
    return '\n'.join(lines) + '\n'


def emit_network_scan_contract(source):
    values = literal_desktop_assignments(source, {'MENUS'})
    menus = values['MENUS']
    if not isinstance(menus, dict) or set(menus) != {'Nmap', 'Wireshark', 'Dumpcap', 'Tcpdump', 'TShark'}:
        raise ValueError('invalid network scan catalog categories')
    kinds = {'none', 'localhost', 'private-network', 'private-host', 'wan',
             'scope-network', 'scope-host', 'interface', 'file'}
    for entries in menus.values():
        if not isinstance(entries, dict) or not 1 <= len(entries) <= 64:
            raise ValueError('invalid network scan catalog group')
        for label, route in entries.items():
            if not isinstance(label, str) or not label or any(ord(c) < 32 for c in label):
                raise ValueError('invalid network scan catalog label')
            if not isinstance(route, (list, tuple)) or len(route) != 2 or not isinstance(route[0], str) or not re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*', route[0]) or route[1] not in kinds:
                raise ValueError('invalid network scan route')
    return 'const scanCatalog* = ' + desktop_literal(json.dumps(menus, ensure_ascii=False)) + '\n'


def emit_ai_menu_contract(source):
    values = literal_desktop_assignments(source, {'MENUS'})
    menus = values['MENUS']
    if not isinstance(menus, dict) or not 1 <= len(menus) <= 64 or 'root' not in menus:
        raise ValueError('invalid AI menu catalog')
    lengths = {'run': (2, 16), 'menu': (2, 2), 'prompt': (3, 3), 'text': (4, 16),
               'home': (1, 1), 'effort': (1, 1), 'choose': (3, 3), 'download': (2, 2),
               'info': (2, 2), 'alias': (1, 1), 'audio': (1, 1)}
    for group, menu in menus.items():
        if not isinstance(menu, tuple) or len(menu) != 2 or not isinstance(menu[1], dict) or not 1 <= len(menu[1]) <= 64:
            raise ValueError('invalid AI menu group')
        if not re.fullmatch(r'[a-z0-9-]+', group):
            raise ValueError('invalid AI menu identity')
        for label, route in menu[1].items():
            if label in ('Exit', '← Back') or not label or any(ord(c) < 32 for c in label):
                raise ValueError('invalid AI menu label')
            if not isinstance(route, tuple) or not route or route[0] not in lengths:
                raise ValueError('invalid AI menu route')
            low, high = lengths[route[0]]
            if not low <= len(route) <= high or any(not isinstance(item, str) or '\0' in item for item in route):
                raise ValueError('invalid AI menu operands')
            if route[0] == 'menu' and route[1] not in menus:
                raise ValueError('unknown AI submenu')
    return 'const aiCatalog* = ' + desktop_literal(json.dumps(menus, ensure_ascii=False)) + '\n'


def ai_menu_smoke(release, work):
    expected = literal_desktop_assignments(checked_file(work / 'reference.py'), {'MENUS'})['MENUS']
    result = subprocess.run([str(release), '--installer-catalog'], cwd=work, env=environment(work),
                            capture_output=True, timeout=5, check=True)
    if result.stdout != (json.dumps(expected, ensure_ascii=False) + '\n').encode('utf-8') or result.stderr:
        raise ValueError('native AI catalog differs from authored reference')


def emit_management_contract(source):
    # The existing menu table is the only authored route catalog. Generate
    # literal Nim vectors; never import the Python UI or evaluate its code.
    values = literal_desktop_assignments(source, {'SELF', 'PICKER', 'HARDWARE', 'GENERIC', 'MENUS'})
    menus, picker, hardware = values['MENUS'], values['PICKER'], values['HARDWARE']
    localbin = Path(values['SELF']).parent
    generic = Path(values['GENERIC'])
    if (Path(values['SELF']).name != 'labwc-computer-management'
            or Path(picker) != localbin / 'labwc-fuzzel'
            or Path(hardware) != localbin / 'labwc-hardware-tuning'
            or not generic.is_absolute() or '..' in generic.parts
            or generic.name != 'labwc-app'
            or any(ord(ch) < 32 or ord(ch) > 126 for ch in str(generic))
            or not localbin.is_absolute() or len(menus) > 16 or not menus):
        raise ValueError('invalid management catalog owner')
    def label(value):
        if (not isinstance(value, str) or not 1 <= len(value) <= 128
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
            raise ValueError('invalid management menu label')
        return desktop_literal(value)
    def vector(items):
        return '@[' + ', '.join(map(desktop_literal, items)) + ']'
    lines = ['# Generated data only; the rendered reference owns action selection.',
             'const managementPicker = ' + desktop_literal(picker),
             'const managementHardware = ' + desktop_literal(hardware),
             'const managementCatalog = ' + desktop_literal(json.dumps(menus, ensure_ascii=False, indent=2)),
             'let managementGroups = @[' + ', '.join(map(label, menus)) + ']',
             'proc managementLabels(group: string): seq[string] =', '  case group']
    for group, entries in menus.items():
        if not isinstance(entries, dict) or not 1 <= len(entries) <= 32 or group in ('Exit', 'Hardware Tuning'):
            raise ValueError('invalid management menu group')
        if 'Back' in entries or 'Exit' in entries:
            raise ValueError('reserved management menu label')
        lines.append('  of ' + label(group) + ': @[' + ', '.join(map(label, entries)) + ']')
    lines += ['  else: @[]',
              'proc managementAction(group, label: string): tuple[argv: seq[string], action: string] =',
              '  case group']
    for group, entries in menus.items():
        lines += ['  of ' + label(group) + ':', '    case label']
        for name, args in entries.items():
            if not isinstance(args, tuple) or not 1 <= len(args) <= 16:
                raise ValueError('invalid management argument vector')
            command = Path(args[0])
            if not command.is_absolute():
                if len(command.parts) != 1 or not re.fullmatch(r'labwc-[a-z0-9-]+', args[0]):
                    raise ValueError('invalid management executable')
                command = localbin / command
            if (not command.is_absolute() or '..' in command.parts
                    or any(ord(ch) < 32 or ord(ch) > 126 for ch in str(command))):
                raise ValueError('invalid management absolute executable')
            argv = (str(command), *args[1:])
            if command == localbin / 'labwc-desktop-appearance':
                argv = (str(generic), '--internal-generic', 'wayland', 'auto', '--', *argv)
            lines.append('    of ' + label(name) + ': (' + vector(argv) + ', ' + desktop_literal(command.name) + ')')
        lines.append('    else: (@[], "")')
    lines += ['  else: (@[], "")', '']
    return '\n'.join(lines)


def management_smoke(release, work):
    values = literal_desktop_assignments(checked_file(work / 'reference.py'), {'MENUS'})
    result = subprocess.run([str(release), '--catalog'], cwd=work, env=environment(work),
                            capture_output=True, timeout=5, check=True)
    if result.stdout != (json.dumps(values['MENUS'], ensure_ascii=False, indent=2) + '\n').encode('utf-8') or result.stderr:
        raise ValueError('native management catalog differs from authored reference')


def emit_power_profile_contract(source):
    values = literal_desktop_assignments(source, {'PICKER', 'POWERPROFILESCTL', 'PROFILES'})
    picker, provider = values['PICKER'], values['POWERPROFILESCTL']
    if (not picker.startswith('/') or not provider.startswith('/')
            or Path(picker).name != 'labwc-fuzzel' or Path(provider).name != 'powerprofilesctl'
            or values['PROFILES'] != ('performance', 'balanced', 'power-saver')):
        raise ValueError('invalid native power-profile contract')
    return ('const profilePicker = ' + desktop_literal(picker) + '\n'
            'const profileProvider = ' + desktop_literal(provider) + '\n'
            'const powerProfiles = [' + ', '.join(map(desktop_literal, values['PROFILES'])) + ']\n')


def emit_main_menu_contract(source):
    values = literal_desktop_assignments(source, {
        'BACK', 'WAYLAND', 'ACTIONS', 'SETTINGS_ACTIONS', 'CATEGORY_RULES',
        'DISPLAY_CATEGORIES', 'CATEGORY_OVERRIDES', 'MENU_ICONS', 'DEFAULT_ICON',
        'DEBUG_MODES', 'XWAYLAND_EXECUTABLES'})
    lit = desktop_literal
    strings = lambda seq: '[' + ', '.join(map(lit, seq)) + ']'
    lines = ['# Generated from the rendered reference; data and fixed vectors only.',
             'const defaultMenuIcon = ' + lit(values['DEFAULT_ICON']),
             'const displayCategories = ' + strings(values['DISPLAY_CATEGORIES']),
             'const topLabels = ' + strings(('Search Applications', *values['DISPLAY_CATEGORIES'],
                 'Terminal', 'Files', 'Computer Management', 'Desktop Settings', 'Help', 'Lock', 'Logout', 'Power')),
             'const settingsLabels = ' + strings(values['SETTINGS_ACTIONS']),
             'proc menuIcon(label: string): string =', '  case label']
    for label, icon in values['MENU_ICONS'].items():
        lines.append('  of ' + lit(label) + ': ' + lit(icon))
    lines += ['  else: defaultMenuIcon', 'proc debugPrompt(mode: string): string =', '  case mode']
    for mode, prompt in values['DEBUG_MODES'].items():
        lines.append('  of ' + lit(mode) + ': ' + lit(prompt))
    compat = sorted({item for group in values['XWAYLAND_EXECUTABLES'].values() for item in group})
    lines += ['  else: ""', 'proc compatExecutable(value: string): bool =',
              ('  value in ' + strings(compat)) if compat else '  false',
              'proc fixedMenuAction(label: string, settings: bool): seq[string] =']
    for table, heading in (('SETTINGS_ACTIONS', '  if settings:'), ('ACTIONS', '  else:')):
        lines += [heading, '    case label']
        for label, vector in values[table].items():
            if not vector or not vector[0].startswith('/'):
                raise ValueError('native fixed action is not an absolute vector')
            lines.append('    of ' + lit(label) + ': @' + strings(vector))
        lines.append('    else: @[]')
    lines += ['proc catalogCategory(id, categories: string): string =', '  case id']
    for identity, category in values['CATEGORY_OVERRIDES'].items():
        lines.append('  of ' + lit(identity) + ': return ' + lit(category))
    lines += ['  else: discard', '  let tokens = categories.split(\';\')']
    rules = values['CATEGORY_RULES']
    for label, group in [(rules[0][0], (*rules[0][1], *rules[0][2]))] + [
            (rule[0], rule[index]) for index in (2, 1) for rule in rules[1:] if rule[index]]:
        lines += ['  for token in ' + strings(group) + ':',
                  '    if token in tokens: return ' + lit(label)]
    lines += ['  "Other"', '']
    return '\n'.join(lines)


def emit_fuzzel_contract(source):
    names = {'VALUE_OPTIONS', 'FLAG_OPTIONS', 'PROFILE_OPTIONS'}
    names.update('ICON_EXACT_' + str(i) for i in range(1, 7))
    values = literal_desktop_assignments(source, names)
    lit = desktop_literal
    strings = lambda seq: '[' + ', '.join(map(lit, seq)) + ']'
    # Synthetic Back is the ordinary menu icon, not the management icon.
    # Take the exact bytes literal from the reference decoration owner.
    managed = [node for node in ast.parse(source).body
               if isinstance(node, ast.FunctionDef) and node.name == 'managed_rows']
    if len(managed) != 1:
        raise ValueError('missing managed-row owner')
    back = [node.value[len(b'\0icon\x1f'):-1].decode('utf-8')
            for node in ast.walk(managed[0]) if isinstance(node, ast.Constant)
            and isinstance(node.value, bytes) and node.value.startswith(b'\0icon\x1f')
            and node.value.endswith(b'\n') and len(node.value) > len(b'\0icon\x1f\n')]
    if len(back) != 1 or not back[0]:
        raise ValueError('ambiguous synthetic Back icon')
    lines = ['# Generated from the rendered Fuzzel reference, never executable Python.',
             'const valueOptions = ' + strings(values['VALUE_OPTIONS']),
             'const flagOptions = ' + strings(values['FLAG_OPTIONS']),
             'const profileOptions = ' + strings(values['PROFILE_OPTIONS']),
             'const backIcon = ' + lit(back[0])]
    for i in range(1, 7):
        name = 'ICON_EXACT_' + str(i)
        lines += ['proc iconExact' + str(i) + '(label: string): string =', '  case label']
        for label, icon in values[name].items():
            if not icon:
                raise ValueError('empty exact icon')
            lines.append('  of ' + lit(label) + ': ' + lit(icon))
        lines.append('  else: ""')

    def name(node, expected):
        return isinstance(node, ast.Name) and node.id == expected

    def expression(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return lit(node.value)
        if isinstance(node, ast.Name) and node.id in ('label', 'menu_prompt', 'exact'):
            return {'menu_prompt': 'menuPrompt'}.get(node.id, node.id)
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            return '(' + ' or '.join(expression(child) for child in node.values) + ')'
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            right = node.comparators[0]
            if isinstance(node.ops[0], ast.Eq):
                return expression(node.left) + ' == ' + expression(right)
            if (isinstance(node.ops[0], ast.IsNot) and name(node.left, 'exact')
                    and isinstance(right, ast.Constant) and right.value is None):
                return 'exact.len != 0'
        if (isinstance(node, ast.Call) and not node.keywords and len(node.args) == 2
                and isinstance(node.func, ast.Attribute) and name(node.func.value, 're')
                and node.func.attr == 'search' and name(node.args[1], 'label')
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            pattern = node.args[0].value
            # The common fixed literal alternatives need no regex compilation.
            if re.fullmatch(r'\([A-Za-z0-9 -]+(?:\|[A-Za-z0-9 -]+)*\)', pattern):
                return '(' + ' or '.join(lit(word) + ' in label' for word in pattern[1:-1].split('|')) + ')'
            re.compile(pattern)
            return 'dpRegex(' + lit(pattern) + ', label)'
        raise ValueError('unsupported icon rule expression')

    def statements(nodes, depth):
        indent = '  ' * depth
        for node in nodes:
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                continue  # docstring only
            if (isinstance(node, ast.Assign) and len(node.targets) == 1 and name(node.targets[0], 'exact')
                    and isinstance(node.value, ast.Call) and not node.value.keywords
                    and len(node.value.args) == 1 and name(node.value.args[0], 'label')
                    and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == 'get'
                    and isinstance(node.value.func.value, ast.Name)
                    and re.fullmatch(r'ICON_EXACT_[1-6]', node.value.func.value.id)):
                lines.append(indent + 'exact = iconExact' + node.value.func.value.id[-1] + '(label)')
            elif isinstance(node, ast.If) and not node.orelse:
                lines.append(indent + 'if ' + expression(node.test) + ':')
                statements(node.body, depth + 1)
            elif isinstance(node, ast.Return):
                lines.append(indent + 'return ' + expression(node.value))
            else:
                raise ValueError('unsupported icon rule statement')
    functions = [node for node in ast.parse(source).body
                 if isinstance(node, ast.FunctionDef) and node.name == 'icon_for']
    if len(functions) != 1:
        raise ValueError('missing Fuzzel icon rule owner')
    lines += ['proc iconFor(label, menuPrompt: string): string =', '  var exact: string']
    statements(functions[0].body, 1)
    return '\n'.join(lines) + '\n'


def fixed_argv_expression(words, *, offset=0):
    """Exact length and short-circuit comparisons; no temporary Nim sequence."""
    conditions = [f'args.len == {len(words) + offset}']
    conditions.extend(f'args[{index}] == {literal(word)}'
                      for index, word in enumerate(words, offset))
    return '(' + ' and '.join(conditions) + ')'


def fixed_membership(name, values, *, indent=''):
    # A generated case expression avoids passing constant arrays as mutable
    # openArray pointers and leaves the C backend free to optimize dispatch.
    choices = sorted(set(values))
    if not choices:
        raise ValueError('empty fixed native membership: ' + name)
    return [indent + f'proc {name}(value: string): bool =',
            indent + '  case value',
            indent + '  of ' + ', '.join(map(literal, choices)) + ': true',
            indent + '  else: false', '']


def emit_contract(reference):
    # All argv alternatives originate in the same authored Python table.
    # No independently maintained native action allowlist.
    blocked = tuple(reference.BLOCKED_ENVIRONMENT)
    lines = ['# Generated from the rendered fixed command contract.',
             'const systemdRun = ' + literal(reference.SYSTEMD_RUN),
             'const runtimeRoot = ' + literal(str(reference.RUNTIME_ROOT)),
             'const blockedEnvironmentProperty = ' + literal(' '.join(blocked)), '']
    lines += fixed_membership('isMenuButton', reference.MENU_BUTTONS)
    lines += ['when not defined(waybarContractTest):']
    lines += fixed_membership('isBlockedEnvironment', blocked, indent='  ')
    lines += ['proc commandAlias(executable: string): string =', '  case executable']
    for alias, executable in sorted(reference.ALIASES.items()):
        lines.append('  of ' + literal(alias) + ': ' + literal(executable))
    lines += ['  else: executable', '',
              'proc fixedAction(executable: string, args: seq[string]): bool =',
              '  case executable']
    for executable, alternatives in sorted(reference.ALLOWED_COMMANDS.items()):
        choices = [fixed_argv_expression(args) for args in alternatives]
        if not choices:
            raise ValueError('empty fixed command contract')
        lines += ['  of ' + literal(executable) + ':', '    ' + ' or\n    '.join(choices)]
    lines += ['  else: false', '']
    return '\n'.join(lines)


def load_status_contract(source, *, webapp_enabled=False):
    """Read the rendered fixed argv data, without executing a Python wrapper."""
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate status contract field')
            result[key] = value
        return result

    data = json.loads(source, object_pairs_hook=object_pairs)
    if (type(data) is not dict or set(data) != {
            'version', 'local_bin', 'commands', 'direct_commands', 'blocked_environment'}
            or type(data['version']) is not int or data['version'] != 1):
        raise ValueError('invalid status contract schema')

    def path(value):
        if (type(value) is not str or not value.startswith('/') or
                len(value) > 4096 or any(part in ('', '.', '..') for part in value[1:].split('/'))
                or any(c.isspace() or ord(c) < 32 for c in value)):
            raise ValueError('invalid status contract executable path')
        return value

    def commands(values, maximum):
        if type(values) is not list or not 1 <= len(values) <= 128:
            raise ValueError('invalid status command count')
        admitted = set()
        for argv in values:
            if type(argv) is not list or not 1 <= len(argv) <= maximum:
                raise ValueError('invalid status argv length')
            path(argv[0])
            if any(type(word) is not str or not word or len(word) > 4096 or
                   any(ord(c) < 32 or ord(c) == 127 for c in word) for word in argv):
                raise ValueError('invalid status argv word')
            vector = tuple(argv)
            if vector in admitted:
                raise ValueError('duplicate status argv')
            admitted.add(vector)
        return frozenset(admitted)

    local_bin = path(data['local_bin'])
    status = commands(data['commands'], 3)
    direct = commands(data['direct_commands'], 6)
    if status & direct:
        raise ValueError('status and direct roles overlap')
    blocked = data['blocked_environment']
    if (type(blocked) is not list or not 1 <= len(blocked) <= 64 or
            any(type(key) is not str or re.fullmatch(r'[A-Z][A-Z0-9_]*', key) is None
                for key in blocked) or len(set(blocked)) != len(blocked)):
        raise ValueError('invalid status environment contract')

    def is_webapp_toggle(result):
        if not webapp_enabled:
            return False
        manager = local_bin + '/labwc-webapp-manager'
        if len(result) == 2 and result == (manager, '--toggle'):
            return True
        if (len(result) == 4 and result[:3] == (manager, '--toggle', '--output')
                and re.fullmatch(r'[A-Za-z0-9._-]{1,128}', result[3]) is not None):
            return True
        return False

    def command(arguments):
        is_direct = bool(arguments and arguments[0] == '--direct')
        raw = arguments[1:] if is_direct else arguments
        if not raw or len(raw) > (6 if is_direct else 3):
            raise ValueError('exactly one managed Waybar command is required')
        executable, *parameters = raw
        if '/' not in executable:
            executable = local_bin + '/' + executable
        result = (executable, *parameters)
        if is_direct and is_webapp_toggle(result):
            return result
        if result not in (direct if is_direct else status):
            raise ValueError('unapproved Waybar command')
        return result

    return types.SimpleNamespace(COMMANDS=status, DIRECT_COMMANDS=direct,
                                 BLOCKED_ENVIRONMENT=tuple(blocked),
                                 WEBAPP_ENABLED=bool(webapp_enabled), command=command)


def emit_status_contract(reference):
    # Use the same exact argv comparison as the click dispatcher. Group by
    # executable before checking alternatives to avoid a linear scan of every
    # unrelated status command and allocation of comparison sequences.
    lines = ['# Generated from the fixed read-only status contract.',
             'when not defined(waybarStatusContractTest):']
    lines += fixed_membership('isBlockedEnvironment', reference.BLOCKED_ENVIRONMENT,
                              indent='  ')
    for name, commands in (('fixedStatus', reference.COMMANDS),
                           ('fixedDirect', reference.DIRECT_COMMANDS)):
        groups = {}
        for command in sorted(commands):
            groups.setdefault(command[0], []).append(command[1:])
        if not groups:
            raise ValueError('empty fixed status allowlist: ' + name)
        lines += [f'proc {name}(args: seq[string]): bool =',
                  '  if args.len == 0: return false', '  case args[0]']
        for executable, alternatives in groups.items():
            lines += ['  of ' + literal(executable) + ':',
                      '    ' + ' or\n    '.join(fixed_argv_expression(args, offset=1)
                                               for args in alternatives)]
        lines += ['  else: false', '']
    return '\n'.join(lines)


def status_parity(reference, test_executable, work):
    positive = [list(command) for command in sorted(reference.COMMANDS)]
    base = next(command[0].rsplit('/', 1)[0] + '/' for command in reference.COMMANDS
                if command[0].endswith('/labwc-keyboard-layout'))
    positive += [[command[0][len(base):], *command[1:]]
                 for command in sorted(reference.COMMANDS) if command[0].startswith(base)]
    direct = [list(command) for command in sorted(reference.DIRECT_COMMANDS)]
    positive += [['--direct', *command] for command in direct]
    positive += [['--direct', command[0][len(base):], *command[1:]]
                 for command in direct if command[0].startswith(base)]
    if getattr(reference, 'WEBAPP_ENABLED', False):
        mgr = base + 'labwc-webapp-manager'
        positive += [
            ['--direct', mgr, '--toggle'],
            ['--direct', 'labwc-webapp-manager', '--toggle'],
            ['--direct', mgr, '--toggle', '--output', 'DP-1'],
        ]
    negative = [[], [''], ['/bin/sh'], ['../labwc-keyboard-layout', 'status'],
                ['labwc-keyboard-layout'], ['labwc-keyboard-layout', 'status', 'extra'],
                ['--direct'], ['--direct', '/bin/sh'], ['--direct', '--direct'],
                ['--direct', 'labwc-brightness-control', 'set', '100'],
                ['--direct', 'labwc-webapp-manager', '--service'],
                ['--direct', 'labwc-webapp-manager', '--toggle', '--output', '../bad']]
    negative += direct
    negative += [['--direct', *command] for command in sorted(reference.COMMANDS)]
    negative += [command + ['--unapproved-extra'] for command in positive]
    for args in positive + negative:
        try:
            expected = list(reference.command(args))
        except ValueError:
            expected = None
        result = subprocess.run([str(test_executable), *args], env=environment(work),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if expected is None:
            if result.returncode == 0 or result.stdout:
                raise ValueError('native status trampoline accepted invalid argv: ' + repr(args))
        elif result.returncode or json.loads(result.stdout) != expected:
            raise ValueError('native status trampoline parity failure: ' + repr(args))
    # Verify the separate read-only routing boundary independently of
    # legacy argument normalization; missing publication must fail closed.
    marker_commands = [command for command in sorted(reference.COMMANDS)
                       if command[0].endswith('/labwc-waybar-state')]
    if not marker_commands:
        raise ValueError('native status contract lacks marker routes')
    for command in marker_commands:
        expected = [command[0] + '-read', command[2]]
        for admission in ('admitted', 'missing'):
            result = subprocess.run(
                [str(test_executable), '--marker-route-fixture', admission, *command],
                env=environment(work), capture_output=True, timeout=5)
            if admission == 'admitted':
                if result.returncode or json.loads(result.stdout) != expected:
                    raise ValueError('native marker reader routing failure: ' + repr(command))
            elif result.returncode == 0 or result.stdout:
                raise ValueError('native status route fell back to mutable marker owner')
    return len(positive) + len(negative) + 2 * len(marker_commands)


def native_architecture():
    """Only Linux amd64 is admitted by the installer and native compiler."""
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise ValueError('unsupported native build architecture; Linux amd64 required')
    return 'amd64'


def cpu_capability_signature(data, machine):
    """Use native ISA selection only for a complete homogeneous amd64 CPU view."""
    if machine != 'x86_64':
        return None
    feature = 'flags'
    fields = ('vendor_id', 'cpu family', 'model', 'stepping', feature)
    records = []
    for block in data.split('\n\n'):
        values = {key.strip(): value.strip() for line in block.splitlines()
                  if ':' in line for key, value in [line.split(':', 1)]}
        if 'processor' not in values:
            continue
        if not all(values.get(key) for key in fields):
            return None
        values[feature] = ' '.join(sorted(set(values[feature].split())))
        records.append(tuple(values[key] for key in fields))
    if not records or len(set(records)) != 1:
        return None
    return json.dumps(records[0], ensure_ascii=True).encode('ascii')


@functools.lru_cache(maxsize=1)
def native_tuning(work):
    """Probe the real target compiler; never reuse an ISA from another host."""
    native_architecture()
    try:
        staged_cpu = work / 'cpuinfo'
        if staged_cpu.exists() or staged_cpu.is_symlink():
            data = read_private(staged_cpu, 2 * 1024 * 1024)
        else:
            with Path('/proc/cpuinfo').open('rb') as stream:
                data = stream.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            return (), b'generic:cpu-description-limit'
        signature = cpu_capability_signature(data.decode('ascii', errors='replace'), 'x86_64')
        if signature is None:
            return (), b'generic:heterogeneous-or-incomplete-cpu-view'
        flags = ('-march=native', '-mtune=native')
        probe = subprocess.run(['/usr/bin/gcc', *flags, '-Q', '--help=target',
                                '-x', 'c', '-c', '-o', '/dev/null', '-'],
                               input=b'', stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               cwd=work, env=environment(work), timeout=10, check=True)
        if not probe.stdout or len(probe.stdout) > 256 * 1024:
            return (), b'generic:compiler-target-description-unavailable'
        return flags, signature + b'\n' + probe.stdout
    except (OSError, ValueError, subprocess.SubprocessError):
        return (), b'generic:compiler-or-cpu-probe-unavailable'


CONTRACT_TEST_DEFINES = {'waybar-status': '-d:waybarStatusContractTest',
    'waybar-state': '-d:waybarStateContractTest',
    'waybar-state-writer': '-d:waybarStateWriterContractTest',
    'waybar-battery': '-d:waybarBatteryContractTest',
    'waybar-events': '-d:waybarEventsContractTest',
    'output-monitor': '-d:outputMonitorContractTest',
    'panel-supervisor': '-d:panelSupervisorContractTest',
    'fuzzel-supervisor': '-d:fuzzelSupervisorContractTest',
    'main-ui': '-d:mainUiContractTest',
    'fuzzel-frontend': '-d:fuzzelFrontendContractTest',
    'waybar': '-d:waybarContractTest'}


# Nim may copy the distribution's GCC options into its internal compiler
# state before processing command-line config overrides. Filter the actual
# GCC argv instead of relying on a late gcc.options.always assignment.
# This driver exists only in the explicitly requested manual compile tree.
MANUAL_GCC_DRIVER = b'''#!/bin/dash
set -eu
umask 077
# Audit the actual compiler invocation, including project-owned Nim lowered
# to C. A .nim.c suffix does not make a diagnostic an upstream defect.
# Remove inherited diagnostic suppression and finite error limits, while
# keeping the remaining ABI, optimization and hardening flags unchanged.
for arg in "$@"; do
    shift
    case "$arg" in
        -w|-Wno-*|-fmax-errors=*|-Wfatal-errors) ;;
        *) set -- "$@" "$arg" ;;
    esac
done
set -- "$@" -Wall -fmax-errors=0 -fdiagnostics-color=never
record=$(/usr/bin/mktemp -d "${0%/*}/gcc-invocations/invocation.XXXXXXXX")
# Preserve exact argv, not a quoted shell reconstruction. Each direct GCC
# child owns a separate uncapped stderr log, including interrupted invocations.
printf '%s\\000' /usr/bin/gcc "$@" > "$record/argv.nul"
# Each invocation belongs to the exact release, audit or contract command,
# including C bridges and linker calls whose paths do not identify a cache.
case "${NATIVE_MANUAL_VARIANT-}" in
    release|audit|contract) printf '%s\\n' "$NATIVE_MANUAL_VARIANT" > "$record/variant" ;;
    *) printf '%s\\n' 'missing manual compile variant' >&2; exit 125 ;;
esac
# Record a terminal exit code only after GCC has actually returned. The
# supervisor still owns the entire process group and its cancellation deadline.
if /usr/bin/gcc "$@" 2>"$record/stderr.log"; then
    status=0
else
    status=$?
fi
printf '%s\\n' "$status" > "$record/exit.status"
exit "$status"
'''


def prepare_manual_gcc_driver(work):
    (work / 'gcc-invocations').mkdir(mode=0o700)
    driver = work / 'gcc-diagnostics'
    # Exclusive creation inside the already verified private owner directory.
    fd = os.open(driver, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(MANUAL_GCC_DRIVER)
    return driver


def webapp_feature_enabled(work, kind):
    marker = work / 'webapp-enabled'
    if not marker.exists() and not marker.is_symlink():
        return False
    if kind not in WEBAPP_FEATURE_OWNERS:
        raise ValueError(f'unexpected webapp feature gate for owner: {kind}')
    info = marker.lstat()
    if (marker.is_symlink() or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1 or info.st_uid != os.getuid()
            or (info.st_mode & 0o7777) != 0o600 or info.st_size != 2):
        raise ValueError('unsafe webapp feature gate marker')
    if marker.read_bytes() != b'1\n':
        raise ValueError('invalid webapp feature gate value')
    return True


def compile_command(work, kind, jobs, test=False, help_audit=False):
    """The single authoritative argv for both compilation and cache identity."""
    native_architecture()
    if help_audit and (kind != 'help-gtk' or test):
        raise ValueError('invalid Help audit compiler request')
    executable = work / ('library-audit' if help_audit else 'contract-test' if test else 'release')
    tuning, _ = native_tuning(work)
    # GCC treats both existing GNU feature flag spellings identically.
    # Preserve the owner argv/cache identity. Nim 2.4.2's threaded runtime
    # emits a second, empty definition after nimbase.h; that upstream warning
    # must remain visible until its header is fixed.
    gnu_feature = '-D_GNU_SOURCE=1' if kind in ('help-gtk', 'webapp-manager') and not help_audit else '-D_GNU_SOURCE'
    command = ['/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on', '--skipParentCfg:on',
               '--skipProjCfg:on', '--noNimblePath', '--mm:arc',
               '--threads:on' if kind in ('help-gtk', 'webapp-manager') and not help_audit else '--threads:off', '-d:release',
               '--opt:speed', '--checks:on', '--overflowChecks:on', '--boundChecks:on',
               '--assertions:on', '--stackTrace:off', '--lineTrace:off',
               '--parallelBuild:' + str(jobs), '--passC:' + gnu_feature,
               '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=2',
               '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
               '--nimcache:' + str(work / ('cache-audit' if help_audit else 'cache-test' if test else 'cache-release')),
               '--out:' + str(executable)]
    if _MANUAL_WORKSPACE.get() is not None:
        # Keep the actual release recipe, but report every recoverable
        # Nim/C diagnostic and let the manual supervisor own the deadline.
        driver = str(work / 'gcc-diagnostics')
        command.extend(['--errorMax:0', '--warnings:on', '--hints:on', '--colors:off',
                        '--lineDir:on', '--gcc.exe:' + driver, '--gcc.linkerexe:' + driver])
    command.extend('--passC:' + flag for flag in tuning)
    if kind in ('timeshift-retention', 'output-topology'):
        prefix = {'timeshift-retention': 'TimeshiftNative', 'output-topology': 'OutputTopology'}[kind]
        command += ['--app:lib', '--noMain:on', '--nimMainPrefix:' + prefix,
                    '-d:noSignalHandler', '--passC:-fPIC']
    else:
        command += ['--passC:-fPIE', '--passL:-pie']
    for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
        for _package, flags in native_pkgconfig(work, kind, query):
            command.extend(prefix + flag for flag in shlex.split(flags.decode('utf-8')))
    if kind in ('tomat-surface', 'tomat-config', 'tomat-hook', 'tomat-overlay'):
        command.extend(['-d:noSignalHandler', '--passC:-I' + str(work)])
    if kind == 'managed-veth-broker':
        pass
    if kind == 'managed-veth-broker':
        # The emitted native conntrack observer uses the same socket
        # receipt ABI header as the precompiled BPF loader.
        command.append('--passC:-I' + str(work))
    if kind in ('archive-manager', 'download-manager'):
        command.append('-d:noSignalHandler')
    if kind in ('payload-gate', 'configured-payload', 'credential-gate', 'dbus-proxy-start', 'sandbox-supervisor', 'torrent-launcher', 'debug-session', 'configured-supervisor', 'torrent-storage', 'session-discover', 'session-dispatch', 'app-launcher', 'private-xwayland', 'filen-supervisor', 'firewall-root'):
        command.append('-d:noSignalHandler')
    if kind in ('ai-coordinate', 'whisper-record-timed', 'whisper-record-transcribe', 'ai-model-install-root', 'ai-action'):
        command.append('-d:noSignalHandler')
    if kind == 'configured-supervisor':
        command.append('-d:configuredSupervisor')
    if kind == 'torrent-launcher':
        command.append('-d:torrentLauncher')
    if kind == 'chatgpt-capture':
        command.append('-d:chatgptCapture')
    if kind == 'greeter-session':
        command.append('-d:greeterSession')
    if kind == 'desktop-session':
        command.append('-d:desktopSessionSupervisor')
    if kind == 'zram-writeback':
        command.append('-d:zramClient')
    if kind == 'zram-device-setup':
        command.append('-d:zramSetupOwner')
    if kind in ('codex-ready', 'zram-storage', 'zram-device-setup', 'ai-model-install-root'):
        # The base pkgsel pins libssl3t64 for both suites; use its versioned
        # runtime soname rather than requiring libssl-dev on minimal roles.
        command.append('--passL:-l:libcrypto.so.3')
    if kind == 'waybar-state-writer':
        command.append('-d:waybarStateWriter')
    if kind == 'main-launch':
        command.append('-d:mainLaunch')
    if kind == 'fuzzel-frontend':
        command.append('-d:fuzzelFrontend')
    if webapp_feature_enabled(work, kind):
        command.extend(['-d:webappEnabled', '-d:webappFlatBuild'])
    if kind == 'help-gtk':
        # The GUI alone owns threads. Retain only directly used libraries;
        # pkg-config may also list the graphical stack's transitive ABI.
        command.extend(['-d:noSignalHandler', '--passC:-I' + str(work),
                        '--passL:-Wl,--as-needed'])
        if not help_audit:
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                for _package, flags in help_pkgconfig(work, query):
                    command.extend(prefix + flag for flag in shlex.split(flags.decode('utf-8')))
    if help_audit:
        return [*command, str(work / 'library_audit.nim')]
    if kind == 'appearance-capture':
        command.append('-d:appearanceInstallerCapture')
    if kind in APPEARANCE_CANDIDATES:
        command.append('--passC:-I' + str(work))
        for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
            for _package, flags in appearance_pkgconfig(work, kind, query):
                command.extend(prefix + flag for flag in shlex.split(flags.decode('utf-8')))
    if kind in HIERARCHICAL_CANDIDATES:
        folders = ('web-apps', 'session', 'application') if kind in WEBAPP_CANDIDATES else ('calendar', 'labwc-appearance')
        command.extend('--passC:-I' + str(work / folder) for folder in folders)
        # signalfd and the private worker own shutdown, not Nim's handlers.
        command.append('-d:noSignalHandler')
        for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
            for _package, flags in calendar_pkgconfig(work, kind, query):
                command.extend(prefix + flag for flag in shlex.split(flags.decode('utf-8')))
    if kind in HARDWARE_OWNERS:
        command.append('-d:noSignalHandler')
        if kind in HARDWARE_DEFINES:
            command.append('-d:' + HARDWARE_DEFINES[kind])
    if test:
        if kind in ('timeshift-retention', 'output-topology'):
            raise ValueError('native library uses synthetic ABI fixtures, not a test executable')
        command.append(CONTRACT_TEST_DEFINES[kind])
    entry = HIERARCHICAL_CANDIDATES[kind][0] if kind in HIERARCHICAL_CANDIDATES else 'source.nim'
    return [*command, str(work / entry)]


def managed_network_bpf_command(work):
    return ['/usr/bin/clang-21', '-target', 'bpfel', '-mcpu=v3', '-O2', '-g',
            '-Wall', '-Wextra', '-Werror', '-fno-jump-tables',
            '-fdebug-prefix-map=' + str(work) + '=.',
            '-I/usr/include/x86_64-linux-gnu', '-I' + str(work),
            '-c', str(work / 'managed_network_cgroup.bpf.c'),
            '-o', str(work / 'managed_network_cgroup.bpf.o')]


def build_managed_network_bpf(work):
    output = work / 'managed_network_cgroup.bpf.o'
    # Private build workspace, never install or run the object as a process.
    if output.exists() or output.is_symlink():
        output.unlink()
    subprocess.run(managed_network_bpf_command(work), cwd=work, env=environment(work),
                   timeout=90, check=True)
    info = output.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.getuid() or info.st_mode & 0o022
            or not 64 <= info.st_size <= 16 * 1024 * 1024):
        raise ValueError('invalid managed-network BPF build artifact')
    with output.open('rb') as stream:
        data = stream.read()
    if (len(data) != info.st_size or data[:7] != b'\x7fELF\x02\x01\x01'
            or struct.unpack_from('<HH', data, 16) != (1, 247)):
        raise ValueError('managed-network BPF artifact is not ELF64 BPF ET_REL')
    output.chmod(0o600)


def build(work, kind, test=False, help_audit=False):
    if kind == 'managed-veth-broker':
        build_managed_network_bpf(work)
    # The small tier may be installed on memory-constrained hardware.
    # Bound parallel C compilations by available memory as well as affinity.
    try:
        available = os.sysconf('SC_AVPHYS_PAGES') * os.sysconf('SC_PAGE_SIZE')
        memory_jobs = max(1, available // (512 * 1024 * 1024))
    except (OSError, ValueError):
        memory_jobs = 1
    jobs = max(1, min(16, len(os.sched_getaffinity(0)), memory_jobs))
    command = compile_command(work, kind, jobs, test=test, help_audit=help_audit)
    # Report the flags actually selected by this command, not a second CPU
    # probe that could disagree with the compiler invocation.
    tuning = tuple(arg.removeprefix('--passC:') for arg in command
                   if arg.startswith(('--passC:-march=', '--passC:-mtune=')))
    env = environment(work)
    if _MANUAL_WORKSPACE.get() is not None:
        variant = 'audit' if help_audit else 'contract' if test else 'release'
        with (work / ('nim-command-' + variant + '.json')).open('x', encoding='utf-8') as stream:
            json.dump(command, stream)
            stream.write('\n')
        env['NATIVE_MANUAL_VARIANT'] = variant
    print(f'native compile kind={kind} jobs={jobs} contract_test={test} '
          f'cpu_flags={",".join(tuning) or "generic"} audit={help_audit}', flush=True)
    subprocess.run(command, cwd=work, env=env,
                   timeout=None if _MANUAL_WORKSPACE.get() is not None else (90 if help_audit else 240),
                   check=True)
    return work / ('library-audit' if help_audit else 'contract-test' if test else 'release')



def parity(reference, test_executable, work):
    main = next(path for path in reference.ALLOWED_COMMANDS if path.endswith('/labwc-main-menu'))
    libexec = next(path.rsplit('/', 1)[0] for path in reference.ALLOWED_COMMANDS
                   if path.endswith('/labwc-window-switcher'))
    positive = []
    for path, alternatives in reference.ALLOWED_COMMANDS.items():
        for tail in alternatives:
            for output in (('INTERNAL', 'EXTERNAL') if path == main else (None,)):
                prefix = ['--output-class=' + output] if output else []
                positive.append([*prefix, '--', path, *tail])
                for alias, executable in reference.ALIASES.items():
                    if executable == path:
                        positive.append([*prefix, '--', alias, *tail])
    for button in sorted(reference.MENU_BUTTONS):
        positive.extend([['--menu=' + button], ['--', libexec + '/labwc-waybar-menu', button]])
    positive += [['--', libexec + '/labwc-system-menu-action', action]
                 for action in ('test_action', 'a', 'a' * 256)]
    negative = [[], ['--'], ['--menu='], ['--menu=unknown'], ['--', '/bin/sh'],
                ['--', main], ['--output-class=OTHER', '--', main],
                ['--output-class=', '--', main],
                ['--output-class=INTERNAL', '--output-class=EXTERNAL', '--', main],
                ['--', libexec + '/labwc-system-menu-action', 'A'],
                ['--', libexec + '/labwc-system-menu-action', 'a' * 257],
                ['--', libexec + '/labwc-system-menu-action', 'a;id'],
                ['--', libexec + '/labwc-system-menu-action', ''],
                ['--', libexec + '/labwc-system-menu-action', 'é']]
    negative += [case + ['--unapproved-extra'] for case in positive]
    for args in positive + negative:
        with patch.object(reference.os, 'getuid', return_value=1000), \
                patch.object(reference.uuid, 'uuid4', return_value=types.SimpleNamespace(hex=FIXED_UUID)):
            try:
                expected = reference.systemd_command(*reference.normalize_command(args))
            except ValueError:
                expected = None
        result = subprocess.run([str(test_executable), *args], env=environment(work),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if expected is None:
            if result.returncode == 0 or result.stdout:
                raise ValueError('native dispatcher accepted invalid argv: ' + repr(args))
        elif result.returncode or json.loads(result.stdout) != expected:
            raise ValueError('native dispatcher parity failure: ' + repr(args))
    return len(positive) + len(negative)


def verify_dynamic(stream, offset, size):
    """Enforce eager binding and prohibit embedded library search overrides."""
    if not 16 <= size <= 65536 or size % 16:
        raise ValueError('invalid native dynamic table size')
    stream.seek(offset)
    data = stream.read(size)
    if len(data) != size:
        raise ValueError('truncated native dynamic table')
    bind_now = False
    for tag, value in struct.iter_unpack('<qQ', data):
        if tag == 0:  # DT_NULL
            if not bind_now:
                raise ValueError('native artifact lacks immediate symbol binding')
            return
        if tag in (15, 29):  # DT_RPATH, DT_RUNPATH
            raise ValueError('native artifact contains an embedded library search path')
        # DT_CONFIG, DT_DEPAUDIT, DT_AUDIT, DT_AUXILIARY, DT_FILTER:
        # reject alternate loader configuration and implicit interposers.
        if tag in (0x6ffffefa, 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff):
            raise ValueError('native artifact contains a forbidden dynamic loader directive')
        if tag == 22 or (tag == 30 and value & 4):  # DT_TEXTREL, DF_TEXTREL
            raise ValueError('native artifact requests text relocations')
        if tag == 24 or (tag == 30 and value & 8) or (tag == 0x6ffffffb and value & 1):
            # DT_BIND_NOW, DF_BIND_NOW, DF_1_NOW
            bind_now = True
    raise ValueError('unterminated native dynamic table')


def verify_elf(path, arch, kind):
    """Check the target architecture and hardening contract without execution."""
    if arch != 'amd64':
        raise ValueError('unsupported native artifact architecture; amd64 required')
    info = path.lstat()
    size = info.st_size
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 64 <= size <= MAX_ARTIFACT:
        raise ValueError('invalid native binary metadata')
    with path.open('rb') as stream:
        header = stream.read(64)
        if (header[:7] != b'\x7fELF\x02\x01\x01'
                or struct.unpack_from('<HH', header, 16) != (3, 62)):
            raise ValueError('native artifact is not a matching 64-bit ET_DYN ELF')
        offset = struct.unpack_from('<Q', header, 32)[0]
        ehsize, phsize, phcount = struct.unpack_from('<HHH', header, 52)
        if ehsize != 64 or phsize != 56 or not 1 <= phcount <= 128 or offset < ehsize or offset + phsize * phcount > size:
            raise ValueError('invalid native program headers')
        stream.seek(offset)
        table = stream.read(phsize * phcount)
        if len(table) != phsize * phcount:
            raise ValueError('truncated native program headers')
        stacks = relro = executable_loads = 0
        interpreters = []
        dynamic = []
        for index in range(phcount):
            ptype, flags, position, _, _, filesz, memsz, _ = struct.unpack_from(
                '<IIQQQQQQ', table, index * phsize)
            if position > size or filesz > size - position:
                raise ValueError('native segment exceeds artifact')
            if ptype == 1:  # PT_LOAD
                if filesz > memsz or flags & 3 == 3:
                    raise ValueError('invalid or writable/executable load segment')
                executable_loads += bool(flags & 1)
            elif ptype == 0x6474e551:  # PT_GNU_STACK
                stacks += 1
                if flags & 1:
                    raise ValueError('executable native stack')
            elif ptype == 0x6474e552:  # PT_GNU_RELRO
                relro += 1
            elif ptype == 2:  # PT_DYNAMIC
                dynamic.append((position, filesz))
            elif ptype == 3:  # PT_INTERP
                if not 2 <= filesz <= 128:
                    raise ValueError('invalid native interpreter segment')
                stream.seek(position)
                interpreters.append(stream.read(filesz))
        expected_interp = b'/lib64/ld-linux-x86-64.so.2\0'
        if (stacks != 1 or relro != 1 or not executable_loads
                or interpreters != ([] if kind in ('timeshift-retention', 'output-topology') else [expected_interp])):
            raise ValueError('native artifact does not meet loader/stack/RELRO contract')
        if len(dynamic) != 1:
            raise ValueError('native artifact requires exactly one dynamic table')
        verify_dynamic(stream, *dynamic[0])
    if kind == 'calendar-popup':
        verify_calendar_popup_dependencies(path, path.parent)
    elif kind == 'calendar-ui':
        verify_calendar_ui_dependencies(path, path.parent)
    elif kind == 'webapp-cli':
        verify_webapp_cli_dependencies(path, path.parent)
    elif kind == 'webapp-manager':
        verify_webapp_manager_dependencies(path, path.parent)
    elif kind == 'webapp-runtime':
        verify_webapp_runtime_dependencies(path, path.parent)
    elif kind == 'tomat-surface':
        verify_tomat_surface_dependencies(path, path.parent)
    elif kind == 'tomat-config':
        verify_tomat_config_dependencies(path, path.parent)


def emit_events_contract(reference):
    # JSON escapes preserve non-ASCII theme glyphs without depending on Nim's
    # Unicode escape syntax. The reference owns every rendered status string.
    lines = ['proc renderedStatus(mode, state: string): string =', '  case mode']
    states = ('active', 'activating', 'reloading', 'deactivating', 'inactive',
              'failed', 'maintenance', 'refreshing')
    for mode in ('notifications', 'capture', 'wayscriber'):
        cases = {'normal': [], 'dnd': ['do-not-disturb']} if mode == 'notifications' else {s: s for s in states}
        lines.extend(['  of ' + literal(mode) + ':', '    case state'])
        for state, value in cases.items():
            lines.append('    of ' + literal(state) + ': ' +
                         literal(json.dumps(reference.status(mode, value), ensure_ascii=True, separators=(',', ':'))))
        lines.append('    else: ' + literal(json.dumps(reference.status(mode), ensure_ascii=True, separators=(',', ':'))))
    lines.append('  else: "null"')
    return '\n'.join(lines) + '\n'


def add_identity(digest, name, data):
    digest.update(name.encode('ascii') + b'\0' + str(len(data)).encode('ascii') + b'\0')
    digest.update(data)


# The staged import closure is an owner-specific contract. Names match the
# publisher's private workspace (not installed paths). Generated sources are
# included after their deterministic generation, before cache admission.
NATIVE_REFERENCES = {
    'waybar', 'waybar-events',
    'power-profile-menu', 'bluetooth-menu', 'network-scan-menu',
    'ai-menu', 'management-menu', 'maintenance-menu',
}
NATIVE_PICKER_INPUT = {
    'main-ui', 'fuzzel-frontend', 'waybar-state-writer', 'power-profile-menu',
    'management-menu', 'maintenance-menu', 'ai-menu', 'digital-assets-menu',
    'firewall-menu', 'network-scan-menu', 'bluetooth-menu', 'podman-menu',
    'adb-menu', 'waybar-popup', 'remote-desktop-menu', 'network-control-menu',
    'users-groups-menu', 'desktop-session', 'terminal', 'brightness',
    'output-engine',
}
NATIVE_OWNER_INPUTS = {
    'archive-manager': ('transfer_common.nim', 'transfer_guard.c', 'archive_formats.nim', 'archive_mozlz4.c'),
    'download-manager': ('transfer_common.nim', 'transfer_guard.c', 'download_policy.c', 'download_policy.lua'),
    'tomat-surface': ('tomat_surface_gtk4.c', 'tomat_surface_gtk4.h'),
    'tomat-config': ('tomat_config_eval.c', 'tomat_config_eval.h'),
    'tomat-hook': ('tomat_hook_toml.cpp', 'child_runner.nim', 'native_serialization.nim'),
    'tomat-overlay': ('child_runner.nim', 'native_serialization.nim'),
    'network-sharing-report': ('native_serialization.nim', 'native_trusted_paths.nim'),
    'network-sharing-identity': ('native_serialization.nim', 'child_runner.nim'),
    'network-sharing-control': ('native_serialization.nim', 'native_trusted_paths.nim', 'native_process.nim'),
    'managed-network-validate': ('native_trusted_paths.nim', 'native_app_capabilities.nim', 'native_app_preferences.nim', 'native_app_preferences_eval.c', 'native_serialization.nim', 'managed_network_catalog.nim', 'managed_network_eval.c', 'managed_network_transport.nim', 'managed_network_firewall.nim', 'managed_network_proxy.nim', 'managed_network_veth_tuning.nim', 'managed_network_dns.nim', 'managed_network_generation.nim', 'sha256_identity.nim'),
    'managed-network-ctl': ('native_trusted_paths.nim', 'native_app_capabilities.nim', 'native_app_preferences.nim', 'native_app_preferences_eval.c', 'native_serialization.nim', 'managed_network_catalog.nim', 'managed_network_eval.c', 'native_veth_policy.nim', 'sha256_identity.nim', 'native_deadlines.nim', 'managed_network_transport.nim', 'managed_network_firewall.nim', 'managed_network_proxy.nim', 'managed_network_veth_tuning.nim', 'managed_network_dns.nim', 'managed_network_generation.nim', 'managed_network_admin.nim'),
    'managed-veth-broker': ('native_trusted_paths.nim', 'native_app_capabilities.nim', 'native_app_preferences.nim', 'native_app_preferences_eval.c', 'native_serialization.nim', 'managed_network_catalog.nim', 'managed_network_eval.c', 'managed_network_transport.nim', 'managed_network_veth_tuning.nim', 'managed_network_firewall.nim', 'managed_network_proxy.nim', 'managed_network_dns.nim', 'managed_network_generation.nim', 'native_veth_policy.nim', 'sha256_identity.nim', 'native_deadlines.nim', 'native_sandbox_process.nim', 'managed_network_bpf.nim', 'managed_network_bpf_loader.c', 'managed_network_bpf_abi.h', 'managed_network_kernel_abi.h', 'managed_network_cgroup.bpf.c', 'managed_network_service_owner.nim', 'managed_network_proxy_owner.nim', 'managed_network_dns_nft.nim', 'managed_network_resolved.nim', 'managed_network_dns_owner.nim', 'managed_network_activation.nim', 'managed_network_bootstrap.nim', 'managed_network_admin.nim', 'managed_network_workload_ipc.nim', 'native_session_account.nim', 'native_seqpacket.nim'),
    'firewall-menu': ('native_firewall_policy.nim',),
    'firewall-root': ('native_firewall_policy.nim', 'native_serialization.nim', 'child_runner.nim', 'native_child_process.nim', 'native_deadlines.nim'),
    'filen-supervisor': ('native_filen_bootstrap.nim', 'native_serialization.nim'),
    'ai-model-info': ('ai_gguf.nim',),
    'ai-model-install-root': ('ai_model_catalog.nim', 'bounded_json.nim', 'native_trusted_paths.nim', 'child_runner.nim'),
    'whisper-cli': ('ai_runtime_config.nim', 'native_trusted_paths.nim', 'native_process.nim'),
    'whisper-record-server': ('ai_runtime_config.nim', 'native_trusted_paths.nim', 'native_process.nim', 'child_runner.nim'),
    'whisper-record-toggle': ('whisper_state.nim', 'whisper_audio.nim', 'bounded_json.nim', 'native_session_account.nim', 'native_trusted_paths.nim', 'child_runner.nim', 'native_process.nim'),
    'microphone-privacy': ('whisper_state.nim', 'whisper_audio.nim', 'bounded_json.nim', 'native_session_account.nim', 'native_trusted_paths.nim', 'child_runner.nim', 'whisper_speakers.nim'),
    'whisper-record-timed': ('whisper_state.nim', 'whisper_audio.nim', 'bounded_json.nim', 'native_session_account.nim', 'native_trusted_paths.nim', 'child_runner.nim'),
    'whisper-record-transcribe': ('whisper_state.nim', 'whisper_audio.nim', 'whisper_artifacts.nim', 'bounded_json.nim', 'native_session_account.nim', 'native_trusted_paths.nim', 'ai_runtime_config.nim', 'native_process.nim', 'child_runner.nim'),
    'llama-launcher': ('ai_runtime_config.nim', 'native_trusted_paths.nim', 'native_process.nim'),
    'ai-llama-server': ('ai_gguf.nim', 'ai_runtime_config.nim', 'ai_copilot_state.nim', 'bounded_json.nim', 'native_trusted_paths.nim', 'native_process.nim', 'native_session_account.nim'),
    'ai-coordinate': ('ai_gguf.nim', 'ai_coord_state.nim', 'bounded_json.nim', 'child_runner.nim', 'native_process.nim'),
    'hardware-config': ('selection.nim', 'transaction.nim', 'state_store.nim', 'capability.nim', 'profile_policy.nim', 'installer_policy.nim', 'installer_plan.nim'),
    'hardware-broker': ('selection.nim', 'transaction.nim', 'state_store.nim', 'broker_protocol.nim', 'broker_owner.nim', 'broker_loop.nim', 'local_socket.nim', 'child_runner.nim', 'root_guard.nim', 'system_state.nim'),
    'hardware-worker': ('root_guard.nim', 'state_store.nim', 'transaction.nim', 'selection.nim', 'worker.nim', 'capability.nim', 'profile_policy.nim', 'intel_backend.nim', 'nvidia_backend.nim', 'nvidia_smi.nim', 'child_runner.nim', 'nvidia_policy.nim', 'system_state.nim', 'sha256_identity.nim'),
    'hardware-policy': ('root_guard.nim', 'state_store.nim', 'transaction.nim', 'selection.nim', 'policy_owner.nim', 'system_state.nim'),
    'hardware-nvidia': ('root_guard.nim', 'state_store.nim', 'transaction.nim', 'selection.nim', 'child_runner.nim', 'nvidia_policy.nim', 'sha256_identity.nim'),
    'hardware-client': ('selection.nim', 'transaction.nim', 'state_store.nim', 'broker_protocol.nim', 'local_socket.nim', 'client_report.nim', 'client_menu.nim', 'desktop_picker_runtime.nim'),
    'waybar': ('status-contract.json', 'menu-validation.py', 'waybar_contract.nim'),
    'waybar-status': ('status-contract.json', 'status_contract.nim'),
    'waybar-events': ('events_contract.nim',),
    'main-ui': ('main_menu_contract.nim',),
    'debug-session': ('native_session_account.nim', 'native_sandbox_process.nim', 'native_child_process.nim', 'native_deadlines.nim', 'sha256_identity.nim', 'bounded_json.nim'),
    'fuzzel-frontend': ('fuzzel-data.py', 'fuzzel_frontend.nim', 'fuzzel_contract.nim'),
    'power-profile-menu': ('power_profile_contract.nim',),
    'management-menu': ('management_menu_contract.nim',),
    'maintenance-menu': ('maintenance_menu_contract.nim',),
    'ai-menu': ('ai_menu_contract.nim',),
    'ai-action': ('ai_copilot_state.nim', 'ai_model_catalog.nim', 'ai_model_store.nim', 'ai_action_contract.nim', 'ai_runtime_config.nim', 'bounded_json.nim', 'native_session_account.nim', 'native_trusted_paths.nim', 'native_process.nim', 'whisper_state.nim', 'desktop_picker_runtime.nim'),
    'network-scan-menu': ('network_scan_contract.nim',),
    'bluetooth-menu': ('bluetooth_contract.nim',),
    'output-engine': ('output_wayland.nim', 'output_transaction.nim',
                      'output_topology.nim', 'output_state.nim',
                      'output_workspace.nim', 'labwc_output_monitor.nim'),
    'zram-storage': ('zram_config.nim',),
    'zram-device-setup': ('zram_config.nim', 'zram_setup.nim'),
    'zram-controller': ('zram_config.nim', 'zram_core.nim',
                        'zram_maintenance.nim', 'zram_owner.nim'),
    'zram-writeback': ('zram_config.nim', 'zram_core.nim',
                       'zram_maintenance.nim', 'zram_owner.nim', 'zram_client.nim'),
    'payload-gate': ('native_descriptors.nim', 'native_process.nim', 'native_session_account.nim',
                     'native_private_display.nim', 'native_sandbox_process.nim', 'native_child_process.nim', 'native_deadlines.nim', 'native_trusted_paths.nim',
                     'native_app_capabilities.nim', 'native_app_plan.nim', 'native_help_contract.nim', 'native_sandbox_admission.nim', 'native_sandbox_command.nim', 'application_policy_compiler.py', 'application_profiles.lua', 'application_policy.json', 'native_app_registry.nim',
                     'native_ozone.nim', 'native_chromium_adapter.nim', 'native_electron_adapter.nim', 'native_family_arguments.nim', 'native_family_contract.nim'),
    'torrent-storage': ('native_session_account.nim', 'native_trusted_paths.nim'),
    'configured-payload': ('native_environment.nim', 'native_process.nim', 'native_descriptors.nim'),
    'session-discover': ('native_resolver.nim', 'native_descriptors.nim', 'native_veth_policy.nim', 'native_serialization.nim', 'native_session_account.nim', 'native_session_discovery.nim',
                         'native_app_preferences.nim', 'native_app_preferences_eval.c', 'native_trusted_paths.nim',
                         'native_app_capabilities.nim', 'native_app_plan.nim',
                         'application_policy_compiler.py', 'application_profiles.lua',
                         'application_policy.json', 'native_app_registry.nim',
                         'native_session_environment_contract.nim'),
    'session-dispatch': ('native_veth_policy.nim', 'native_session_dispatch.nim', 'native_session_account.nim', 'native_diagnostic_records.nim',
                         'native_generic_arguments.nim',
                         'native_app_preferences.nim', 'native_app_preferences_eval.c',
                         'native_session_discovery.nim', 'native_gpu_selection.nim',
                         'native_help_contract.nim', 'native_serialization.nim', 'native_trusted_paths.nim',
                         'native_process.nim', 'native_app_capabilities.nim', 'native_app_plan.nim',
                         'application_policy_compiler.py', 'application_profiles.lua',
                         'application_policy.json', 'native_app_registry.nim',
                         'native_session_environment_contract.nim'),
    'private-xwayland': ('native_process.nim', 'native_private_display.nim', 'native_sandbox_process.nim', 'native_child_process.nim', 'native_deadlines.nim'),
    'podman-acquire': ('native_serialization.nim', 'native_deadlines.nim', 'native_trusted_paths.nim', 'native_seqpacket.nim', 'managed_network_workload_ipc.nim', 'managed_network_transport.nim', 'managed_network_catalog.nim', 'managed_network_eval.c', 'native_session_account.nim'),
    'gpu-select': ('native_gpu_selection.nim', 'native_serialization.nim', 'native_trusted_paths.nim',
                   'native_generic_arguments.nim'),
    'credential-gate': ('native_child_process.nim', 'native_deadlines.nim', 'native_trusted_paths.nim', 'native_credential_gate.nim'),
    'dbus-proxy-start': ('native_dbus_proxy.nim', 'native_descriptors.nim', 'native_process.nim', 'native_trusted_paths.nim'),
    'managed-lease': ('native_serialization.nim', 'native_deadlines.nim', 'native_trusted_paths.nim', 'native_seqpacket.nim', 'managed_network_workload_ipc.nim', 'managed_network_transport.nim', 'managed_network_catalog.nim', 'managed_network_eval.c', 'native_session_account.nim', 'native_descriptors.nim', 'native_resolver.nim'),
}
NATIVE_OWNER_INPUTS['app-launcher'] = NATIVE_OWNER_INPUTS['session-dispatch'] + (
    'native_generic_prepare.nim', 'native_named_prepare.nim', 'native_descriptors.nim',
    'native_credential_gate.nim', 'native_child_process.nim', 'native_deadlines.nim',
    'native_sandbox_process.nim', 'native_dbus_proxy.nim', 'native_dbus_lifecycle.nim')
_SUPERVISOR_COMMON_INPUTS = NATIVE_OWNER_INPUTS['payload-gate'] + (
    'native_supervisor.nim',
    'native_serialization.nim', 'native_veth_policy.nim',
    'native_dbus_proxy.nim', 'native_dbus_lifecycle.nim', 'native_resolver.nim')
NATIVE_OWNER_INPUTS['payload-gate'] += ('native_app_preferences.nim', 'native_app_preferences_eval.c', 'managed_network_catalog.nim', 'managed_network_eval.c',
    'native_document_portal.nim', 'native_serialization.nim', 'native_dbus_proxy.nim', 'native_dbus_lifecycle.nim',
    'managed_network_workload_ipc.nim', 'managed_network_transport.nim', 'native_seqpacket.nim')
NATIVE_OWNER_INPUTS['sandbox-supervisor'] = _SUPERVISOR_COMMON_INPUTS + (
    'native_persistent_resources.nim', 'native_document_portal.nim', 'bounded_json.nim', 'sha256_identity.nim',
    'native_app_preferences.nim', 'native_app_preferences_eval.c', 'managed_network_catalog.nim', 'managed_network_eval.c',
    'native_gpu_selection.nim', 'native_diagnostic_records.nim', 'native_seqpacket.nim',
    'managed_network_workload_ipc.nim', 'managed_network_transport.nim')
NATIVE_OWNER_INPUTS['torrent-launcher'] = NATIVE_OWNER_INPUTS['sandbox-supervisor'] + ('native_torrent_session.nim',)
NATIVE_OWNER_INPUTS['configured-supervisor'] = _SUPERVISOR_COMMON_INPUTS + (
    'native_configured_scope.nim', 'native_environment.nim', 'native_app_preferences.nim', 'native_app_preferences_eval.c',
    'native_seqpacket.nim', 'managed_network_workload_ipc.nim', 'managed_network_transport.nim',
    'managed_network_catalog.nim', 'managed_network_eval.c')


def prepare_application_registry(work, *, families=True, session_environment=False):
    # The authenticated pure compiler consumes only native-owned literal
    # catalogs. Neither legacy application source nor an installed runtime
    # package participates in generation or the artifact cache identity.
    generator = types.ModuleType('native_application_policy')
    source = checked_file(work / 'application_policy_compiler.py', 256 * 1024)
    exec(compile(source, 'application_policy_compiler.py', 'exec'), vars(generator))
    profiles = checked_file(work / 'application_profiles.lua', 256 * 1024)
    policy = checked_file(work / 'application_policy.json', 256 * 1024)
    products = generator.compile_policy(profiles, policy, families=families,
                                        session_environment=session_environment)
    expected = {'native_app_registry.nim'}
    if families:
        expected.add('native_family_contract.nim')
    if session_environment:
        expected.add('native_session_environment_contract.nim')
    if set(products) != expected:
        raise ValueError('unexpected native application compiler products')
    for name in sorted(products):
        data = products[name]
        if (type(data) is not bytes or not 0 < len(data) <= MAX_ARTIFACT
                or b'\0' in data or (b'__' + b'INSTALLER_') in data):
            raise ValueError('invalid native application compiler output')
    for name in sorted(products):
        atomic_bytes(work / name, products[name], durable=False)


def native_input_names(work, kind):
    names = {'build.py', 'source.nim', *NATIVE_OWNER_INPUTS.get(kind, ())}
    if webapp_feature_enabled(work, kind):
        names.update(WEBAPP_FLAT_INPUTS.get(kind, ()))
    if kind in NATIVE_REFERENCES:
        names.add('reference.py')
    if kind in NATIVE_PICKER_INPUT:
        names.add('desktop_picker_runtime.nim')
    # A forgotten staged source is a recipe error, not an optional cache miss.
    # Ordinary and hardware sources are flat. Reject indirect inputs and
    # nested trees before compilation or cache restoration, including compiler
    # configuration files and C++ source/header extensions.
    source_suffixes = {'.nim', '.nims', '.py', '.c', '.h', '.cpp', '.hpp',
                       '.lua', '.json', '.tsv', '.cfg'}
    for path in work.iterdir():
        if path.is_symlink() or path.is_dir() or not path.is_file():
            raise ValueError(f'indirect or nonregular native build input: {path.name}')
        if path.suffix in source_suffixes and path.name not in names:
            raise ValueError(f'undeclared native build input: {path.name}')
    webapp_feature_enabled(work, kind)
    return sorted(names)


def input_fingerprint(work, kind, arch, *, with_artifact=False):
    """Bind the prepared key to every required rendered source and recipe."""
    digest = hashlib.sha256()
    add_identity(digest, 'kind', kind.encode('ascii'))
    add_identity(digest, 'arch', arch.encode('ascii'))
    if kind == 'help-gtk':
        return help_input_fingerprint(work, arch, with_artifact=with_artifact)
    if kind in APPEARANCE_CANDIDATES:
        return appearance_input_fingerprint(work, kind, arch, with_artifact=with_artifact)
    if kind in HIERARCHICAL_CANDIDATES:
        return calendar_input_fingerprint(work, kind, arch, with_artifact=with_artifact)
    flags, cpu = native_tuning(work)
    add_identity(digest, 'cpu-flags', ' '.join(flags).encode('ascii'))
    add_identity(digest, 'cpu-target', cpu)
    if webapp_feature_enabled(work, kind):
        add_identity(digest, 'webapp-enabled', b'1')
    for name in native_input_names(work, kind):
        if name == 'build.py':
            continue
        add_identity(digest, name, checked_file(work / name, MAX_ARTIFACT))
    return finish_input_fingerprint(work, digest, with_artifact=with_artifact)


def finish_input_fingerprint(work, digest, *, with_artifact=False):
    # Read each admitted owner input once. The durable key excludes unrelated
    # adapter edits, while the prepare/build receipt still binds its exact bytes.
    artifact = digest.hexdigest()
    add_identity(digest, 'build.py', checked_file(work / 'build.py', MAX_ARTIFACT))
    receipt = digest.hexdigest()
    return (receipt, artifact) if with_artifact else receipt


def compilation_recipe_identity(work, kind):
    """Fingerprint actual owner argv, excluding only workspace and job count."""
    def normalize(value):
        return value.replace(str(work), '$WORK')
    commands = [compile_command(work, kind, 1)]
    if kind == 'managed-veth-broker':
        commands.insert(0, managed_network_bpf_command(work))
    if kind == 'help-gtk':
        commands.extend((compile_command(work, kind, 1, help_audit=True),
                         help_resource_command(work)))
    return json.dumps({
        'commands': [[normalize(arg) for arg in command] for command in commands],
        'environment': {name: normalize(value) for name, value in environment(work).items()},
    }, sort_keys=True, separators=(',', ':')).encode('utf-8')


def suite_identity(raw):
    """Select stable distribution identity, not mutable release branding."""
    fields = {}
    for line in raw.decode('utf-8').splitlines():
        name, separator, value = line.partition('=')
        if separator and name in ('ID', 'VERSION_CODENAME'):
            values = shlex.split(value)
            if name in fields or len(values) != 1 or not re.fullmatch(r'[a-z0-9][a-z0-9._-]*', values[0]):
                raise ValueError('invalid native target suite identity')
            fields[name] = values[0]
    if set(fields) != {'ID', 'VERSION_CODENAME'}:
        raise ValueError('incomplete native target suite identity')
    return ('ID=' + fields['ID'] + '\nVERSION_CODENAME=' +
            fields['VERSION_CODENAME'] + '\n').encode('ascii')


# pkg-config's upstream version and link flags need not change when Debian
# rebuilds or patches a codec. Track the installed development and runtime
# package revisions for owners that actually link those ABIs.
TRANSFER_ABI_PACKAGES = {
    'archive-manager': ('liblz4-dev', 'liblz4-1'),
    'download-manager': ('libluajit-5.1-dev', 'libluajit-5.1-2',
                         'libluajit2-5.1-dev', 'libluajit2-5.1-2'),
}


def transfer_abi_package(kind, name):
    return name in TRANSFER_ABI_PACKAGES.get(kind, ())


def transfer_abi_identity_complete(kind, installed):
    if kind == 'archive-manager':
        return {'liblz4-dev', 'liblz4-1'} <= installed
    if kind == 'download-manager':
        return ({'libluajit-5.1-dev', 'libluajit-5.1-2'} <= installed or
                {'libluajit2-5.1-dev', 'libluajit2-5.1-2'} <= installed)
    return True


def fingerprint(work, kind, arch, artifact_inputs=None):
    """Match the actual rendered build, compiler recipe and package ABI."""
    digest = hashlib.sha256()
    def add(name, data):
        add_identity(digest, name, data)
    if artifact_inputs is None:
        _, artifact_inputs = input_fingerprint(work, kind, arch, with_artifact=True)
    add('inputs', artifact_inputs.encode('ascii'))
    add('admission-revision', CACHE_ADMISSION_REVISION)
    add('compile-recipe', compilation_recipe_identity(work, kind))
    # Point-release branding and URLs do not affect the native ABI. Keep
    # distribution and suite identity, with compiler/config/package inputs
    # independently bound below.
    add('os-release', suite_identity(Path('/usr/lib/os-release').read_bytes()))
    # User/project configuration is disabled, but Nim's distribution/global
    # configuration remains active. A modified conffile must invalidate a
    # compiled record even when the package version did not change.
    for name in ('/etc/nim/nim.cfg', '/etc/nim/config.nims',
                 '/usr/lib/nim/config/nim.cfg', '/usr/lib/nim/config/config.nims'):
        path = Path(name)
        try:
            path.lstat()
        except FileNotFoundError:
            add('config:' + name, b'absent')
        else:
            add('config:' + name, checked_file(path, 1024 * 1024))
    raw = subprocess.check_output(
        ['/usr/bin/dpkg-query', '-W', '-f=$' + '{db:Status-Abbrev}\t$' + '{binary:Package}\t$' + '{Version}\n'],
        env=environment(work), timeout=15)
    records = []
    relevant = re.compile(r'^(?:nim|gcc|g\+\+|cpp|binutils|libgcc|libstdc\+\+|libc6|libc-dev|linux-libc-dev|libffi|perl|python3|libglib2\.0|libgirepository|libgtk-3|libgtk-layer-shell|libgdk-pixbuf|libpango|libcairo|libsystemd|libudev|libwayland|libgmp|libmpc|libmpfr|libisl|libzstd|zlib1g|libpcre2|libmount|libselinux|pkgconf|pkg-config)(?:[0-9.-]|$)')
    for row in raw.decode('ascii').splitlines():
        status, package, version = row.split('\t')
        name = package.split(':', 1)[0]
        if kind == 'help-gtk' and status.startswith('ii') and re.match(
                r'^(?:libgtk-4|libadwaita-1|libluajit|libgraphene|libharfbuzz|libfribidi|libepoxy|libxkbcommon|libfontconfig|libfreetype|libjpeg|libpng|libtiff|libwebp|libx11|libxext|libxi|libxcursor|libxrandr|libxrender|libxfixes|libxdamage|libxcomposite|libxinerama|libvulkan|libegl|libgl)(?:[0-9.-]|$)', name):
            records.append(package + '\t' + version)
            continue
        if status.startswith('ii') and (relevant.match(name) or transfer_abi_package(kind, name) or
                (kind == 'managed-veth-broker' and name.startswith(('clang-21', 'libclang', 'llvm-21', 'libllvm21', 'libbpf', 'libelf', 'libnftables', 'libnftnl', 'libmnl', 'libjansson', 'libxtables'))) or
                (kind in ('session-discover', 'session-dispatch', 'app-launcher', 'sandbox-supervisor', 'torrent-launcher', 'tomat-config', 'payload-gate', 'configured-supervisor', 'managed-lease', 'podman-acquire', 'managed-network-validate', 'managed-network-ctl', 'managed-veth-broker') and name.startswith(('libluajit-', 'libluajit2-'))) or
                (kind in (*APPEARANCE_CANDIDATES, *CALENDAR_CANDIDATES, 'tomat-surface', 'webapp-manager') and re.match(
                    r'^(?:libgtk-4|libluajit|libgraphene|libharfbuzz|libfribidi|libepoxy|libxkbcommon|libfontconfig|libfreetype|libjpeg|libpng|libtiff|libwebp|libx11|libxext|libxi|libxcursor|libxrandr|libxrender|libxfixes|libxdamage|libxcomposite|libxinerama|libvulkan|libegl|libgl)(?:[0-9.-]|$)', name)) or
                (kind in ('tomat-surface', 'webapp-manager') and name.startswith('libgtk4-layer-shell')) or
                (kind == 'tomat-hook' and name.startswith('libtomlplusplus')) or
                (kind in ('webapp-cli', 'webapp-manager') and name.startswith(('libluajit', 'luajit', 'libpng', 'libjpeg', 'libwebp'))) or
                (kind == 'webapp-runtime' and name.startswith(('libwpewebkit', 'libwpe', 'libwayland', 'libegl', 'libgl', 'libdrm', 'libgbm'))) or
                (kind in CALENDAR_CANDIDATES and re.match(
                    r'^(?:libsqlite3|libgtk4-layer-shell|libcurl|libsecret|libical|libxml2|libssl|libcrypto|openssl|libnghttp|libngtcp|libssh|libidn|libgnutls|libbrotli|libpsl|libicu|libgcrypt|libgpg-error|libtasn|libunistring|libp11-kit)(?:[0-9.-]|$)', name)) or
                (kind in ('codex-ready', 'zram-storage', 'zram-device-setup', 'ai-model-install-root') and name in ('libssl3t64', 'openssl', 'openssl-provider-legacy', 'openssl-provider-fips'))):
            records.append(package + '\t' + version)
    if not any(row.startswith('nim\t') or row.startswith('nim:') for row in records):
        raise ValueError('Nim package identity unavailable')
    if kind in ('codex-ready', 'zram-storage', 'zram-device-setup', 'ai-model-install-root') and not any(row.startswith(('libssl3t64\t', 'libssl3t64:')) for row in records):
        raise ValueError('Codex readiness crypto ABI package identity unavailable')
    if kind in TRANSFER_ABI_PACKAGES:
        installed = {row.split('\t', 1)[0].split(':', 1)[0] for row in records}
        if not transfer_abi_identity_complete(kind, installed):
            raise ValueError(kind + ' development/runtime ABI package identity unavailable')
    add('packages', '\n'.join(sorted(records)).encode('ascii'))
    for tool in ('nim', 'gcc', 'ld'):
        add(tool, subprocess.check_output(['/usr/bin/' + tool, '--version'],
                                          env=environment(work), timeout=10))
    for query in ('--modversion', '--cflags', '--libs'):
        for package, flags in native_pkgconfig(work, kind, query):
            add('pkg-config-' + package + '-' + query, flags)
    if kind == 'help-gtk':
        for query in ('--modversion', '--cflags', '--libs'):
            for package, flags in help_pkgconfig(work, query):
                add('pkg-config-' + package + '-' + query, flags)
        add('glib-compile-resources', subprocess.check_output(
            ['/usr/bin/glib-compile-resources', '--version'], env=environment(work), timeout=10))
    if kind == 'output-engine':
        if not any(row.startswith(('libwayland-client0\t', 'libwayland-client0:')) for row in records):
            raise ValueError('native output Wayland client package identity unavailable')
    if kind in APPEARANCE_CANDIDATES:
        for query in ('--modversion', '--cflags', '--libs'):
            for package, flags in appearance_pkgconfig(work, kind, query):
                add('pkg-config-' + package + '-' + query, flags)
    if kind in HIERARCHICAL_CANDIDATES:
        for query in ('--modversion', '--cflags', '--libs'):
            for package, flags in calendar_pkgconfig(work, kind, query):
                add('pkg-config-' + package + '-' + query, flags)
    return digest.hexdigest()


def read_private(path, maximum, mode=0o600):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1 or before.st_gid != 0
                or stat.S_IMODE(before.st_mode) != mode or not 0 < before.st_size <= maximum):
            raise ValueError('unsafe cache input')
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    if len(data) != before.st_size or identity(before) != identity(after):
        raise ValueError('cache input changed')
    return data


def atomic_bytes(path, data, *, durable=True):
    fd, name = tempfile.mkstemp(prefix='.native-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            if durable:
                stream.flush()
                os.fsync(stream.fileno())
        os.replace(name, path)
        if durable:
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass


def private_cache_root():
    # Keep compiled data on persistent /var/lib, not the volatile cache mount.
    for path in reversed(CACHE_ROOT.parents):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('unsafe native cache ancestry')
    CACHE_ROOT.mkdir(mode=0o700, exist_ok=True)
    info = CACHE_ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('unsafe native cache root')
    return CACHE_ROOT


def signing_key(work):
    try:
        value = read_private(work / 'cache.secret', 65).decode('ascii').rstrip('\n')
        if HEX.fullmatch(value):
            return bytes.fromhex(value)
    except (OSError, ValueError):
        pass
    return None


def cache_header(key, digest, secret=None):
    if not HEX.fullmatch(key) or not HEX.fullmatch(digest):
        raise ValueError('invalid native cache identity')
    header = ('native-v1|' + key + '|' + digest).encode('ascii')
    mac = hmac.new(secret, header, hashlib.sha256).hexdigest() if secret is not None else '-'
    return header + b'|' + mac.encode('ascii') + b'\n'


def encode_cache(key, artifact, secret=None):
    if not 64 <= len(artifact) <= MAX_ARTIFACT:
        raise ValueError('invalid native cache record')
    return cache_header(key, hashlib.sha256(artifact).hexdigest(), secret) + artifact


def decode_cache(record, key, secret=None):
    # Search only the bounded record header. Never construct a second
    # multi-megabyte record just to compare its authentication metadata.
    boundary = record.find(b'\n', 0, 256)
    if boundary < 0:
        raise ValueError('invalid native cache header')
    artifact = record[boundary + 1:]
    if not 64 <= len(artifact) <= MAX_ARTIFACT:
        raise ValueError('invalid native cache artifact size')
    expected = cache_header(key, hashlib.sha256(artifact).hexdigest(), secret)
    if not hmac.compare_digest(record[:boundary + 1], expected):
        raise ValueError('native cache authentication or digest mismatch')
    return artifact


def native_dynamic_dependencies(dynamic, owner):
    """Preserve DT_NEEDED order and reject indirect loader directives."""
    needed = []
    for line in dynamic.splitlines():
        if re.search(r'\((?:RPATH|RUNPATH|AUDIT|DEPAUDIT|FILTER|AUXILIARY|TEXTREL)\)', line):
            raise ValueError(f'{owner} binary contains a forbidden dynamic loader directive')
        if '(NEEDED)' not in line:
            continue
        match = re.fullmatch(r'\s*0x[0-9a-fA-F]+\s+\(NEEDED\)\s+Shared library: \[([A-Za-z0-9._+-]+)\]\s*', line)
        if not match or match[1] in needed:
            raise ValueError(f'invalid or duplicate {owner} dependency')
        needed.append(match[1])
    return tuple(needed)


def webapp_cli_dynamic_dependencies(dynamic):
    needed = native_dynamic_dependencies(dynamic, 'web-app registry CLI')
    required = {'libluajit-5.1.so.2', 'libgio-2.0.so.0', 'libgobject-2.0.so.0', 'libglib-2.0.so.0',
                'libpng16.so.16', 'libjpeg.so.62', 'libwebp.so.7'}
    if not required.issubset(needed) or any(
            name.startswith(('libgtk', 'libgdk', 'libwpe', 'libwebkit', 'libjavascriptcore',
                             'libpython', 'libperl', 'libadwaita')) for name in needed):
        raise ValueError('web-app registry CLI has a missing or forbidden dependency')
    return needed


def verify_webapp_cli_dependencies(executable, work):
    dynamic = subprocess.check_output(['/usr/bin/readelf', '--dynamic', '--wide', str(executable)],
                                      cwd=work, env=environment(work), timeout=10, text=True)
    return webapp_cli_dynamic_dependencies(dynamic)


def webapp_runtime_dynamic_dependencies(dynamic):
    needed = native_dynamic_dependencies(dynamic, 'web-app WPE runtime')
    required = {'libWPEWebKit-2.0.so.1', 'libgio-2.0.so.0', 'libgobject-2.0.so.0', 'libglib-2.0.so.0'}
    if not required.issubset(needed) or any(
            name.lower().startswith(('libgtk', 'libgdk', 'libwebkit', 'libluajit',
                                     'libpython', 'libperl', 'libadwaita', 'libwpebackend',
                                     'libwpe-1.0')) for name in needed):
        raise ValueError('web-app WPE runtime has a missing or forbidden dependency')
    return needed


def verify_webapp_runtime_dependencies(executable, work):
    dynamic = subprocess.check_output(['/usr/bin/readelf', '--dynamic', '--wide', str(executable)],
                                      cwd=work, env=environment(work), timeout=10, text=True)
    return webapp_runtime_dynamic_dependencies(dynamic)


def calendar_ui_dynamic_dependencies(dynamic, owner='calendar UI'):
    needed = native_dynamic_dependencies(dynamic, owner)
    if 'libgtk-4.so.1' not in needed or any(
            name.startswith('libadwaita') for name in needed):
        raise ValueError(f'{owner} must link plain GTK4 without libadwaita')
    return needed


def verify_calendar_ui_dependencies(executable, work):
    try:
        dynamic = subprocess.check_output(['/usr/bin/readelf', '--dynamic', '--wide', str(executable)],
                                          cwd=work, env=environment(work), timeout=10, text=True)
    except subprocess.SubprocessError as exc:
        raise ValueError('cannot inspect native calendar UI dependencies') from exc
    return calendar_ui_dynamic_dependencies(dynamic)


def calendar_popup_dynamic_dependencies(dynamic, owner='calendar popup'):
    needed = calendar_ui_dynamic_dependencies(dynamic, owner)
    layer = 'libgtk4-layer-shell.so.0'
    gtk = 'libgtk-4.so.1'
    if layer not in needed or gtk not in needed:
        raise ValueError(f'{owner} lacks the native GTK4 layer-shell ABI')
    # GTK4 layer shell interposes Wayland symbols. A direct Wayland client
    # dependency, if present, must not precede it. Require it before GTK as
    # well so that transitive GUI dependencies cannot win the loader order.
    if any(needed.index(layer) > needed.index(name) for name in
           (gtk, 'libwayland-client.so.0') if name in needed):
        raise ValueError(f'{owner} layer-shell loader order is invalid')
    return needed


def verify_calendar_popup_dependencies(executable, work):
    try:
        dynamic = subprocess.check_output(['/usr/bin/readelf', '--dynamic', '--wide', str(executable)],
                                          cwd=work, env=environment(work), timeout=10, text=True)
    except subprocess.SubprocessError as exc:
        raise ValueError('cannot inspect native calendar popup dependencies') from exc
    return calendar_popup_dynamic_dependencies(dynamic)


def webapp_manager_dynamic_dependencies(dynamic):
    needed = calendar_popup_dynamic_dependencies(dynamic, 'web-app manager')
    required = {'libluajit-5.1.so.2', 'libgio-2.0.so.0', 'libgobject-2.0.so.0', 'libglib-2.0.so.0',
                'libpng16.so.16', 'libjpeg.so.62', 'libwebp.so.7'}
    if not required.issubset(needed) or any(
            name.lower().startswith(('libgtk-3', 'libgdk-3', 'libgtk-layer-shell',
                                     'libwpe', 'libwebkit', 'libjavascriptcore',
                                     'libpython', 'libperl')) for name in needed):
        raise ValueError('web-app manager has a missing or forbidden dependency')
    return needed


def verify_webapp_manager_dependencies(executable, work):
    dynamic = subprocess.check_output(['/usr/bin/readelf', '--dynamic', '--wide', str(executable)],
                                      cwd=work, env=environment(work), timeout=10, text=True)
    return webapp_manager_dynamic_dependencies(dynamic)


def tomat_surface_dynamic_dependencies(dynamic):
    needed = calendar_popup_dynamic_dependencies(dynamic, 'Tomat surface')
    if any(name.startswith(('libgtk-3', 'libgdk-3', 'libgtk-layer-shell',
                            'liblua', 'libpython', 'libperl')) for name in needed):
        raise ValueError('Tomat surface has a forbidden legacy or interpreter dependency')
    return needed


def verify_tomat_surface_dependencies(executable, work):
    try:
        dynamic = subprocess.check_output(['/usr/bin/readelf', '--dynamic', '--wide', str(executable)],
                                          cwd=work, env=environment(work), timeout=10, text=True)
    except subprocess.SubprocessError as exc:
        raise ValueError('cannot inspect native Tomat surface dependencies') from exc
    return tomat_surface_dynamic_dependencies(dynamic)


def tomat_config_dynamic_dependencies(dynamic):
    needed = set(native_dynamic_dependencies(dynamic, 'Tomat configuration'))
    required = {'libc.so.6', 'libluajit-5.1.so.2'}
    allowed = required | {'libm.so.6', 'libgcc_s.so.1', 'libatomic.so.1',
                          'libpthread.so.0', 'libdl.so.2', 'librt.so.1',
                          'ld-linux-x86-64.so.2'}
    if not required <= needed or not needed <= allowed:
        raise ValueError('unexpected Tomat configuration evaluator dependencies')
    return frozenset(needed)


def verify_tomat_config_dependencies(executable, work):
    dynamic = subprocess.check_output(['/usr/bin/readelf', '--dynamic', '--wide', str(executable)],
                                      cwd=work, env=environment(work), timeout=10, text=True)
    return tomat_config_dynamic_dependencies(dynamic)


def help_dynamic_dependencies(dynamic, *, audit=False):
    """Admit direct ELF dependencies before executing either Help binary.

    The corpus auditor is intentionally independent of GTK and interpreters.
    The GUI uses the declared native GTK/GIO/Pango ABI. Executable smoke
    checks separately prove that the target loader can resolve transitive
    dependencies and eager symbol relocations.
    """
    needed = set(native_dynamic_dependencies(dynamic, 'Help'))
    # The headless auditor needs only the packaged C/compiler runtime.
    runtime = {'libc.so.6', 'libm.so.6', 'libgcc_s.so.1', 'libatomic.so.1',
               'libpthread.so.0', 'libdl.so.2', 'librt.so.1',
               'ld-linux-x86-64.so.2'}
    if audit:
        if 'libc.so.6' not in needed or not needed <= runtime:
            raise ValueError('unexpected headless Help auditor dependencies')
    else:
        required = {'libc.so.6', 'libgtk-4.so.1', 'libadwaita-1.so.0',
                    'libgio-2.0.so.0', 'libgobject-2.0.so.0',
                    'libglib-2.0.so.0', 'libpango-1.0.so.0'}
        # The C shell also uses the GTK-supplied Graphene point API.
        # Toolchain/header inlining may or may not retain its shared ABI.
        allowed = runtime | required | {'libgraphene-1.0.so.0'}
        if not required <= needed or not needed <= allowed:
            raise ValueError('unexpected native Help GUI dependencies')
    return frozenset(needed)


def verify_help_dependencies(executable, work, *, audit=False):
    try:
        dynamic = subprocess.check_output(['/usr/bin/readelf', '--dynamic', '--wide', str(executable)],
                                          cwd=work, env=environment(work), timeout=10, text=True)
    except subprocess.SubprocessError as exc:
        raise ValueError('cannot inspect native Help dependencies') from exc
    return help_dynamic_dependencies(dynamic, audit=audit)


def verify_help_local_cli(executable, work):
    # These are stable public acceptance vectors, not another runtime
    # parser. Eager binding and exact output also catch loader diagnostics.
    usage = b'Usage: labwc-help [--topic CATEGORY.TOPIC]\n'
    rejected = b'labwc-help: admitted desktop session required\n'
    for args, status, stdout, stderr in (
            (['--help'], 0, usage, b''),
            (['--version'], 0, b'Help 1.0\n', b''),
            (['--installer-invalid-argument'], 2, b'', usage),
            (['--topic', 'a..b'], 2, b'', usage),
            ([], 1, b'', rejected),
            (['--topic', 'start.help'], 1, b'', rejected)):
        result = subprocess.run([str(executable), *args], env=environment(work), cwd=work,
                                capture_output=True, timeout=5)
        if (result.returncode, result.stdout, result.stderr) != (status, stdout, stderr):
            raise ValueError('Help local CLI/root admission smoke failed')


def prepared_key(work, inputs):
    """Reject a prepared identity for a different rendered source generation."""
    try:
        lines = read_private(work / 'cache-key', 130).decode('ascii').splitlines()
        if len(lines) == 2 and HEX.fullmatch(lines[0]) and lines[1] == inputs:
            return lines[0]
    except (OSError, ValueError):
        pass
    return None


def help_audit_key(key):
    # The auditor has a different entrypoint, flags and dependency closure.
    # Derive a separate identity from the complete validated Help build key.
    if not HEX.fullmatch(key):
        raise ValueError('invalid Help cache identity')
    return hashlib.sha256(b'native-help-audit-v1\0' + key.encode('ascii')).hexdigest()


def restore_release(work, kind, arch, key, secret, *, audit=False):
    if audit and kind != 'help-gtk':
        raise ValueError('invalid native audit cache owner')
    slot = 'audit-cache' if audit else 'cache'
    candidates = []
    # The removable record was already staged for this identity. Prefer it
    # so a warm external hit needs only one authenticated read, not a local
    # read followed by a second full external-record comparison.
    if secret is not None:
        candidates.append((work / (slot + '.incoming'), secret, 'external'))
    try:
        candidates.append((private_cache_root() / key, None, 'local'))
    except (OSError, ValueError):
        pass
    release = work / ('library-audit' if audit else 'release')
    for path, authority, label in candidates:
        try:
            data = decode_cache(read_private(path, MAX_CACHE_RECORD), key, authority)
            # This private staging copy is not the durable cache record.
            atomic_bytes(release, data, durable=False)
            verify_elf(release, arch, kind)
            if kind == 'help-gtk':
                verify_help_dependencies(release, work, audit=audit)
            if label == 'local':
                try:
                    os.utime(path, None, follow_symlinks=False)
                except OSError:
                    pass
            owner = kind + ('/auditor' if audit else '')
            print('native cache hit (' + owner + ', ' + label + ')', flush=True)
            return release, label
        except (OSError, ValueError):
            release.unlink(missing_ok=True)
    return None


def admit_restored_release(restored, work, kind):
    """Probe the current target loader once; a rejected cache is optional."""
    if restored is None or kind in ('timeshift-retention', 'output-topology'):
        return restored
    release, label = restored
    try:
        release.chmod(0o700)
        executable_admission_smoke(release, work, kind)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        release.unlink(missing_ok=True)
        print(f'native cache loader admission failed ({kind}, {label}): '
              f'{type(exc).__name__}; compiling normally', file=sys.stderr)
        return None
    return restored


def retain_release(work, key, secret, release, *, restored_from=None, audit=False):
    slot = 'audit-cache' if audit else 'cache'
    # The external record was authenticated before restoration and is
    # immutable within the serial private build. A receipt is sufficient;
    # never read, hash or reconstruct that same external record again.
    if restored_from == 'external':
        if secret is None:
            raise ValueError('external native cache hit lacks authority')
        try:
            atomic_bytes(work / (slot + '.hit'), (key + '\n').encode('ascii'), durable=False)
        except (OSError, ValueError):
            print('optional external native cache receipt unavailable', file=sys.stderr)
    elif restored_from == 'local' and secret is None:
        return

    # An external hit may seed a missing local fallback, but need not read
    # or replace a local record merely to prove it is identical. Every
    # local record is authenticated by digest when it is actually reused.
    destination = None
    if restored_from != 'local':
        try:
            root = private_cache_root()
            candidate = root / key
            if restored_from != 'external' or not (candidate.exists() or candidate.is_symlink()):
                destination = candidate
        except (OSError, ValueError):
            print('optional local native cache unavailable', file=sys.stderr)
    export = secret is not None and restored_from != 'external'
    if destination is None and not export:
        return

    try:
        artifact = release.read_bytes()
        digest = hashlib.sha256(artifact).hexdigest()
    except (OSError, ValueError):
        print('optional native cache artifact unavailable', file=sys.stderr)
        return
    if destination is not None:
        try:
            record = cache_header(key, digest) + artifact
            # The installer serializes native helper publication. Evict only
            # recognized, root-owned records; never remove arbitrary files.
            entries = []
            total = 0
            for entry in destination.parent.iterdir():
                if entry == destination or not HEX.fullmatch(entry.name):
                    continue
                meta = entry.lstat()
                if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_gid != 0
                        or meta.st_nlink != 1 or stat.S_IMODE(meta.st_mode) != 0o600):
                    continue
                entries.append((meta.st_mtime_ns, entry, meta.st_size))
                total += meta.st_size
            count = len(entries)
            for _, entry, size in sorted(entries):
                if total + len(record) <= LOCAL_CACHE_BUDGET and count < LOCAL_CACHE_ENTRIES:
                    break
                entry.unlink()
                total -= size
                count -= 1
            if total + len(record) <= LOCAL_CACHE_BUDGET and count < LOCAL_CACHE_ENTRIES:
                atomic_bytes(destination, record)
        except (OSError, ValueError):
            print('optional local native cache publication unavailable', file=sys.stderr)
    if export:
        try:
            # External lookup precedes local lookup. A local hit or fresh
            # build therefore means the incoming record was absent or
            # rejected; publish the newly admitted bytes without rereading it.
            record = cache_header(key, digest, secret) + artifact
            atomic_bytes(work / (slot + '.outgoing'), record, durable=False)
        except (OSError, ValueError):
            print('optional external native cache publication unavailable', file=sys.stderr)


def gtk_surface_abi_smoke(work, kind):
    # Resolve all of the renderer's explicit library/symbol pairs, without
    # GTK initialization, a compositor connection or native UI invocation.
    source = checked_file(work / 'source.nim', MAX_ARTIFACT).decode('utf-8')
    libraries = {'gtk': 'libgtk-3.so.0', 'gdk': 'libgdk-3.so.0',
                 'layer': 'libgtk-layer-shell.so.0', 'glib': 'libglib-2.0.so.0',
                 'gobject': 'libgobject-2.0.so.0'}
    declarations = re.findall(r'(?m)^  ([a-z]+) = "(lib[^"\n]+)"$', source)
    if kind == 'greeter-power':
        del libraries['gdk']
    if dict(declarations) != libraries or len(declarations) != len(libraries):
        raise ValueError('unexpected native GTK library contract')
    imports = re.findall(r'importc: "([a-z][a-z0-9_]+)", dynlib: ([a-z]+)\.', source)
    if len(imports) != source.count('dynlib:') or set(alias for _, alias in imports) != set(libraries):
        raise ValueError('incomplete native GTK symbol contract')
    handles = {key: ctypes.CDLL(name, mode=os.RTLD_NOW | os.RTLD_LOCAL)
               for key, name in libraries.items()}
    for symbol, alias in imports:
        if not hasattr(handles[alias], symbol):
            raise ValueError(f'native GTK library {alias} lacks {symbol}')


def executable_admission_smoke(executable, work, kind):
    # A release ELF must actually start with its target dynamic libraries
    # and reject an impossible invocation before any production operation.
    # No extra test build, session, device, service or hardware access.
    expected = {
        'archive-manager': 64, 'download-manager': 64,
        'hardware-broker': 2,
        'hardware-worker': 2,
        'hardware-policy': 2,
        'hardware-nvidia': 2,
        'hardware-client': 2,
        'hardware-config': 2,
        'help-gtk': 2, 'appearance-capture': 1, 'appearance-cli': 1, 'appearance-greeter': 1, 'appearance-worker': 1,
        'appearance-editor': 64, 'appearance-wallpaper': 1, 'appearance-extension': 64,
        'webapp-cli': 64, 'webapp-manager': 64, 'webapp-runtime': 64, 'calendar-coordinator': 64, 'calendar-ui': 64, 'calendar-popup': 64,
        'calendar-popup-control': 64, 'calendar-network': 64, 'calendar-calix': 64,
        'calendar-notifier': 64, 'calendar-phone': 64, 'calendar-sound': 64,
        'calendar-extension': 64, 'calendar-provision': 64, 'ai-model-info': 64, 'ai-model-install-root': 64, 'ai-action': 64, 'ai-coordinate': 64, 'whisper-cli': 64, 'ai-llama-server': 64, 'llama-launcher': 64, 'whisper-record-server': 64, 'whisper-record-timed': 64, 'whisper-record-transcribe': 64, 'whisper-record-toggle': 64, 'microphone-privacy': 64,
        'waybar': 1, 'waybar-status': 1, 'waybar-state': 1, 'waybar-state-writer': 1, 'brightness': 1, 'power-profile-menu': 64, 'management-menu': 2, 'maintenance-menu': 1, 'ai-menu': 1, 'digital-assets-menu': 1, 'firewall-menu': 1, 'firewall-root': 1, 'network-scan-menu': 1, 'bluetooth-menu': 1, 'podman-menu': 1, 'adb-menu': 1, 'waybar-popup': 3, 'remote-desktop-menu': 1, 'network-control-menu': 1, 'users-groups-menu': 64, 'terminal': 1, 'tomat-surface': 2, 'tomat-config': 2, 'tomat-hook': 2, 'tomat-overlay': 2,
        'waybar-battery': 2, 'waybar-events': 2, 'gvfs-monitor': 1, 'power-profiles-adapter': 1, 'output-monitor': 2, 'output-engine': 64,
        'panel-supervisor': 2, 'wallpaper-supervisor': 2, 'tomat-watch': 2, 'network-sharing-report': 1, 'network-sharing-identity': 1, 'network-sharing-control': 1, 'managed-network-validate': 1, 'managed-network-ctl': 1, 'managed-veth-broker': 2, 'filen-supervisor': 2, 'codex-ready': 1, 'app-capture': 2, 'chatgpt-capture': 70, 'greeter-client': 1, 'greeter-session': 1, 'greeter-power': 2, 'desktop-session': 2, 'torrent-storage': 1, 'podman-crun': 1, 'podman-network': 1, 'podman-acquire': 1, 'managed-lease': 1, 'gpu-select': 1, 'credential-gate': 1, 'dbus-proxy-start': 1, 'sandbox-supervisor': 1, 'torrent-launcher': 1, 'debug-session': 1, 'configured-supervisor': 1, 'private-xwayland': 1, 'session-discover': 1, 'session-dispatch': 1, 'app-launcher': 1, 'payload-gate': 1, 'configured-payload': 1, 'hardware-lease': 2, 'main-catalog': 2, 'main-launch': 2, 'desktop-favorite': 2, 'main-ui': 2, 'fuzzel-supervisor': 2, 'fuzzel-frontend': 2, 'zram-config': 64, 'zram-storage': 64, 'zram-device-setup': 64, 'zram-controller': 64, 'zram-writeback': 64,
    }[kind]
    invalid = ['--execute'] if kind == 'terminal' else ['--installer-invalid-argument']
    for args in ([invalid, []] if kind == 'greeter-client' else [invalid]):
        result = subprocess.run([str(executable), *args], env=environment(work),
                                cwd=work, capture_output=True, timeout=5)
        if result.returncode != expected or result.stdout:
            raise ValueError(f'native {kind} admission smoke failed: exit={result.returncode}')
    if kind in ('tomat-hook', 'tomat-surface', 'tomat-watch', 'tomat-overlay'):
        # The pure TOML/media/event, countdown and status contracts run before any
        # desktop context, subprocess or runtime directory is admitted.
        # Exercise them in both fresh and cached releases.
        result = subprocess.run([str(executable), '--installer-self-test'],
                                env=environment(work), cwd=work, capture_output=True, timeout=5)
        if result.returncode or result.stdout or result.stderr:
            raise ValueError(f'native {kind} self-test failed: exit={result.returncode}; '
                             f'{result.stderr[:512]!r}')


def appearance_data_smoke(release, work, kind):
    if kind != 'appearance-cli':
        return
    # The explicit candidate build runs after the installer has captured
    # defaults/anchors/catalog. No session or live account is consulted.
    result = subprocess.run([str(release), '--validate-installed-data'],
                            env=environment(work), cwd=work, capture_output=True, timeout=30)
    if result.returncode or result.stdout:
        diagnostic = result.stderr.decode('utf-8', 'replace')[:512]
        raise ValueError(f'native appearance capture admission failed: {diagnostic}')


def zram_executable_smoke(release, work, kind):
    # Private files only; storage worker never receives a valid transaction.
    fixture = work / 'zram-policy-smoke.ini'
    config = ('[writeback]\n'
              'enabled=0\nwriteback_batch_size=64\nwriteback_batch_size_adaptive=1\n'
              'writeback_batch_size_normal=8\nwriteback_batch_size_pressure=32\n'
              'writeback_batch_size_emergency=64\nwriteback_batch_size_rotational_max=4\n'
              'writeback_max_pages_pressure=32768\nwriteback_max_pages_emergency=65536\n'
              '[limits]\nwriteback_batch_size_max=64\nwriteback_pass_pages_max=65536\n'
              'block_state_max_lines=262144\nblock_state_fallback_lines=65536\n'
              'logical_block_size_fallback=4096\nwriteback_spec_max_bytes=4096\n'
              'writeback_chunks_per_class_max=32\npsi_window_min_us=1000000\n'
              'psi_window_max_us=10000000\ndaemon_seconds_max=86400\n')
    fixture.write_text(config, encoding='ascii')
    fixture.chmod(0o600)
    def run(*args):
        return subprocess.run([str(release), *args], env=environment(work), cwd=work,
                              capture_output=True, timeout=5)
    if kind == 'zram-config':
        result = run('--normalize', str(fixture))
        if result.returncode:
            raise ValueError(f'native config fixture rejected: {result.stderr[:512]!r}')
        cfg = json.loads(result.stdout)
        if cfg.get('ZRAM_WRITEBACK_ENABLED') != '0' or cfg.get('ZRAM_DAEMON_PSI_WINDOW_US') != '10000000':
            raise ValueError('native config normalization mismatch')
        fixture.write_text(config + '\n[writeback]\nenabled=1\n', encoding='ascii')
        if run('--normalize', str(fixture)).returncode != 65:
            raise ValueError('native config accepted duplicate key')
        fixture.write_text('ZRAM_ENABLE="0"\n', encoding='ascii')
        result = run('--setup-enabled', str(fixture))
        if result.returncode or result.stdout != b'0\n':
            raise ValueError('native setup config normalization mismatch')
        fixture.write_text(config + '\n[runtime]\nmetrics_file=/run/zram/controller.state\n', encoding='ascii')
        if run('--normalize', str(fixture)).returncode != 65:
            raise ValueError('native config accepted colliding runtime state paths')
        fixture.write_text('ZRAM_ENABLE=0\nZRAM_BACKING_RESERVE_MIB=-1\n', encoding='ascii')
        if run('--setup-enabled', str(fixture)).returncode != 65:
            raise ValueError('native setup config accepted invalid backing reserve')
        fixture.write_text('ZRAM_ENABLE=0\nZRAM_BACKING_RESERVE_MIB=512\n', encoding='ascii')
        result = run('--setup-enabled', str(fixture))
        if result.returncode or result.stdout != b'0\n':
            raise ValueError('native setup config rejected valid backing reserve')
        fixture.write_text('ZRAM_ENABLE=0\nZRAM_ENABLE=1\n', encoding='ascii')
        if run('--setup-enabled', str(fixture)).returncode != 65:
            raise ValueError('native setup config accepted duplicate key')
    elif kind == 'zram-storage':
        result = run('--swap-off', str(fixture), '0', '0' * 64)
        if result.returncode != 65:
            raise ValueError('native storage accepted unauthenticated transaction')
    elif kind in ('zram-controller', 'zram-device-setup', 'zram-writeback'):
        result = run('--installer-self-test')
        if result.returncode or result.stdout:
            raise ValueError(f'native standalone controller self-test failed: {result.stderr[:512]!r}')


def lease_wait_smoke(executable, work):
    # Installer-only synthetic sockets. Never contact the real broker,
    # systemd, hardware or a production service to accept a native build.
    import socket
    result = subprocess.run([str(executable), '--installer-self-test'],
                            cwd=work, env=environment(work), capture_output=True, timeout=5)
    if result.returncode or result.stdout:
        raise ValueError('native hardware lease reply contract acceptance failed')
    left, right = socket.socketpair()
    with left, right:
        right.sendall(b'x')
        status = subprocess.run([str(executable), str(left.fileno())],
                                pass_fds=(left.fileno(),), cwd=work,
                                env=environment(work), timeout=5).returncode
        if status != 1:
            raise ValueError('native hardware lease socket acceptance failed')
    read_fd, write_fd = os.pipe()
    try:
        status = subprocess.run([str(executable), str(read_fd)], pass_fds=(read_fd,),
                                cwd=work, env=environment(work), timeout=5).returncode
        if status != 2:
            raise ValueError('native hardware lease accepted a non-socket descriptor')
    finally:
        os.close(read_fd)
        os.close(write_fd)
    # A disposable child only; the installed service and broker are untouched.
    child = subprocess.Popen(['/usr/bin/true'], cwd=work, env=environment(work),
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    fd = None
    try:
        # Keep the child unreaped until pidfd_open; a zombie is a valid
        # lifetime handle. Then verify that normal exit maps to success.
        fd = os.pidfd_open(child.pid)
        child.wait(timeout=5)
        status = subprocess.run([str(executable), '--parent', str(fd)],
                                pass_fds=(fd,), cwd=work, env=environment(work),
                                timeout=5).returncode
        if status != 0:
            raise ValueError('native hardware parent lifetime acceptance failed')
    finally:
        if fd is not None:
            os.close(fd)
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)


def output_topology_smoke(release, work):
    library = ctypes.CDLL(str(release))
    library.output_topology_abi.restype = ctypes.c_int
    library.output_topology_init.restype = None
    plan = library.output_topology_plan
    plan.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    plan.restype = ctypes.c_char_p
    if library.output_topology_abi() != 2:
        raise ValueError('output topology ABI mismatch')
    library.output_topology_init()
    parse = library.output_topology_snapshot
    parse.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    parse.restype = ctypes.c_char_p
    raw = (b'DP-1 "External display"\n  Enabled: yes\n  Modes:\n'
           b'    1920x1080 px, 60.000 Hz (preferred, current)\n'
           b'    1280x720 px, 59.940 Hz\n'
           b'  Position: -20, 0\n  Transform: 90\n  Scale: 1.5\n'
           b'eDP-1 "Panel"\n  Enabled: no\n')
    parsed = json.loads(parse(raw, len(raw)))
    heads = parsed['heads']
    if (len(heads) != 2 or heads[0]['name'] != 'DP-1'
            or heads[0]['geometry'] != {'name': 'DP-1', 'enabled': 'yes',
                'mode': '1920x1080@60.000Hz', 'position': '-20,0',
                'transform': '90', 'scale': '1.5', 'logical_size': '720x1280'}
            or len(heads[0]['modes']) != 2 or heads[0]['modes'][0]['preferred'] != 1
            or heads[1]['geometry']['enabled'] != 'no'):
        raise ValueError('native output snapshot geometry or mode inventory differs')
    for invalid in (raw + b'DP-1 duplicate\n  Enabled: no\n',
                    raw.replace(b'  Scale: 1.5\n', b'  Scale: 1.5\n  Scale: 1\n'),
                    raw.replace(b'  Position: -20, 0', b'  Position: 99999999999,0'),
                    raw.replace(b'  Transform: 90', b'  Transform: unknown'),
                    raw.replace(b'  Scale: 1.5', b'  Logical size: 0x0\n  Scale: 1.5'),
                    raw.replace(b'  Enabled: yes\n', b''),
                    raw + b'\0'):
        if parse(invalid, len(invalid)) is not None:
            raise ValueError('ambiguous or invalid output snapshot admitted')
    partial = b'DP-2 new connector\n  Enabled: yes\n'
    head = json.loads(parse(partial, len(partial)))['heads'][0]
    if head['geometry'] is not None or head['modes']:
        raise ValueError('incomplete connector geometry was treated as authoritative')
    mode = {'size': '1920x1080', 'value': '1920x1080@60Hz',
            'area': 2073600, 'hz': 60, 'rounded_hz': 60, 'preferred': 1}
    def head(name, internal=0, hdmi=0, wired=0, transform='normal', scale=1):
        return {'name': name, 'internal': internal, 'hdmi': hdmi, 'wired': wired,
                'scale': scale, 'width': None, 'height': None, 'refresh': None,
                'current': '', 'transform': transform, 'modes': [mode]}
    snapshot = {'policy': 'auto', 'fallback': 60, 'heads': [
        head('eDP-1', internal=1), head('DP-1', wired=1),
        head('HDMI-A-1', hdmi=1, wired=1, transform='90', scale=2)]}
    payload = json.dumps(snapshot).encode()
    expected = {'plans': [
        {'name': 'HDMI-A-1', 'mode': mode['value'], 'position': '0,0'},
        {'name': 'DP-1', 'mode': mode['value'], 'position': '540,0'}],
        'disable': ['eDP-1']}
    if json.loads(plan(payload, len(payload))) != expected:
        raise ValueError('output topology plan acceptance failed')
    snapshot['heads'].append(snapshot['heads'][0])
    payload = json.dumps(snapshot).encode()
    if plan(payload, len(payload)) is not None:
        raise ValueError('duplicate output admitted')
    snapshot['heads'] = [head('DP-1', wired=1)]
    snapshot['heads'][0]['modes'] = []
    payload = json.dumps(snapshot).encode()
    if plan(payload, len(payload)) != b'null':
        raise ValueError('unavailable output geometry did not defer')


# Existing production pure/synthetic contracts, also used by the fresh-build
# matrix. Do not add a target-state or service-dependent test to this set.
PURE_POLICY_SELF_TEST_OWNERS = (
    'webapp-cli', 'webapp-manager', 'webapp-runtime',
    'output-engine', 'main-ui', 'debug-session', 'fuzzel-frontend', 'greeter-power', 'podman-crun', 'podman-serve',
    'torrent-storage', 'gvfs-monitor', 'power-profiles-adapter',
    'podman-network', 'podman-acquire', 'managed-lease', 'gpu-select',
    'network-sharing-report', 'network-sharing-identity', 'network-sharing-control', 'managed-network-validate', 'managed-network-ctl', 'managed-veth-broker',
    'filen-supervisor', 'credential-gate', 'dbus-proxy-start', 'sandbox-supervisor', 'torrent-launcher',
    'configured-supervisor', 'private-xwayland', 'session-discover',
    'session-dispatch', 'app-launcher', 'payload-gate', 'configured-payload', 'digital-assets-menu', 'ai-menu',
    'ai-model-info', 'ai-coordinate', 'whisper-cli', 'ai-llama-server', 'llama-launcher',
    'whisper-record-server', 'whisper-record-timed', 'whisper-record-transcribe',
    'whisper-record-toggle', 'microphone-privacy', 'ai-model-install-root', 'ai-action',
    'firewall-menu', 'firewall-root', 'network-scan-menu', 'bluetooth-menu', 'podman-menu',
    'adb-menu', 'waybar-popup', 'remote-desktop-menu',
)


def appearance_smoke(release, work, kind):
    # Verify the owner's pure/synthetic policy on newly compiled releases.
    result = subprocess.run([str(release), '--installer-self-test'], env=environment(work),
                            cwd=work, capture_output=True, timeout=5)
    if result.returncode or result.stdout or (kind == 'firewall-root' and result.stderr):
        # Never dump arbitrary child output into an installer log. Synthetic
        # firewall checks emit only these closed, non-sensitive failure tags.
        reason = ''
        if kind == 'firewall-root':
            tags = {
                b'firewall-self-test: shared-policy\n': 'shared-policy',
                b'firewall-self-test: recursive-handle-removal\n': 'recursive-handle-removal',
                b'firewall-self-test: input-mutation\n': 'input-mutation',
                b'firewall-self-test: identity-preservation\n': 'identity-preservation',
            }
            if result.stderr in tags:
                reason = '; check=' + tags[result.stderr]
        elif kind == 'managed-veth-broker':
            prefix = b'managed-veth-broker self-test: '
            if result.stderr.startswith(prefix) and result.stderr.endswith(b'\n'):
                names = result.stderr[len(prefix):-1].split(b',')
                if 1 <= len(names) <= 64 and all(re.fullmatch(rb'[A-Za-z][A-Za-z0-9.]{0,80}', name) for name in names):
                    reason = '; checks=' + b','.join(names).decode('ascii')
        raise ValueError(f'native {kind} pure policy acceptance failed: exit={result.returncode}; '
                         f'stdout_bytes={len(result.stdout)} stderr_bytes={len(result.stderr)}{reason}')


def prepare_native_inputs(work, kind):
    """Generate the production ordinary-owner contracts without runtime admission."""
    reference = None
    checked_file(work / 'source.nim', MAX_ARTIFACT)
    if kind in ('payload-gate', 'sandbox-supervisor', 'torrent-launcher', 'configured-supervisor', 'session-discover', 'session-dispatch', 'app-launcher'):
        session_environment = kind in ('session-discover', 'session-dispatch', 'app-launcher')
        prepare_application_registry(work, families=not session_environment,
                                     session_environment=session_environment)
    if kind in ('zram-storage', 'zram-device-setup', 'zram-controller', 'zram-writeback'):
        checked_file(work / 'zram_config.nim', MAX_ARTIFACT)
    if kind == 'zram-device-setup':
        checked_file(work / 'zram_setup.nim', MAX_ARTIFACT)
    if kind in ('zram-controller', 'zram-writeback'):
        checked_file(work / 'zram_core.nim', MAX_ARTIFACT)
        checked_file(work / 'zram_maintenance.nim', MAX_ARTIFACT)
        checked_file(work / 'zram_owner.nim', MAX_ARTIFACT)
    if kind == 'zram-writeback':
        checked_file(work / 'zram_client.nim', MAX_ARTIFACT)
    if kind == 'output-engine':
        for name in ('desktop_picker_runtime.nim', 'output_wayland.nim', 'output_transaction.nim', 'output_topology.nim', 'output_state.nim', 'output_workspace.nim', 'labwc_output_monitor.nim'):
            checked_file(work / name, MAX_ARTIFACT)
    if kind == 'waybar':
        reference = load_reference(checked_file(work / 'reference.py'))
        (work / 'waybar_contract.nim').write_text(emit_contract(reference), encoding='utf-8')
    elif kind == 'waybar-status':
        reference = load_status_contract(
            checked_file(work / 'status-contract.json'),
            webapp_enabled=webapp_feature_enabled(work, kind))
        (work / 'status_contract.nim').write_text(emit_status_contract(reference), encoding='utf-8')
    elif kind == 'waybar-events':
        reference = load_reference(checked_file(work / 'reference.py'))
        (work / 'events_contract.nim').write_text(emit_events_contract(reference), encoding='utf-8')
    elif kind == 'main-ui':
        checked_file(work / 'main_menu_contract.nim', MAX_ARTIFACT)
        checked_file(work / 'desktop_picker_runtime.nim', MAX_ARTIFACT)
    elif kind == 'fuzzel-frontend':
        reference = checked_file(work / 'fuzzel-data.py', 1024 * 1024)
        checked_file(work / 'desktop_picker_runtime.nim', MAX_ARTIFACT)
        checked_file(work / 'fuzzel_frontend.nim', MAX_ARTIFACT)
        (work / 'fuzzel_contract.nim').write_text(emit_fuzzel_contract(reference), encoding='utf-8')
    elif kind == 'terminal':
        checked_file(work / 'desktop_picker_runtime.nim', MAX_ARTIFACT)
    elif kind == 'maintenance-menu':
        reference = checked_file(work / 'reference.py')
        checked_file(work / 'desktop_picker_runtime.nim', MAX_ARTIFACT)
        (work / 'maintenance_menu_contract.nim').write_text(emit_maintenance_contract(reference), encoding='utf-8')
    elif kind == 'bluetooth-menu':
        reference = checked_file(work / 'reference.py')
        checked_file(work / 'desktop_picker_runtime.nim', MAX_ARTIFACT)
        (work / 'bluetooth_contract.nim').write_text(emit_bluetooth_contract(reference), encoding='utf-8')
    elif kind == 'network-scan-menu':
        reference = checked_file(work / 'reference.py').decode('utf-8')
        checked_file(work / 'desktop_picker_runtime.nim', MAX_ARTIFACT)
        (work / 'network_scan_contract.nim').write_text(emit_network_scan_contract(reference), encoding='utf-8')
    elif kind == 'ai-menu':
        reference = checked_file(work / 'reference.py')
        checked_file(work / 'desktop_picker_runtime.nim', MAX_ARTIFACT)
        (work / 'ai_menu_contract.nim').write_text(emit_ai_menu_contract(reference), encoding='utf-8')
    elif kind == 'management-menu':
        reference = checked_file(work / 'reference.py')
        checked_file(work / 'desktop_picker_runtime.nim', MAX_ARTIFACT)
        (work / 'management_menu_contract.nim').write_text(emit_management_contract(reference), encoding='utf-8')
    elif kind == 'power-profile-menu':
        reference = checked_file(work / 'reference.py')
        checked_file(work / 'desktop_picker_runtime.nim', MAX_ARTIFACT)
        (work / 'power_profile_contract.nim').write_text(
            emit_power_profile_contract(reference), encoding='utf-8')
    elif kind == 'brightness':
        checked_file(work / 'desktop_picker_runtime.nim', MAX_ARTIFACT)
    return reference


def record_manual_artifact(work, variant, path):
    # Called only after static ELF and owner-specific dependency admission.
    # Each variant has its own receipt; a release alone cannot satisfy a
    # requested contract or Help audit build.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or not 64 <= info.st_size <= MAX_ARTIFACT):
            raise ValueError('invalid manual native artifact metadata')
        os.fchmod(stream.fileno(), 0o600)
        info = os.fstat(stream.fileno())
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        end = os.fstat(stream.fileno())
        current = path.lstat()
        def identity(item):
            return (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns,
                    item.st_ctime_ns, item.st_mode, item.st_uid, item.st_nlink)
        if identity(info) != identity(end) or identity(info) != identity(current):
            raise ValueError('manual native artifact changed during recording')
    receipt = {'variant': variant, 'artifact': path.name, 'size': info.st_size,
               'sha256': digest}
    with (work / ('manual-artifact-' + variant + '.json')).open('x', encoding='utf-8') as stream:
        json.dump(receipt, stream, sort_keys=True)
        stream.write('\n')


def manual_compile(work, kind, arch, *, contract_variants=False):
    """Fresh, non-root compile and static ELF admission; never run target ELFs.

    This is not a target publisher, installer acceptance or cache interface.
    The caller stages the same rendered input closure as the installer.
    """
    work = Path(work)
    manual_workspace(work)
    if arch != native_architecture():
        raise ValueError('manual native compile architecture mismatch; amd64 required')
    if not re.fullmatch(r'[a-z0-9-]+', kind):
        raise ValueError('invalid native owner')
    token = _MANUAL_WORKSPACE.set(work)
    try:
        staged = {path.name for path in work.iterdir()}
        if kind not in (*APPEARANCE_CANDIDATES, *HIERARCHICAL_CANDIDATES, *HARDWARE_OWNERS, 'help-gtk'):
            prepare_native_inputs(work, kind)
        receipt = input_fingerprint(work, kind, arch)
        generated_inputs = {
            path.name: hashlib.sha256(checked_file(path, MAX_ARTIFACT)).hexdigest()
            for path in sorted(work.glob('*.nim')) if path.name not in staged
        }
        # Keep evidence outside the admitted source inventory: the ordinary
        # input verifier rejects unexpected directories and source members.
        prepare_manual_gcc_driver(work)
        print('Manual GCC diagnostics: uncapped per-invocation stderr and exact argv.', flush=True)
        versions = {}
        generated_manifest = {
            name: {'sha256': digest, 'kind': 'nim',
                   'generator': 'scripts/native/build-waybar-run.py:prepare_native_inputs'}
            for name, digest in generated_inputs.items()
        }
        provenance = {'rendered_input_fingerprint': receipt,
                      'recipe_sha256': hashlib.sha256(checked_file(work / 'build.py', MAX_ARTIFACT)).hexdigest(),
                      'generated_nim_inputs': generated_inputs,
                      'generated_inputs': generated_manifest,
                      'pkg_config_versions': versions,
                      'pkg_config_environment': {'PATH': environment(work)['PATH'],
                                                 'LC_ALL': environment(work)['LC_ALL'],
                                                 'PKG_CONFIG_PATH': None,
                                                 'PKG_CONFIG_LIBDIR': None,
                                                 'PKG_CONFIG_SYSROOT_DIR': None},
                      'dependency_probes_complete': False}
        try:
            probes = [(native_pkgconfig, (work, kind, '--modversion'))]
            if kind == 'help-gtk':
                probes.append((help_pkgconfig, (work, '--modversion')))
            if kind in APPEARANCE_CANDIDATES:
                probes.append((appearance_pkgconfig, (work, kind, '--modversion')))
            if kind in HIERARCHICAL_CANDIDATES:
                probes.append((calendar_pkgconfig, (work, kind, '--modversion')))
            for probe, arguments in probes:
                for name, value in probe(*arguments):
                    versions[name] = value.decode('utf-8').strip()
            provenance['dependency_probes_complete'] = True
            if kind == 'help-gtk':
                prepare_help_resources(work)
                generated_manifest['help_resources.c'] = {
                    'kind': 'c',
                    'sha256': hashlib.sha256(checked_file(work / 'help_resources.c', MAX_ARTIFACT)).hexdigest(),
                    'generator': 'scripts/native/build-waybar-run.py:prepare_help_resources',
                    'argv': help_resource_command(work)}
        finally:
            # Keep admitted source/recipe identity even when a package probe
            # fails before Nim starts. Do not retry or fake pkg-config results.
            with (work / 'manual-provenance.json').open('x', encoding='utf-8') as stream:
                json.dump(provenance, stream, sort_keys=True)
                stream.write('\n')
        release = build(work, kind)
        verify_elf(release, arch, kind)
        if kind == 'help-gtk':
            verify_help_dependencies(release, work)
        record_manual_artifact(work, 'release', release)
        if kind == 'help-gtk':
            audit = build(work, kind, help_audit=True)
            verify_elf(audit, arch, kind)
            verify_help_dependencies(audit, work, audit=True)
            record_manual_artifact(work, 'audit', audit)
        if contract_variants and kind in CONTRACT_TEST_DEFINES:
            contract = build(work, kind, test=True)
            verify_elf(contract, arch, kind)
            record_manual_artifact(work, 'contract', contract)
        print('manual compile and static ELF admission passed: ' + kind, flush=True)
        return release
    finally:
        _MANUAL_WORKSPACE.reset(token)


def main():
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != 'prepare') or sys.argv[1] not in ('archive-manager', 'download-manager', 'waybar', 'waybar-status', 'waybar-state', 'waybar-state-writer', 'waybar-battery', 'waybar-events', 'gvfs-monitor', 'power-profiles-adapter', 'output-monitor', 'panel-supervisor', 'wallpaper-supervisor', 'tomat-watch', 'network-sharing-report', 'network-sharing-identity', 'network-sharing-control', 'managed-network-validate', 'managed-network-ctl', 'managed-veth-broker', 'filen-supervisor', 'codex-ready', 'app-capture', 'chatgpt-capture', 'greeter-client', 'greeter-session', 'greeter-power', 'desktop-session', 'torrent-storage', 'podman-crun', 'podman-serve', 'podman-network', 'podman-acquire', 'managed-lease', 'gpu-select', 'credential-gate', 'dbus-proxy-start', 'sandbox-supervisor', 'torrent-launcher', 'debug-session', 'configured-supervisor', 'private-xwayland', 'session-discover', 'session-dispatch', 'app-launcher', 'payload-gate', 'configured-payload', 'hardware-lease', 'main-catalog', 'main-launch', 'desktop-favorite', 'main-ui', 'fuzzel-supervisor', 'fuzzel-frontend', 'brightness', 'power-profile-menu', 'management-menu', 'maintenance-menu', 'ai-menu', 'ai-model-info', 'ai-coordinate', 'whisper-cli', 'ai-llama-server', 'llama-launcher', 'whisper-record-server', 'whisper-record-timed', 'whisper-record-transcribe', 'whisper-record-toggle', 'microphone-privacy', 'ai-model-install-root', 'ai-action', 'digital-assets-menu', 'firewall-menu', 'firewall-root', 'network-scan-menu', 'bluetooth-menu', 'podman-menu', 'adb-menu', 'waybar-popup', 'remote-desktop-menu', 'network-control-menu', 'users-groups-menu', 'terminal', 'tomat-surface', 'tomat-config', 'tomat-hook', 'tomat-overlay', 'timeshift-retention', 'output-engine', 'zram-config', 'zram-storage', 'zram-device-setup', 'zram-controller', 'zram-writeback') or os.getuid() != 0 or os.geteuid() != 0:
        raise ValueError('native helper compiler requires the installer target')
    work = Path(__file__).absolute().parent
    if (work.parent != Path('/tmp') or not work.name.startswith('installer-native-helper.')
            or work.is_symlink()):
        raise ValueError('native build requires the private installer staging directory')
    info = work.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('unsafe native build workspace')
    arch = native_architecture()
    kind = sys.argv[1]
    output = Path(sys.argv[2])
    expected = {'archive-manager': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/archive-manager',
                'download-manager': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/download-manager',
                'waybar': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-run',
                'waybar-status': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-exec',
                'waybar-state': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state-read',
                'waybar-state-writer': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state',
                'waybar-battery': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-battery',
                'waybar-events': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-events',
                'output-monitor': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-output-monitor',
                'output-engine': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-output-watch',
                'gvfs-monitor': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-gvfs-volume-monitor',
                'panel-supervisor': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-panel-run',
                'wallpaper-supervisor': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-wallpaper-supervisor',
                'tomat-watch': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-watch',
                'network-sharing-report': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/network-sharing-report',
                'network-sharing-identity': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/network-sharing-identity',
                'network-sharing-control': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/network-sharing-control',
                'managed-network-validate': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/managed-network-validate',
                'managed-network-ctl': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/managed-networkctl',
                'managed-veth-broker': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/managed-veth-broker',
                'filen-supervisor': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/filen-sync-supervisor',
                'codex-ready': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/codex-app-server-wait-ready',
                'app-capture': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/rsyslog-app-run',
                'chatgpt-capture': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-chatgpt-log-runner',
                'greeter-client': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-greeter-client',
                'greeter-session': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-greeter-supervisor',
                'greeter-power': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-greeter-power',
                'desktop-session': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-supervisor',
                'torrent-storage': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-qbittorrent-storage',
                'podman-serve': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/podman-devops-serve',
                'podman-crun': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/podman-devops-crun',
                'podman-network': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/app-veth-podman',
                'podman-acquire': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/app-veth-podman-acquire',
                'managed-lease': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-veth-acquire',
                'gpu-select': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-gpu-select',
                'credential-gate': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-credential-gate',
                'dbus-proxy-start': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-dbus-proxy-start',
                'sandbox-supervisor': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-sandbox-supervisor',
                'torrent-launcher': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-qbittorrent',
                'configured-supervisor': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-configured-supervisor',
                'private-xwayland': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-private-xwayland',
                'session-discover': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-discover',
                'session-dispatch': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-dispatch',
                'app-launcher': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app',
                'payload-gate': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate',
                'configured-payload': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-configured-payload',
                'hardware-lease': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/hardware-tuning-lease-wait',
                'power-profiles-adapter': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/hardware-tuning-power-profiles',
                'main-catalog': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-main-catalog',
                'main-launch': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-main-launch',
                'desktop-favorite': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-desktop-favorite',
                'main-ui': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-main-menu',
                'debug-session': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-debug-session',
                'fuzzel-supervisor': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-fuzzel-supervisor',
                'fuzzel-frontend': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel',
                'terminal': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal',
                'brightness': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-brightness-control',
                'tomat-surface': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-surface',
                'tomat-config': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-config',
                'tomat-hook': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-hook',
                'tomat-overlay': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-overlay',
                'power-profile-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-power-profile-menu',
                'management-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-computer-management',
                'ai-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-ai-copilots',
                'ai-action': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-ai-copilots-action',
                'ai-model-info': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-ai-model-info',
                'ai-model-install-root': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-ai-model-install-root',
                'whisper-cli': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/whisper-cli-default-model',
                'ai-llama-server': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-ai-llama-server',
                'llama-launcher': '__INSTALLER_PATH_DIR_DATA__/llama/lib/llama',
                'whisper-record-server': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/whisper-record-server',
                'whisper-record-timed': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/whisper-record-timed',
                'whisper-record-transcribe': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/whisper-record-transcribe',
                'whisper-record-toggle': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/whisper-record-toggle',
                'microphone-privacy': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-mute-default-microphone',
                'ai-coordinate': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/llama-whisper-coordinate',
                'digital-assets-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-digital-assets',
                'firewall-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-firewall-menu',
                'firewall-root': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-firewall-action-root',
                'network-scan-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-network-scan-menu',
                'bluetooth-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-bluetooth',
                'podman-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-podman-menu',
                'adb-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-adb-menu',
                'waybar-popup': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-menu',
                'remote-desktop-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-remote-desktop',
                'maintenance-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-maintenance-menu',
                'network-control-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-network-control-menu',
                'users-groups-menu': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-users-groups-menu',
                'timeshift-retention': '__INSTALLER_PATH_DIR_PERL5_SITE_PERL__/timeshift/timeshift-native.so',
                'zram-config': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/zram-config',
                'zram-storage': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/zram-storage',
                'zram-device-setup': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/zram-device-setup',
                'zram-controller': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/zram-controller',
                'zram-writeback': '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/zram-writeback'}[kind]
    if output != Path(expected):
        raise ValueError('unexpected native helper destination')
    reference = prepare_native_inputs(work, kind)
    preparing = len(sys.argv) == 4
    key = None
    secret = None
    # A missing/undeclared or unsafe source is fatal, not an optional cache error.
    inputs, artifact_inputs = input_fingerprint(work, kind, arch, with_artifact=True)
    # A cached executable must not conceal a missing required development ABI.
    list(native_pkgconfig(work, kind, '--modversion'))
    try:
        if preparing:
            key = fingerprint(work, kind, arch, artifact_inputs)
            atomic_bytes(work / 'cache-key', (key + '\n' + inputs + '\n').encode('ascii'), durable=False)
        else:
            prepared = prepared_key(work, inputs)
            if kind in TRANSFER_ABI_PACKAGES:
                # The receipt binds rendered input bytes, not a package
                # transaction between prepare and build. Recheck the ABI
                # before accepting either cache; a stale external record
                # cannot be authorized for the new identity.
                key = fingerprint(work, kind, arch, artifact_inputs)
                if prepared == key:
                    secret = signing_key(work)
            elif prepared is not None:
                key = prepared
                # Only a matching source receipt enables external reuse.
                secret = signing_key(work)
            else:
                key = fingerprint(work, kind, arch, artifact_inputs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f'native cache identity unavailable ({kind}): {type(exc).__name__}: {exc}; '
              'compiling normally', file=sys.stderr)
        key = None
    if preparing:
        return
    if kind == 'waybar':
        validator_path = work / 'menu-validation.py'
        validator = types.ModuleType('installer_waybar_menu_validation')
        exec(compile(checked_file(validator_path), str(validator_path), 'exec'), vars(validator))
        status = load_status_contract(
            checked_file(work / 'status-contract.json'),
            webapp_enabled=webapp_feature_enabled(work, kind))
        count = validator.validate(Path('__INSTALLER_PATH_DIR_ETC_SKEL_DESKTOP_CONFIG__/waybar'),
                                   output, reference, status)
        print('native_menu_contracts=' + str(count), flush=True)
    # Full synthetic acceptance belongs to fresh compilation. The exact
    # recipe, rendered sources, ABI identity, HMAC/digest and ELF checks
    # already bind a cached artifact to its previous successful admission.
    restored = restore_release(work, kind, arch, key, secret) if key else None
    restored = admit_restored_release(restored, work, kind)
    if restored is not None:
        release, label = restored
        retain_release(work, key, secret, release, restored_from=label)
        release.chmod(0o644)
        return
    if kind in ('greeter-power', 'waybar-popup'):
        gtk_surface_abi_smoke(work, kind)
    release = build(work, kind)
    verify_elf(release, arch, kind)
    if kind not in ('timeshift-retention', 'output-topology'):
        executable_admission_smoke(release, work, kind)
    if kind in ('zram-config', 'zram-storage', 'zram-device-setup', 'zram-controller', 'zram-writeback'):
        zram_executable_smoke(release, work, kind)
    if kind in PURE_POLICY_SELF_TEST_OWNERS:
        appearance_smoke(release, work, kind)
    if kind == 'ai-menu':
        ai_menu_smoke(release, work)
    if kind == 'management-menu':
        management_smoke(release, work)
    if kind == 'maintenance-menu':
        maintenance_smoke(release, work)
    if kind == 'timeshift-retention':
        library = ctypes.CDLL(str(release))
        library.timeshift_native_abi.argtypes = []
        library.timeshift_native_abi.restype = ctypes.c_int
        library.timeshift_native_init.argtypes = []
        library.timeshift_native_init.restype = None
        plan = library.timeshift_native_plan
        plan.argtypes = [ctypes.c_char_p] + [ctypes.c_uint] * 4
        plan.restype = ctypes.c_char_p
        if library.timeshift_native_abi() != 2:
            raise ValueError('unexpected Timeshift native ABI')
        library.timeshift_native_init()
        if (plan(b'QDBCIIB', 1, 1, 0, 1) != b'0011011'
                or plan(b'', 0, 0, 0, 0) != b''
                or plan(b'A', 1, 1, 1, 1) is not None
                or plan(b'B', 101, 0, 0, 0) is not None):
            raise ValueError('Timeshift native retention acceptance failed')
        listing = library.timeshift_native_listing
        listing.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        listing.restype = ctypes.c_char_p
        fixture = b'0  >  2026-11-30_00-00-00  D,W  keep\n1  >  2026-11-29_00-00-00  O\n'
        if json.loads(listing(fixture, len(fixture))) != [
                {'name': '2026-11-30_00-00-00', 'tags': ['daily', 'weekly'], 'protected': 1},
                {'name': '2026-11-29_00-00-00', 'tags': ['ondemand'], 'protected': 0}]:
            raise ValueError('Timeshift native listing acceptance failed')
        if listing(fixture + fixture, len(fixture) * 2) is not None:
            raise ValueError('Timeshift native listing admitted duplicate snapshot names')
        subprocess.run(['/usr/bin/perl', '-MFFI::Platypus', '-e',
                        'my $ffi=FFI::Platypus->new(api=>2,lib=>[$ARGV[0]]); '
                        '$ffi->function("timeshift_native_init"=>[]=>"void")->call(); '
                        'my $p=$ffi->function("timeshift_native_plan"=>'
                        '["string","uint","uint","uint","uint"]=>"string"); '
                        'die "plan" unless $p->call("DB",1,1,0,0) eq "01";',
                        str(release)], env=environment(work), cwd=work,
                       timeout=10, check=True)
    if kind == 'hardware-lease':
        lease_wait_smoke(release, work)
    print(f'native helper acceptance passed ({kind})', flush=True)
    if key and kind in TRANSFER_ABI_PACKAGES:
        # Do not publish a freshly linked binary under an identity observed
        # before a dependency changed. The accepted binary can still be
        # installed; the next build will acquire a new cache identity.
        try:
            if fingerprint(work, kind, arch, artifact_inputs) != key:
                key = secret = None
        except (OSError, ValueError, subprocess.SubprocessError):
            key = secret = None
        if key is None:
            print(f'native cache publication skipped ({kind}): ABI identity changed or unavailable',
                  file=sys.stderr)
    if key:
        retain_release(work, key, secret, release)
    release.chmod(0o644)


def appearance_main():
    """Private installer entrypoint for the seven appearance build owners.

    Reuse the common compiler, ELF and authenticated cache primitives, while
    leaving ordinary native owners' argv, preparation and admission independent.
    """
    if (len(sys.argv) not in (3, 4)
            or (len(sys.argv) == 4 and sys.argv[3] != 'prepare')
            or sys.argv[1] not in (*APPEARANCE_CANDIDATES, *HIERARCHICAL_CANDIDATES, *HARDWARE_OWNERS)
            or os.getuid() != 0 or os.geteuid() != 0):
        raise ValueError('appearance compiler requires the installer target')
    kind = sys.argv[1]
    if kind in HARDWARE_OWNERS:
        expected = Path(HARDWARE_OWNERS[kind])
    elif kind == 'webapp-runtime':
        expected = Path('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__') / WEBAPP_CANDIDATES[kind][1]
    elif kind in WEBAPP_CANDIDATES:
        expected = Path('__INSTALLER_PATH_DIR_USR_LOCAL_BIN__') / WEBAPP_CANDIDATES[kind][1]
    elif kind in CALENDAR_CANDIDATES:
        expected = Path('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__') / 'labwc-calendar-candidates' / CALENDAR_CANDIDATES[kind][1]
    else:
        expected = Path('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-appearance-candidates') / APPEARANCE_CANDIDATES[kind]
    if Path(sys.argv[2]) != expected:
        raise ValueError('unexpected native appearance candidate destination')
    work = Path(__file__).absolute().parent
    if (work.parent != Path('/tmp') or not work.name.startswith('installer-native-helper.')
            or work.is_symlink()):
        raise ValueError('native build requires the private installer staging directory')
    info = work.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_gid or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('unsafe native appearance build workspace')
    arch = native_architecture()

    # Source closure and required development ABI admission are mandatory;
    # neither a local nor an authenticated external cache can bypass them.
    inputs, artifact_inputs = input_fingerprint(work, kind, arch, with_artifact=True)
    pkgconfig = calendar_pkgconfig if kind in HIERARCHICAL_CANDIDATES else appearance_pkgconfig
    if kind not in HARDWARE_OWNERS:
        list(pkgconfig(work, kind, '--modversion'))
    else:
        list(native_pkgconfig(work, kind, '--modversion'))
    preparing = len(sys.argv) == 4
    key = secret = None
    try:
        if preparing:
            key = fingerprint(work, kind, arch, artifact_inputs)
            atomic_bytes(work / 'cache-key', (key + '\n' + inputs + '\n').encode('ascii'), durable=False)
        else:
            key = prepared_key(work, inputs)
            if key is not None:
                secret = signing_key(work)
            else:
                key = fingerprint(work, kind, arch, artifact_inputs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f'native appearance cache identity unavailable ({kind}): {type(exc).__name__}: {exc}; '
              'compiling normally', file=sys.stderr)
        key = secret = None
    if preparing:
        return

    restored = restore_release(work, kind, arch, key, secret) if key else None
    restored = admit_restored_release(restored, work, kind)
    label = None
    if restored is not None:
        release, label = restored
    else:
        release = build(work, kind)
        verify_elf(release, arch, kind)
        executable_admission_smoke(release, work, kind)
    # Current installed data is not part of an executable cache record.
    if kind in APPEARANCE_CANDIDATES:
        appearance_data_smoke(release, work, kind)
    if kind in WEBAPP_CANDIDATES:
        appearance_smoke(release, work, kind)
    if key:
        retain_release(work, key, secret, release, restored_from=label)
    release.chmod(0o644)
    print(f'native candidate compiler admission passed ({kind})', flush=True)


def help_resource_command(work):
    return ['/usr/bin/glib-compile-resources', '--generate-source', '--manual-register',
            '--c-name=labwc_help', '--sourcedir=' + str(work),
            '--target=' + str(work / 'help_resources.c'), str(work / 'help.gresource.xml')]


def prepare_help_resources(work):
    """Compile the exact rendered resource input for the Help release."""
    subprocess.run(help_resource_command(work), cwd=work, env=environment(work),
                   timeout=20, check=True)
    checked_file(work / 'help_resources.c', MAX_ARTIFACT)


def help_audit_manifest(executable, work):
    manifest = subprocess.check_output([str(executable)], cwd=work,
                                       env=environment(work), timeout=15)
    if not 0 < len(manifest) <= 65536:
        raise ValueError('invalid Help manifest size')
    return manifest


def admit_help_auditor(work, arch, cached):
    # The auditor is a headless, read-only corpus validator. Run the current
    # audit even on a hit, but retry exactly once with a fresh executable if
    # the cached copy fails. An invalid corpus still fails closed.
    if cached is not None:
        audit, label = cached
        try:
            audit.chmod(0o700)
            return audit, label, help_audit_manifest(audit, work)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            audit.unlink(missing_ok=True)
            print(f'native Help auditor cache rejected ({label}): '
                  f'{type(exc).__name__}; compiling normally', file=sys.stderr)
    audit = build(work, 'help-gtk', help_audit=True)
    verify_elf(audit, arch, 'help-gtk')
    verify_help_dependencies(audit, work, audit=True)
    return audit, None, help_audit_manifest(audit, work)


def help_main():
    """Build and admit Help in private staging; only the publisher installs it."""
    if (len(sys.argv) not in (3, 4)
            or (len(sys.argv) == 4 and sys.argv[3] != 'prepare')
            or sys.argv[1] != 'help-gtk'
            or os.getuid() != 0 or os.geteuid() != 0):
        raise ValueError('Help compiler requires the installer target')
    kind = sys.argv[1]
    expected = Path('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-help-gtk')
    if Path(sys.argv[2]) != expected:
        raise ValueError('unexpected native Help candidate destination')
    work = Path(__file__).absolute().parent
    if (work.parent != Path('/tmp') or not work.name.startswith('installer-native-helper.')
            or work.is_symlink()):
        raise ValueError('native build requires the private installer staging directory')
    info = work.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_gid or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('unsafe native Help build workspace')
    arch = native_architecture()

    # Source closure and required development ABI admission are mandatory;
    # neither a local nor an authenticated external cache can bypass them.
    inputs, artifact_inputs = input_fingerprint(work, kind, arch, with_artifact=True)
    list(help_pkgconfig(work, '--modversion'))
    preparing = len(sys.argv) == 4
    key = secret = None
    try:
        if preparing:
            key = fingerprint(work, kind, arch, artifact_inputs)
            atomic_bytes(work / 'audit-cache-key', (help_audit_key(key) + '\n').encode('ascii'), durable=False)
            atomic_bytes(work / 'cache-key', (key + '\n' + inputs + '\n').encode('ascii'), durable=False)
        else:
            key = prepared_key(work, inputs)
            if key is not None:
                secret = signing_key(work)
            else:
                key = fingerprint(work, kind, arch, artifact_inputs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f'native Help cache identity unavailable ({kind}): {type(exc).__name__}: {exc}; '
              'compiling normally', file=sys.stderr)
        key = secret = None
    if preparing:
        return

    restored = restore_release(work, kind, arch, key, secret) if key else None
    restored = admit_restored_release(restored, work, kind)
    label = None
    if restored is not None:
        release, label = restored
    else:
        prepare_help_resources(work)
        release = build(work, kind)
        verify_elf(release, arch, kind)
        verify_help_dependencies(release, work)
        verify_help_local_cli(release, work)
    # Cache only the auditor executable, never its output. Every installation
    # must validate the current rendered corpus and generate its own manifest.
    audit_key = help_audit_key(key) if key else None
    cached_audit = (restore_release(work, kind, arch, audit_key, secret, audit=True)
                    if audit_key else None)
    audit, audit_label, manifest_bytes = admit_help_auditor(work, arch, cached_audit)
    atomic_bytes(work / 'help-manifest.json', manifest_bytes, durable=False)
    if key:
        retain_release(work, key, secret, release, restored_from=label)
        retain_release(work, audit_key, secret, audit, restored_from=audit_label, audit=True)
    release.chmod(0o644)
    print(f'native Help build and corpus checks passed ({kind}); runtime acceptance required', flush=True)


def dispatch_native_build():
    if len(sys.argv) > 1 and sys.argv[1] == 'help-gtk':
        return help_main()
    # Keep the existing ordinary-native dispatcher closed. An appearance
    # owner is routed to its own equally closed installer entrypoint.
    if len(sys.argv) > 1 and sys.argv[1] in (*APPEARANCE_CANDIDATES, *HIERARCHICAL_CANDIDATES, *HARDWARE_OWNERS):
        appearance_main()
    else:
        main()


if __name__ == '__main__':
    dispatch_native_build()
