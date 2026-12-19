#!/usr/bin/python3 -I
"""Offline target installation of the pinned CLI and two independent services.

Downloads are data until their digest and ELF architecture are verified. This
program runs only inside the installer target; it never logs in or starts units.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import grp
import json
import os
from pathlib import Path
import pwd
import re
import selectors
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ENV = {'PATH': '__INSTALLER_PATH_DIR_USR_SBIN__:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_SBIN__:__INSTALLER_PATH_DIR_BIN__', 'HOME': '/nonexistent',
       'LC_ALL': 'C.UTF-8', 'SYSTEMD_OFFLINE': '1'}
MODES = {'twoWay', 'localToCloud', 'cloudToLocal', 'localBackup', 'cloudBackup'}


class Error(ValueError):
    """Fixed, non-secret policy diagnostic suitable for installation logs."""


class OutcomeUnknown(Error):
    """The private workspace must survive uncertain command termination."""


def directory(path: Path, mode: int = 0o755) -> None:
    if path == Path('/'):
        return
    directory(path.parent)
    try:
        info = path.lstat()
    except FileNotFoundError:
        # Create privately, then set the requested mode on the pinned directory.
        # d-i may keep umask 077; it must not hide public Perl/config parents.
        path.mkdir(mode=0o700)
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if os.fstat(descriptor).st_uid != 0:
                raise Error('untrusted installation directory')
            os.fchown(descriptor, 0, 0)
            os.fchmod(descriptor, mode)
            info = os.fstat(descriptor)
        finally:
            os.close(descriptor)
    private_stage_parent = path == Path('__INSTALLER_PATH_DIR_TMP__') and stat.S_IMODE(info.st_mode) == 0o1777
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
            or (info.st_mode & 0o022 and not private_stage_parent)):
        raise Error('untrusted installation directory')


def read(path: Path, maximum: int = 262144, *, private: bool = False) -> bytes:
    directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_nlink != 1 or info.st_mode & (0o077 if private else 0o022)):
            raise Error('untrusted installation input')
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise Error('installation input exceeds limit')
    return data


def publish(path: Path, data: bytes, mode: int = 0o644) -> None:
    directory(path.parent)
    if path.exists() or path.is_symlink():
        read(path, maximum=411041792)  # Refuse links or untrusted existing code.
    fd, name = tempfile.mkstemp(prefix='.filen-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        Path(name).unlink(missing_ok=True)


def command(argv: list[str], *, identity: pwd.struct_passwd | None = None) -> bytes:
    credentials = ({'user': identity.pw_uid, 'group': identity.pw_gid, 'extra_groups': []}
                   if identity is not None else {})
    if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
        raise Error('target runtime cannot pin child identities')
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env=ENV, start_new_session=True, **credentials)
    pinned = None
    selector = selectors.DefaultSelector()
    output = bytearray()
    end = time.monotonic() + 30
    try:
        pinned = os.pidfd_open(child.pid)
        selector.register(child.stdout, selectors.EVENT_READ)
        while selector.get_map():
            if time.monotonic() >= end:
                raise TimeoutError('Filen installation command deadline expired')
            for key, _ in selector.select(min(0.25, max(0, end - time.monotonic()))):
                block = os.read(key.fileobj.fileno(), 65536)
                if not block:
                    selector.unregister(key.fileobj)
                    break
                output.extend(block)
                if len(output) > 65536:
                    raise Error('Filen installation command output exceeds its bound')
        result = child.wait(timeout=max(0.01, end - time.monotonic()))
        if result:
            raise Error('Filen installation command failed')
        return bytes(output)
    except BaseException as error:
        interrupted = child.returncode is None
        if interrupted and pinned is not None:
            try:
                signal.pidfd_send_signal(pinned, 0)
                if os.getsid(child.pid) != child.pid or os.getpgid(child.pid) != child.pid:
                    raise OutcomeUnknown('Filen installation child identity changed')
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired, OutcomeUnknown):
                pass
        if interrupted or isinstance(error, (TimeoutError, KeyboardInterrupt)):
            publish(Path(__file__).absolute().parent / 'outcome-unknown.json',
                    b'{"format":1,"outcome":"unknown","cause":"child-termination-unproved"}\n', 0o600)
            raise OutcomeUnknown('command outcome unknown; private installer recovery is required') from error
        raise
    finally:
        selector.close()
        child.stdout.close()
        if pinned is not None:
            os.close(pinned)


def sync_tree(local: Path, identity, desktop_uid: int) -> None:
    directory(local.parent)
    if local.exists() or local.is_symlink():
        info = local.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != identity.pw_uid or info.st_gid != identity.pw_gid:
            raise Error('existing Filen sync tree has an unexpected owner')
    else:
        local.mkdir(mode=0o700)
        os.chown(local, identity.pw_uid, identity.pw_gid)
    # Both UIDs need default entries: desktop-created children belong to the
    # desktop UID, so the service cannot rely on the directory's owner entry.
    command(['__INSTALLER_PATH_DIR_USR_BIN__/setfacl', '--set', f'u::rwx,u:{desktop_uid}:rwx,g::---,m::rwx,o::---,'
             f'd:u::rwx,d:u:{desktop_uid}:rwx,d:u:{identity.pw_uid}:rwx,d:g::---,d:m::rwx,d:o::---',
             '--', str(local)])


def path_value(value: str) -> str:
    if (not re.fullmatch(r'/[A-Za-z0-9_./-]{1,1023}', value)
            or any(part in {'', '.', '..'} for part in value[1:].split('/'))):
        raise Error('invalid configured local path')
    return value


def remote_value(value: str) -> str:
    if (not value.startswith('/') or len(value.encode()) > 2048
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or (value != '/' and any(p in {'', '.', '..'} for p in value[1:].split('/')))):
        raise Error('invalid Filen remote directory')
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, newurl):
        return None


MAX_RELEASE_BYTES = 512 * 1024 * 1024


def download(url: str, expected: str) -> bytes:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    deadline = time.monotonic() + 300
    for hop in range(5):
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != 'https' or parsed.username or parsed.password or parsed.fragment
                or parsed.port not in (None, 443)):
            raise Error('download redirect violates the HTTPS URL policy')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Error('release download deadline exceeded')
        try:
            response = opener.open(urllib.request.Request(url, headers={'User-Agent': 'preseed-filen-installer'}),
                                   timeout=min(15, remaining))
        except urllib.error.HTTPError as error:
            with error:
                location = error.headers.get('Location')
                if error.code not in {301, 302, 303, 307, 308} or not location or hop == 4:
                    raise Error('release download HTTP failure') from None
                url = urllib.parse.urljoin(url, location)
                continue  # Validate the next origin BEFORE making its request.
        with response:
            data = bytearray()
            while True:
                if time.monotonic() >= deadline:
                    raise Error('release download deadline exceeded')
                block = response.read1(65536)
                if time.monotonic() >= deadline:
                    raise Error('release download deadline exceeded')
                if not block:
                    break
                if len(data) + len(block) > MAX_RELEASE_BYTES:
                    raise Error('release download exceeds size limit')
                data.extend(block)
        if hashlib.sha256(data).hexdigest() != expected:
            raise Error('release SHA-256 mismatch')
        return bytes(data)
    raise Error('release redirect limit exceeded')


def validate_services(identities: dict[str, pwd.struct_passwd]) -> None:
    # Admit the native executable as each service UID, with no supplementary
    # groups. Its pure self-test does not read credentials or require mounts.
    # Native unit/policy acceptance is a separate isolated gate.
    if not read(Path('__INSTALLER_PATH_DIR_USR_BIN__/getconf')).startswith(b'\x7fELF'):
        raise Error('target libc probe must be a packaged native executable')
    supervisor = '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/filen-sync-supervisor'
    if not read(Path(supervisor), maximum=16 * 1024 * 1024).startswith(b'\x7fELF'):
        raise Error('Filen supervisor must be a native executable')
    for identity in identities.values():
        command([supervisor, '--installer-self-test'], identity=identity)
        # The pinned watcher uses this probe before its shell-script fallback.
        # Check target availability as the real account before accepting either
        # unit; this command neither authenticates nor contacts a manager.
        version = command(['__INSTALLER_PATH_DIR_USR_BIN__/getconf', 'GNU_LIBC_VERSION'], identity=identity)
        if not re.fullmatch(rb'glibc [0-9]+(?:\.[0-9]+)+\n', version):
            raise Error('target libc probe did not identify glibc')
    # Leave both instances disabled. Only an explicit filenmnt request starts
    # synchronization; the static template has no boot enablement target.


def install(stage: Path, env: dict[str, str], payload_defaults: Path | None = None) -> None:
    family = env['INSTALLER_ROLE_FAMILY']
    if family not in ('desktop', 'server'):
        raise Error('invalid Filen role family')
    if family == 'desktop':
        if (payload_defaults is None or not payload_defaults.is_absolute()
                or payload_defaults.resolve(strict=True) != payload_defaults):
            raise Error('private primary payload defaults path is required')
        directory(payload_defaults)
        if stat.S_IMODE(payload_defaults.stat().st_mode) != 0o700:
            raise Error('primary payload defaults must remain private')
    version, architecture = env['FILEN_CLI_VERSION'], env['FILEN_CLI_ARCHITECTURE']
    if not re.fullmatch(r'0\.0\.[0-9]+', version) or architecture != 'amd64':
        raise Error('invalid pinned Filen release or architecture')
    if command(['__INSTALLER_PATH_DIR_USR_BIN__/dpkg', '--print-architecture']).decode().strip() != architecture:
        raise Error('Filen binary and target architectures differ')
    asset_arch = 'x64'
    url = env['FILEN_CLI_URL']
    parsed_url = urllib.parse.urlsplit(url)
    expected_name = f'filen-cli-v{version}-linux-{asset_arch}'
    if (parsed_url.scheme != 'https' or not parsed_url.netloc or parsed_url.query or
            parsed_url.fragment or parsed_url.path.rsplit('/', 1)[-1] != expected_name):
        raise Error('invalid pinned release URL')
    sha = env['FILEN_CLI_SHA256']
    if not re.fullmatch(r'[0-9a-f]{64}', sha):
        raise Error('invalid pinned release digest')
    root = path_value(env['NETWORK_SHARING_ROOT_PATH'])
    home = path_value(env['ACCOUNT_HOME'])
    home_bind = env['NETWORK_SHARING_HOME_BIND_PATH']
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}', home_bind):
        raise Error('invalid sharing home directory')
    desktop = pwd.getpwnam(env['ACCOUNT_USERNAME'])
    if desktop.pw_uid < 1000 or desktop.pw_dir != home:
        raise Error('operator account identity differs from profile')
    sharing = json.loads(read(Path('__INSTALLER_PATH_DIR_ETC_NETWORK_SHARING__/config.json')))
    if (sharing.get('version') != 3 or sharing.get('profile', {}).get('NETWORK_SHARING_ROOT_PATH') != root
            or sharing['profile'].get('NETWORK_SHARING_HOME_BIND_PATH') != home_bind
            or sharing['profile'].get('ACCOUNT_HOME') != home
            or sharing['profile'].get('ACCOUNT_USERNAME') != env['ACCOUNT_USERNAME']):
        raise Error('Filen and installed sharing paths differ')
    # Sharing is mounted only at boot. Keep the public destination empty while
    # provisioning service-owned trees in its validated private backing store.
    storage = Path(root).with_name('.' + Path(root).name + '-store') / 'root'
    if sharing.get('storage_root') != str(storage):
        raise Error('Filen and installed sharing storage differ')
    accounts = []
    for key, account in (('PRIV', 'private'), ('OFFSEC', 'offsec')):
        enabled = env[f'FILEN_CLI_{key}_ENABLE']
        if enabled not in {'true', 'false'}:
            raise Error('invalid Filen enable flag')
        if enabled == 'false':
            continue
        mode = env[f'FILEN_CLI_{key}_SYNC_MODE']
        if mode not in MODES:
            raise Error('invalid Filen sync mode')
        remote = remote_value(env[f'FILEN_CLI_{key}_REMOTE_PATH'])
        prefix = 'priv' if key == 'PRIV' else 'offsec'
        secrets = {name: read(stage / f'{prefix}-{field}', 8192, private=True)
                   for name, field in (('email', 'email'), ('password', 'password'), ('seed', '2fa_seed'))}
        if any(not value or b'\0' in value or b'\r' in value or b'\n' in value for value in secrets.values()):
            raise Error('Filen credentials must be nonempty single-line values')
        seed = re.sub(rb'[ \t]', b'', secrets['seed']).upper()
        if not re.fullmatch(rb'[A-Z2-7]{16,1024}={0,6}', seed):
            raise Error('Filen TOTP seed must be base32')
        try:
            base64.b32decode(seed + b'=' * (-len(seed) % 8))
        except binascii.Error:
            raise Error('Filen TOTP seed has invalid base32 encoding') from None
        secrets['seed'] = seed
        accounts.append((account, mode, remote, secrets))
    if not accounts:
        return
    directory(storage)
    directory(Path(root))
    if stat.S_IMODE(storage.parent.lstat().st_mode) != 0o700 or any(Path(root).iterdir()):
        raise Error('sharing backing parent is not private or public mount destination is nonempty')
    # Packaged modules are checked in the target, before publishing or enabling
    # any consumer. No compilation or managed module import occurs here.
    command(['__INSTALLER_PATH_DIR_USR_BIN__/perl', '-T', '-MMoo', '-MMooX::StrictConstructor', '-MJSON::PP', '-e', 'exit 0'])
    for tool in ('__INSTALLER_PATH_DIR_USR_BIN__/oathtool', '__INSTALLER_PATH_DIR_USR_BIN__/setfacl', '__INSTALLER_PATH_DIR_USR_BIN__/chattr'):
        if not os.access(tool, os.X_OK):
            raise Error('required target package tool is missing')
    # The optional input is a private copy of a digest-addressed cache object.
    # The pinned release hash remains the native installer's authority.
    cached = False
    binary = b''
    cache_enabled = env.get('INSTALLER_ARTIFACT_CACHE') == 'true'
    if cache_enabled:
        try:
            candidate = read(stage / 'release.input', MAX_RELEASE_BYTES, private=True)
            if candidate and hashlib.sha256(candidate).hexdigest() == sha:
                binary = candidate
                cached = True
        except (OSError, Error):
            pass  # Optional cache miss, including a corrupt or unavailable copy.
    if not cached:
        binary = download(url, sha)
    if (binary[:6] != b'\x7fELF\x02\x01' or len(binary) < 64
            or struct.unpack_from('<H', binary, 18)[0] != (62 if architecture == 'amd64' else 183)):
        raise Error('pinned release is not the configured Linux ELF architecture')
    if cache_enabled and not cached:
        try:
            # The outer installer publishes this exact file only after success.
            publish(stage / 'release.output', binary, 0o600)
        except (OSError, Error):
            pass  # A cache write must not fail the installation.
    assets = stage / 'assets'
    templates = {name: read(assets / name).decode('utf-8') for name in
                 ('etc/systemd/system/filen-sync@.service.tmpl', 'etc/apparmor.d/filen-sync.tmpl')}
    publish(Path('__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/filen'), binary, 0o755)
    unit = templates['etc/systemd/system/filen-sync@.service.tmpl'].replace('__SHARING_ROOT__', root)
    if '__' in unit:
        raise Error('unresolved Filen service token')
    publish(Path('__INSTALLER_PATH_DIR_SYSTEMD_SYSTEM__/filen-sync@.service'), unit.encode())
    identities = {}
    for account, mode, remote, secrets in accounts:
        user = 'filen-' + account
        try:
            identity = pwd.getpwnam(user)
        except KeyError:
            command(['__INSTALLER_PATH_DIR_USR_SBIN__/useradd', '--system', '--user-group', '--home-dir', '__INSTALLER_PATH_DIR_VAR_LIB__/' + user,
                     '--no-create-home', '--shell', '__INSTALLER_PATH_DIR_USR_SBIN__/nologin', user])
            identity = pwd.getpwnam(user)
        if (not 0 < identity.pw_uid < 1000 or identity.pw_dir != '__INSTALLER_PATH_DIR_VAR_LIB__/' + user
                or identity.pw_shell != '__INSTALLER_PATH_DIR_USR_SBIN__/nologin' or identity.pw_gid == 0
                or pwd.getpwuid(identity.pw_uid).pw_name != user
                or grp.getgrnam(user).gr_gid != identity.pw_gid
                or grp.getgrgid(identity.pw_gid).gr_name != user
                or set(os.getgrouplist(user, identity.pw_gid)) != {identity.pw_gid}):
            raise Error('existing Filen service account has an unexpected identity')
        identities[account] = identity
        # The service owns its own tree; the desktop account receives an ACL.
        # No shared supplementary group grants either daemon the other tree.
        local = Path(root) / user
        sync_tree(storage / user, identity, desktop.pw_uid)
        credential_root = Path('__INSTALLER_PATH_DIR_ETC_CREDSTORE__') / user
        directory(credential_root, 0o700)
        if stat.S_IMODE(credential_root.stat().st_mode) != 0o700:
            raise Error('credential directory must have mode 0700')
        for name, value in secrets.items():
            publish(credential_root / name, value, 0o600)
        registry = [{'local': str(local), 'remote': remote, 'syncMode': mode, 'disableLocalTrash': False, 'excludeDotFiles': False}]
        publish(Path('__INSTALLER_PATH_DIR_ETC_FILEN__') / (account + '.sync.json'), (json.dumps(registry, sort_keys=True) + '\n').encode())
        config = {'version': 1, 'account': account, 'local': str(local), 'remote': remote, 'sync_mode': mode}
        publish(Path('__INSTALLER_PATH_DIR_ETC_FILEN__') / (account + '.json'), (json.dumps(config, sort_keys=True) + '\n').encode())
        policy = templates['etc/apparmor.d/filen-sync.tmpl'].replace('__ACCOUNT__', account).replace('__SHARING_ROOT__', root)
        if '__' in policy:
            raise Error('unresolved Filen policy token')
        publish(Path('__INSTALLER_PATH_DIR_APPARMOR__') / user.replace('filen-', 'filen-sync-'), policy.encode())
        if family == 'desktop':
            for bookmarks, bookmark_home in (
                    (payload_defaults / '.config/gtk-3.0/bookmarks', str(home)),
                    (Path('__INSTALLER_PATH_DIR_ETC_SKEL_DESKTOP_CONFIG__/gtk-3.0/bookmarks'), '$HOME')):
                directory(bookmarks.parent)
                rows = read(bookmarks).decode().splitlines()
                bookmark = f'file://{bookmark_home}/{home_bind}/{user}'
                if not any(row.split()[0] == bookmark for row in rows if row.strip()):
                    rows.append(bookmark + ' ' + user)
                publish(bookmarks, ('\n'.join(rows) + '\n').encode())
    validate_services(identities)
    publish(Path('__INSTALLER_PATH_DIR_USR_LOCAL_SHARE_DOC__/filen-cli/INSTALLATION.json'),
            (json.dumps({'version': version, 'architecture': architecture, 'url': url, 'sha256': sha,
                         'trust': 'Pinned publisher release bytes; SHA-256 is not a vendor signature.'}, sort_keys=True) + '\n').encode())
    print('filen_install outcome=staged accounts=' + ','.join(row[0] for row in accounts))


if __name__ == '__main__':
    try:
        if os.geteuid() != 0 or len(sys.argv) != 3:
            raise Error('root target installer with a private staging directory required')
        stage = Path(path_value(sys.argv[1]))
        if stage.parent != Path('__INSTALLER_PATH_DIR_TMP__') or not re.fullmatch(r'installer-filen\.[A-Za-z0-9]{6}', stage.name):
            raise Error('unexpected private staging path')
        directory(stage)
        if stat.S_IMODE(stage.stat().st_mode) != 0o700:
            raise Error('staging directory must have mode 0700')
        install(stage, dict(os.environ), Path(path_value(sys.argv[2])))
    except OutcomeUnknown:
        print('filen_install outcome=unknown cause=child-termination-unproved; retain private recovery evidence', file=sys.stderr)
        raise SystemExit(76)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        # urllib exceptions can contain signed redirect URLs. Credentials,
        # remote payloads and raw exception text never enter installer logs.
        cause = str(error) if isinstance(error, Error) else type(error).__name__
        print('filen_install outcome=failed cause=' + cause, file=sys.stderr)
        raise SystemExit(1)
