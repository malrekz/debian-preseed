#!/usr/bin/python3 -I
"""Install the managed HCL's exact plugins from signed upstream binary releases.

Do not depend on version-enumeration/manifest fallback or GitHub API discovery.
The HCL stays the single version authority. No build or source patch is involved.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import sys
import urllib.parse
import zipfile

PLUGINS = frozenset(('amazon', 'ansible', 'azure', 'docker', 'googlecompute', 'proxmox', 'qemu'))
VERSION = r'[0-9]+\.[0-9]+\.[0-9]+'
ENV = {'PATH': '__INSTALLER_PATH_DIR_USR__/bin:__INSTALLER_PATH_DIR_BIN__', 'LC_ALL': 'C', 'CHECKPOINT_DISABLE': '1'}


class Error(RuntimeError):
    """An installation prerequisite or authenticity check failed."""


class PublicInputs:
    """Capture only native release inputs, never the Packer or GnuPG home."""
    def __init__(self, path: Path, *, replay: bool):
        self.path = path
        self.replay = replay
        self.bundle = None
        self.total = 0
        self.names = set()
        if replay:
            regular(path, 2147483648)
            self.bundle = zipfile.ZipFile(path, "r")
            infos = self.bundle.infolist()
            if (not 1 <= len(infos) <= 32
                    or any(re.fullmatch(r"[a-f0-9]{64}", item.filename) is None
                           or item.compress_type != zipfile.ZIP_STORED
                           or not 0 < item.file_size <= 805306368 for item in infos)
                    or len({item.filename for item in infos}) != len(infos)
                    or sum(item.file_size for item in infos) > 2147483648):
                self.bundle.close()
                raise Error("unsafe Packer public input bundle")
        else:
            try:
                self.bundle = zipfile.ZipFile(path, "x", compression=zipfile.ZIP_STORED)
                path.chmod(0o600)
            except OSError:
                self.disable_capture()

    @staticmethod
    def key(url: str) -> str:
        value = urllib.parse.urlsplit(url)
        if (value.scheme != "https" or not value.hostname or value.username
                or value.password or value.query or value.fragment
                or len(url) > 2048):
            raise Error("non-public Packer acquisition identity")
        return hashlib.sha256(url.encode("ascii")).hexdigest()

    def restore(self, url: str, destination: Path, maximum: int) -> bool:
        if not self.replay:
            return False
        key = self.key(url)
        try:
            item = self.bundle.getinfo(key)
        except KeyError:
            raise Error("required offline Packer release input missing") from None
        if not 0 < item.file_size <= maximum:
            raise Error("offline Packer input exceeds native size policy")
        with self.bundle.open(item) as source, destination.open("xb") as target:
            shutil.copyfileobj(source, target, 1024 * 1024)
        regular(destination, maximum)
        if destination.stat().st_size != item.file_size:
            raise Error("offline Packer input is truncated")
        return True

    def capture(self, url: str, source: Path) -> None:
        if self.replay or self.bundle is None:
            return
        try:
            key = self.key(url)
            if key in self.names:
                return
            length = source.stat().st_size
            self.total += length
            if len(self.names) >= 32 or self.total > 2147483648 - 1048576:
                raise ValueError("Packer capture exceeds bounds")
            self.bundle.write(source, key)
            self.names.add(key)
        except (OSError, ValueError, Error, zipfile.LargeZipFile):
            self.disable_capture()

    def disable_capture(self) -> None:
        if self.bundle is not None:
            try:
                self.bundle.close()
            except OSError:
                pass
            self.bundle = None
        if not self.replay:
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                pass
            print("warning: optional Packer public input capture failed", file=sys.stderr)

    def finish(self, success: bool) -> None:
        if self.bundle is not None:
            try:
                self.bundle.close()
            except OSError:
                success = False
            self.bundle = None
        if not self.replay and not success:
            self.path.unlink(missing_ok=True)


class PreferredInputs:
    """Reuse exact native inputs; create a replacement receipt only on a miss.

    The caller has already authenticated the bundle against its trusted
    receipt. Each fetched plugin is still authenticated by the native owner.
    """
    def __init__(self, source: Path, capture: Path):
        self.capture_path = capture
        self.reader = None
        self.writer = None
        self.used = set()
        self.missed = False
        try:
            self.reader = PublicInputs(source, replay=True)
        except (OSError, ValueError, Error, zipfile.BadZipFile):
            self.start_capture()

    def start_capture(self):
        if self.missed:
            return
        self.missed = True
        self.writer = PublicInputs(self.capture_path, replay=False)
        if self.reader is None or self.writer.bundle is None:
            return
        try:
            # A complete hit never makes another zip. After the first miss,
            # stream only already-consumed members into the replacement.
            for key in sorted(self.used):
                item = self.reader.bundle.getinfo(key)
                if self.writer.total + item.file_size > 2147483648 - 1048576:
                    raise ValueError("Packer replacement exceeds bound")
                with self.reader.bundle.open(item) as source, self.writer.bundle.open(
                        key, "w", force_zip64=True) as target:
                    shutil.copyfileobj(source, target, 1024 * 1024)
                self.writer.total += item.file_size
                self.writer.names.add(key)
        except (OSError, ValueError, Error, zipfile.BadZipFile, zipfile.LargeZipFile, KeyError):
            self.writer.disable_capture()

    def restore(self, url, destination, maximum):
        if self.reader is not None:
            try:
                if self.reader.restore(url, destination, maximum):
                    key = self.reader.key(url)
                    self.used.add(key)
                    if self.writer is not None:
                        self.writer.capture(url, destination)
                    return True
            except (OSError, ValueError, Error, zipfile.BadZipFile, KeyError):
                destination.unlink(missing_ok=True)
        self.start_capture()
        return False

    def capture(self, url, source):
        if self.writer is not None:
            self.writer.capture(url, source)

    def finish(self, success):
        if self.reader is not None:
            self.reader.finish(success)
        if self.writer is not None:
            self.writer.finish(success)
        if success and not self.missed:
            try:
                (self.capture_path.parent / "reused").touch(mode=0o600, exist_ok=False)
            except OSError:
                print("warning: optional Packer reuse marker unavailable", file=sys.stderr)


PUBLIC_INPUTS = None


def requirements(text: str) -> tuple[str, dict[str, str]]:
    # This is the intentionally small, managed template grammar, NOT a general
    # HCL parser. Fail closed on interpolation, extra blocks or non-exact pins.
    outer = re.fullmatch(r'\s*packer\s*\{\s*required_version\s*=\s*"= (' + VERSION +
                         r')"\s*required_plugins\s*\{(.*)\}\s*\}\s*', text, re.S)
    if not outer:
        raise Error('managed Packer template must contain only exact version requirements')
    body = outer[2]
    pattern = re.compile(r'\s*([a-z]+)\s*=\s*\{\s*source\s*=\s*"github\.com/hashicorp/([a-z]+)"'
                         r'\s*version\s*=\s*"= (' + VERSION + r')"\s*\}')
    plugins: dict[str, str] = {}
    while body.strip():
        match = pattern.match(body)
        if not match or match[1] != match[2] or match[1] in plugins:
            raise Error('ambiguous or unsupported managed Packer plugin requirement')
        plugins[match[1]] = match[3]
        body = body[match.end():]
    if plugins.keys() != PLUGINS:
        raise Error('managed Packer plugin inventory differs from the desktop policy')
    return outer[1], plugins


def regular(path: Path, limit: int) -> None:
    value = path.lstat()
    if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1 or not 0 < value.st_size <= limit:
        raise Error(f'not a bounded, non-linked regular file: {path}')


def directory(path: Path, *, private: bool = False) -> None:
    if not path.is_absolute():
        raise Error('managed Packer paths must be absolute')
    for parent in (*reversed(path.parents), path):
        value = parent.lstat()
        if not stat.S_ISDIR(value.st_mode):
            raise Error(f'unsafe managed Packer directory: {parent}')
    value = path.stat()
    if private and (value.st_uid != os.geteuid() or value.st_mode & 0o077):
        raise Error(f'Packer plugin directory must be account-owned and private: {path}')


def fetch(url: str, destination: Path, env: dict[str, str], maximum_bytes: int) -> None:
    if not 0 < maximum_bytes <= 805306368:
        raise Error('invalid Packer local verification byte limit')
    if PUBLIC_INPUTS is not None and PUBLIC_INPUTS.restore(url, destination, maximum_bytes):
        return
    subprocess.run(['__INSTALLER_PATH_DIR_USR_BIN__/curl', '--disable', '--fail', '--silent', '--show-error',
                    '--location', '--proto', '=https', '--proto-redir', '=https',
                    '--max-redirs', '4', '--connect-timeout', '15', '--max-time', '180',
                    '--retry', '2', '--retry-max-time', '240',
                    '--max-filesize', str(maximum_bytes),
                    '--output', str(destination), '--url', url],
                   env=env, stdin=subprocess.DEVNULL, check=True, timeout=270)
    regular(destination, maximum_bytes)
    if PUBLIC_INPUTS is not None:
        PUBLIC_INPUTS.capture(url, destination)


def archive_checksum(text: str, name: str, version: str, arch: str) -> tuple[str, str]:
    # Accept the two upstream naming generations, never URLs or arbitrary paths.
    pattern = re.compile(r'packer-plugin-' + re.escape(name) + r'_(?:v)?' +
                         re.escape(version) + r'(?:_x[0-9]+\.[0-9]+)?_linux_' + re.escape(arch) + r'\.zip')
    matches = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) != 2 or not re.fullmatch(r'[0-9a-fA-F]{64}', fields[0]):
            raise Error('malformed signed plugin checksum file')
        filename = fields[1].removeprefix('*')
        if pattern.fullmatch(filename):
            matches.append((filename, fields[0].lower()))
    if len(matches) != 1:
        raise Error(f'no unique signed Linux {arch} release for {name} {version}')
    return matches[0]


def unpack(archive: Path, destination: Path, name: str, version: str, arch: str,
           maximum_extracted: int, maximum_members: int) -> Path:
    pattern = re.compile(r'packer-plugin-' + re.escape(name) + r'_v' + re.escape(version) +
                         r'_x[0-9]+\.[0-9]+_linux_' + re.escape(arch))
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if len(members) > maximum_members or sum(item.file_size for item in members) > maximum_extracted:
            raise Error('plugin release exceeds extraction limits')
        matches = []
        names = set()
        for member in members:
            if (not re.fullmatch(r'[A-Za-z0-9._-]{1,255}', member.filename) or
                    member.filename in ('.', '..') or member.filename in names or member.flag_bits & 1):
                raise Error('unexpected path inside plugin release')
            names.add(member.filename)
            mode = member.external_attr >> 16
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                raise Error('non-regular member inside plugin release')
            if pattern.fullmatch(member.filename):
                matches.append(member)
        if len(matches) != 1:
            raise Error('plugin release has no unique expected executable')
        member = matches[0]
        output = destination / member.filename
        with bundle.open(member) as source, output.open('xb') as target:
            shutil.copyfileobj(source, target, 1024 * 1024)
        regular(output, maximum_extracted)
        with output.open('rb') as source:
            header = source.read(20)
        machine = {'amd64': 62}[arch]
        if (header[:6] != b'\x7fELF\x02\x01' or len(header) < 20 or
                int.from_bytes(header[18:20], 'little') != machine):
            raise Error('plugin executable does not match target ELF architecture')
        output.chmod(0o700)
        return output


def import_release_key(gpg: list[str], key: Path, env: dict[str, str], fingerprint: str) -> None:
    listing = subprocess.check_output(gpg + ['--with-colons', '--import-options', 'show-only',
                                           '--import', str(key)], env=env, text=True, timeout=30)
    primary = []
    pending = False
    for line in listing.splitlines():
        fields = line.split(':')
        if fields[0] == 'pub':
            pending = True
        elif fields[0] == 'fpr' and pending:
            primary.append(fields[9])
            pending = False
    if primary != [fingerprint]:
        raise Error('HashiCorp release signing-key fingerprint mismatch')
    subprocess.run(gpg + ['--import', str(key)], env=env, check=True, timeout=30)

def verify_checksums(gpg: list[str], signature: Path, sums: Path, env: dict[str, str], fingerprint: str) -> None:
    status = subprocess.check_output(gpg + ['--status-fd=1', '--verify', str(signature), str(sums)],
                                     env=env, text=True, timeout=30)
    valid = [line.split() for line in status.splitlines() if line.startswith('[GNUPG:] VALIDSIG ')]
    if len(valid) != 1 or fingerprint not in (valid[0][2], valid[0][-1]):
        raise Error('release checksum signature is not from the pinned HashiCorp key')


def verify_local_plugins(packer: Path, template: Path, root: Path,
                         plugins: dict[str, str], arch: str, env: dict[str, str]) -> None:
    """Check Packer's on-disk identities and its view of the managed HCL offline."""
    installed = subprocess.check_output([str(packer), 'plugins', 'installed'], env=env,
                                        text=True, timeout=30).splitlines()
    expected_paths = []
    for name, pin in plugins.items():
        prefix = root / 'github.com/hashicorp' / name
        pattern = re.compile(re.escape(str(prefix)) + r'/packer-plugin-' + re.escape(name) +
                             r'_v' + re.escape(pin) + r'_x[0-9]+\.[0-9]+_linux_' +
                             re.escape(arch))
        matches = [Path(line.strip()) for line in installed if pattern.fullmatch(line.strip())]
        if len(matches) != 1:
            raise Error(f'Packer does not recognize exactly one installed {name} {pin} plugin')
        binary = matches[0]
        directory(binary.parent)
        regular(binary, int(os.environ['DEVOPS_PACKER_ARCHIVE_MAXIMUM_EXTRACTED_BYTES']))
        if not os.access(binary, os.X_OK):
            raise Error(f'installed Packer plugin is not executable: {name} {pin}')
        checksum = Path(str(binary) + '_SHA256SUM')
        regular(checksum, 128)
        digest = checksum.read_text(encoding='ascii').strip()
        if not re.fullmatch(r'[0-9a-fA-F]{64}', digest):
            raise Error(f'invalid installed Packer checksum: {name} {pin}')
        expected_paths.append(str(binary))
    # Unlike init, this command only reports matching locally installed
    # binaries. It catches an HCL/CLI constraint mismatch without attempting
    # a remote GitHub plugin discovery after authenticated installation.
    required = subprocess.check_output([str(packer), 'plugins', 'required', str(template)],
                                       env=env, text=True, timeout=60)
    if any(path not in required for path in expected_paths):
        raise Error('managed Packer template does not select every verified local plugin')


def install(template: Path, packer: Path, root: Path) -> None:
    if os.geteuid() == 0:
        raise Error('Packer plugins must be provisioned as the desktop account, not root')
    directory(template.parent)
    regular(template, int(os.environ['DEVOPS_PACKER_TEMPLATE_MAXIMUM_BYTES']))
    directory(root)
    value = root.stat()
    if value.st_uid != os.geteuid() or value.st_mode & 0o007:
        raise Error('Packer plugin storage must be account-owned and not world-accessible')
    # The shared DevOps cache is normally 2770. Executable plugins and their
    # verification workspace are account-private, unlike ordinary cache data.
    root.chmod(0o700)
    directory(root, private=True)
    if not packer.is_absolute():
        raise Error('managed Packer executable path must be absolute')
    for path in (*reversed(packer.parents), packer):
        value = path.lstat()
        if (value.st_uid != 0 or value.st_mode & 0o022 or
                not (stat.S_ISDIR(value.st_mode) if path != packer else stat.S_ISREG(value.st_mode))):
            raise Error('managed Packer executable ancestry is not root-owned and protected')
    if not os.access(packer, os.X_OK):
        raise Error('managed Packer executable is not executable')
    version, plugins = requirements(template.read_text(encoding='utf-8'))
    fingerprint = os.environ['DEVOPS_PACKER_SIGNING_KEY_FINGERPRINT']
    key_url = os.environ['DEVOPS_PACKER_SIGNING_KEY_URL']
    origin = os.environ['DEVOPS_PACKER_RELEASE_ORIGIN'].rstrip('/')
    proxmox_origin = os.environ['DEVOPS_PACKER_PROXMOX_RELEASE_ORIGIN'].rstrip('/')
    proxmox_version = os.environ['DEVOPS_PACKER_PROXMOX_VERSION']
    community_releases = {
        ('proxmox', proxmox_version, 'amd64'): os.environ['DEVOPS_PACKER_PROXMOX_AMD64_SHA256'],
    }
    limits = {
        'extracted': int(os.environ['DEVOPS_PACKER_ARCHIVE_MAXIMUM_EXTRACTED_BYTES']),
        'members': int(os.environ['DEVOPS_PACKER_ARCHIVE_MAXIMUM_MEMBERS']),
    }
    arch = subprocess.check_output(['__INSTALLER_PATH_DIR_USR_BIN__/dpkg', '--print-architecture'], text=True, env=ENV).strip()
    if arch != 'amd64':
        raise Error('unsupported managed plugin architecture')
    env = dict(ENV, HOME=str(Path.home()), PACKER_PLUGIN_PATH=str(root))
    # Packer probes plugin binaries with execve. Neither shared /tmp nor a
    # noexec __INSTALLER_PATH_DIR_VAR__/tmp is an appropriate staging directory for this operation.
    with tempfile.TemporaryDirectory(prefix='.init-', dir=root) as temporary:
        work = Path(temporary)
        env['TMPDIR'] = str(work)
        probe = work / 'exec-probe'
        shutil.copyfile('__INSTALLER_PATH_DIR_USR_BIN__/true', probe)
        probe.chmod(0o700)
        try:
            subprocess.run([str(probe)], env=env, check=True, timeout=10)
        except OSError as exc:
            raise Error('Packer plugin storage is not executable; check mount and AppArmor policy') from exc
        probe.unlink()
        actual = subprocess.check_output([str(packer), 'version'], env=env, text=True, timeout=30)
        if not re.match(r'Packer v' + re.escape(version) + r'(?:\s|$)', actual):
            raise Error('managed Packer binary and exact HCL version disagree')
        home = work / 'gnupg'
        home.mkdir(mode=0o700)
        gpg = ['__INSTALLER_PATH_DIR_USR_BIN__/gpg', '--no-options', '--no-autostart', '--batch', '--no-tty', '--homedir', str(home)]
        key = work / 'release-key.asc'
        fetch(key_url, key, env, 1024 * 1024)
        import_release_key(gpg, key, env, fingerprint)
        for name, pin in plugins.items():
            print(f'Installing authenticated Packer plugin {name} {pin}', flush=True)
            if name == 'proxmox':
                expected = community_releases.get((name, pin, arch))
                if expected is None:
                    raise Error('the exact Proxmox release needs a reviewed binary digest pin')
                base = f'{proxmox_origin}/v{pin}/'
                filename = f'packer-plugin-{name}_v{pin}_x5.0_linux_{arch}.zip'
            else:
                base = f'{origin}/packer-plugin-{name}/{pin}/'
                sums_name = f'packer-plugin-{name}_{pin}_SHA256SUMS'
                sums, signature = work / sums_name, work / (sums_name + '.sig')
                fetch(base + sums_name, sums, env, 1024 * 1024)
                fetch(base + sums_name + '.sig', signature, env, 65536)
                verify_checksums(gpg, signature, sums, env, fingerprint)
                filename, expected = archive_checksum(sums.read_text(encoding='ascii'), name, pin, arch)
            archive = work / filename
            fetch(base + filename, archive, env, limits['extracted'])
            with archive.open('rb') as source:
                actual_hash = hashlib.file_digest(source, 'sha256').hexdigest()
            if actual_hash != expected:
                raise Error(f'checksum mismatch for authenticated {name} release; nothing executed')
            binary = unpack(archive, work, name, pin, arch, limits['extracted'], limits['members'])
            # Packer itself validates describe/protocol and writes its canonical
            # executable + SHA256SUM pair. Do not invent its on-disk cache format.
            subprocess.run([str(packer), 'plugins', 'install', '--path', str(binary),
                            f'github.com/hashicorp/{name}'], env=env, check=True, timeout=90)
            binary.unlink()
            archive.unlink()
        verify_local_plugins(packer, template, root, plugins, arch, env)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('template', type=Path)
    parser.add_argument('packer', type=Path)
    parser.add_argument('plugin_root', type=Path)
    acquisition = parser.add_mutually_exclusive_group()
    acquisition.add_argument('--offline-bundle', type=Path)
    acquisition.add_argument('--prefer-bundle', type=Path)
    parser.add_argument('--capture', type=Path)
    args = parser.parse_args()
    if args.offline_bundle is not None and args.capture is not None:
        parser.error('strict replay may not capture')
    if args.prefer_bundle is not None and args.capture is None:
        parser.error('preferred replay requires a replacement capture destination')
    def interrupted(signum, frame):
        raise Error('Packer plugin initialization interrupted')
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupted)
    global PUBLIC_INPUTS
    os.umask(0o077)
    success = False
    try:
        if args.offline_bundle is not None:
            PUBLIC_INPUTS = PublicInputs(args.offline_bundle, replay=True)
        elif args.prefer_bundle is not None:
            PUBLIC_INPUTS = PreferredInputs(args.prefer_bundle, args.capture)
        elif args.capture is not None:
            PUBLIC_INPUTS = PublicInputs(args.capture, replay=False)
        install(args.template, args.packer, args.plugin_root)
        success = True
        return 0
    except (Error, OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f'fatal: authenticated Packer plugin initialization failed: {exc}', file=sys.stderr)
        return 1
    finally:
        if PUBLIC_INPUTS is not None:
            PUBLIC_INPUTS.finish(success)
            PUBLIC_INPUTS = None


if __name__ == '__main__':
    raise SystemExit(main())
