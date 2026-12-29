"""Adversarial checks for the scoped security repair; no real boot/key setup.

Integration probes explicitly skip unavailable tools/namespaces. TPM and FSS
fixtures exercise production state logic, not a real TPM or journal generation.
"""
from __future__ import annotations

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import tarfile
import time
import types
import unittest
from unittest import mock
from payload_fixture import installed_script

ROOT = Path(__file__).resolve().parents[3]
SEED = ROOT / 'd-i/forky'
LIBEXEC = SEED / 'hooks/target/usr/local/libexec'


def module(path):
    name = 'security_fixture_' + path.name.replace('-', '_').replace('.', '_')
    m = types.ModuleType(name)
    m.__file__ = str(path)
    sys.modules[name] = m
    exec(compile(path.read_bytes(), str(path), 'exec'), m.__dict__)
    return m


def shell_function(path, name):
    text = path.read_text()
    start = text.index(name + '() {')
    return text[start:text.index('\n}\n', start) + 3]


class StorageAndInitramfs(unittest.TestCase):
    def shell(self, code):
        return subprocess.run(['/bin/sh', '-c', code], capture_output=True, text=True)

    def test_every_profile_emits_private_spool_only_when_enabled(self):
        profiles = sorted((SEED/'hosts/profiles').glob('*.env'))
        self.assertEqual(len(profiles), 10)
        for profile in profiles:
            for enabled in ('true', 'false'):
                with self.subTest(profile=profile.name, enabled=enabled):
                    result = self.shell(f'''
. '{profile}'
. '{SEED}/hosts/installer/runtime.env'
. '{SEED}/hosts/installer/layout.env'
. '{SEED}/scripts/late/volatile-storage.sh'
installer_fatal() {{ echo "$*" >&2; exit 91; }}
TMPFS_VAR_SPOOL_RSYSLOG={enabled}
validate_tmpfs_policy_env
fstab_entry() {{ printf '%s %s %s %s %s %s\\n' "$@"; }}
write_rsyslog_spool_fstab
''')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if enabled == 'false':
                        self.assertEqual(result.stdout, '')
                    else:
                        size = re.search(r'^SIZE_TMPFS_VAR_SPOOL_RSYSLOG_MIB="(\d+)"$',
                                         profile.read_text(), re.M).group(1)
                        self.assertEqual(result.stdout,
                                         'tmpfs /var/spool/rsyslog tmpfs rw,nodev,nosuid,noexec,'
                                         f'mode=0700,huge=within_size,size={size}M,'
                                         'x-systemd.requires-mounts-for=/var/spool 0 0\n')
        for family in ('btrfs', 'f2fs'):
            self.assertIn('write_rsyslog_spool_fstab', (SEED/f'scripts/late/{family}-family.sh').read_text())

    def test_spool_bad_sizes_are_rejected_before_emission(self):
        for size in ('0', '01', '-1', '65537', '9999999999999', '256,exec', 'true', ''):
            result = self.shell(f'''
. '{SEED}/hosts/profiles/btrfs-de.env'
. '{SEED}/hosts/installer/runtime.env'
. '{SEED}/scripts/late/volatile-storage.sh'
installer_fatal() {{ exit 91; }}
SIZE_TMPFS_VAR_SPOOL_RSYSLOG_MIB='{size}'
validate_tmpfs_policy_env
''')
            self.assertNotEqual(result.returncode, 0, size)

    def test_partman_fstab_uses_selected_spool_policy_for_both_families(self):
        source = (SEED/'hooks/installer/partman/finish.d/99-storage-layout.sh').read_text()
        def definitions(name):
            blocks = []
            offset = 0
            while f'{name}() {{' in source[offset:]:
                start = source.index(f'{name}() {{', offset)
                offset = source.index('\n}\n', start) + 3
                blocks.append(source[start:offset])
            self.assertEqual(len(blocks), 2)
            return blocks

        emitters = definitions('emit_fstab_entries')
        filters = definitions('emit_fstab_entries_without_tmpfs')
        writers = definitions('write_fstab_file')

        for profile in sorted((SEED/'hosts/profiles').glob('*.env')):
            family = profile.name.split('-', 1)[0]
            emitter = emitters[0 if family == 'btrfs' else 1]
            for enabled in ('true', 'false'):
                with self.subTest(profile=profile.name, enabled=enabled):
                    with tempfile.TemporaryDirectory() as directory:
                        target_fstab = Path(directory)/'fstab'
                        partman_cache = Path(directory)/'partman-fstab'
                        result = self.shell(f'''
. '{profile}'
. '{SEED}/hosts/installer/runtime.env'
. '{SEED}/hosts/installer/layout.env'
ACCOUNT_USERNAME=fixture
. '{SEED}/hosts/installer/account.env'
{shell_function(SEED/'scripts/runtime/account.sh', 'runtime_account_apply_home_paths')}
runtime_account_apply_home_paths
. '{SEED}/hosts/installer/{family}.env'
set -e
TMPFS_VAR_SPOOL_RSYSLOG={enabled}
layout_bool_is_true() {{ case "$1" in true) return 0;; *) return 1;; esac; }}
layout_syncthing_home_enabled() {{ return 1; }}
device_source() {{ printf '/dev/test\\n'; }}
fstab_entry() {{ printf '%s %s %s %s %s %s\\n' "$@"; }}
prep_dir() {{ mkdir -p "$1"; }}
fatal() {{ printf '%s\\n' "$*" >&2; exit 1; }}
{emitter}
{filters[0 if family == 'btrfs' else 1]}
{writers[0 if family == 'btrfs' else 1]}
write_fstab_file '{target_fstab}' 1 1
write_fstab_file '{partman_cache}' 0 0
''')
                        self.assertEqual(result.returncode, 0, result.stderr)
                        fstab_text = target_fstab.read_text()
                        cache_text = partman_cache.read_text()
                    rows = [line.split() for line in fstab_text.splitlines()
                            if line and not line.startswith('#')]
                    spool = [row for row in rows if len(row) >= 3 and row[1] == '/var/spool/rsyslog']
                    self.assertEqual(len(spool), int(enabled == 'true'))
                    if spool:
                        self.assertEqual(spool[0][0:3], ['tmpfs', '/var/spool/rsyslog', 'tmpfs'])
                        self.assertIn('mode=0700', spool[0][3])
                        self.assertIn('x-systemd.requires-mounts-for=/var/spool', spool[0][3])
                    backing = '/var/spool' if family == 'btrfs' else '/'
                    self.assertEqual(len([row for row in rows if len(row) >= 3
                                          and row[1] == backing and row[2] == family]), 1)
                    self.assertNotIn('/var/spool/rsyslog', cache_text)
                    self.assertTrue(any(row[0:3] == ['/dev/test', backing, family]
                                        for row in (line.split() for line in cache_text.splitlines()) if len(row) == 6))

    def run_late_fstab_renderer(self, directory, records, use_busybox):
        source = (SEED/'scripts/late/target-assets.sh').read_text(encoding='utf-8')
        start = source.index('write_target_fstab_records() (')
        definition = source[start:source.index('\n)\n', start) + 3]
        # Redirect only the target directory into the private fixture. Execute
        # the actual publisher with native awk; fetch is a local template copy.
        definition = definition.replace('/target/etc', '"$FSTAB_TARGET_ETC"')
        busybox = shutil.which('busybox', path='/usr/bin:/bin')
        if use_busybox and not busybox:
            self.skipTest('BusyBox shell and awk are required for installer portability')
        shell = [busybox, 'sh'] if use_busybox else ['/bin/sh']
        preamble = '''
FSTAB_TARGET_ETC=$1
FSTAB_TEMPLATE=$2
FSTAB_BUSYBOX=$3
installer_fatal() { printf '%s\\n' "$*" >&2; exit 91; }
installer_repo_join_var() { printf '%s\\n' fixture-template; }
fetch_hook() { cp "$FSTAB_TEMPLATE" "$2"; }
installer_assert_no_unresolved_installer_placeholders() { :; }
'''
        if use_busybox:
            preamble += 'awk() { "$FSTAB_BUSYBOX" awk "$@"; }\n'
        return subprocess.run([*shell, '-c', preamble + definition + '\nwrite_target_fstab_records\n',
                               'fstab-render-fixture', str(directory),
                               str(SEED/'hooks/target/etc/fstab.tmpl'), busybox or ''],
                              input=records, capture_output=True, text=True, encoding='utf-8',
                              env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                                   'HOME': str(directory), 'TMPDIR': str(directory)}, timeout=10)

    def test_late_fstab_formatter_aligns_fields_under_host_and_busybox_awk(self):
        records = ('\n# Local filesystems\n'
                   'UUID=11111111-1111-1111-1111-111111111111 / btrfs rw,subvol=@ 0 0\n'
                   'UUID=11111111-1111-1111-1111-111111111111 /usr/local btrfs rw,subvol=@usr-local,compress=zstd 0 0\n'
                   '\nUUID=22222222-2222-2222-2222-222222222222 /home ext4 defaults 0 2\n'
                   '# Temporary storage\n'
                   'tmpfs /tmp tmpfs rw,nosuid,nodev,mode=1777 0 0\n')
        expected = None
        for use_busybox in (False, True):
            with self.subTest(busybox=use_busybox), tempfile.TemporaryDirectory(prefix='fstab render ') as directory:
                root = Path(directory)
                result = self.run_late_fstab_renderer(root, records, use_busybox)
                self.assertEqual(result.returncode, 0, result.stderr)
                text = (root/'fstab').read_text(encoding='utf-8')
                self.assertEqual(stat.S_IMODE((root/'fstab').stat().st_mode), 0o644)
                self.assertEqual(list(root.glob('.fstab.*')), [])
                self.assertNotIn('__INSTALLER_', text)
                lines = text.splitlines()[2:]
                self.assertTrue(all(line.strip() for line in lines))
                self.assertEqual([line for line in lines if line.startswith('#')],
                                 ['# Local filesystems', '# Temporary storage'])
                rows = [line for line in lines if not line.startswith('#')]
                self.assertEqual([line.split() for line in rows],
                                 [line.split() for line in records.splitlines()
                                  if line.strip() and not line.startswith('#')])
                columns = [tuple(match.start() for match in re.finditer(r'\S+', line)) for line in rows[:3]]
                self.assertTrue(all(column == columns[0] for column in columns))
                if expected is None:
                    expected = text
                self.assertEqual(text, expected)
                again = self.run_late_fstab_renderer(root, records, use_busybox)
                self.assertEqual(again.returncode, 0, again.stderr)
                self.assertEqual((root/'fstab').read_text(encoding='utf-8'), text)

    def test_late_fstab_rejection_preserves_existing_target_file(self):
        for use_busybox in (False, True):
            for records in ('', '\n# No records\n\n', '/dev/fixture / ext4 defaults 0\n',
                            '# Valid header\n/dev/fixture / ext4 defaults 0 1\ninvalid\n'):
                with self.subTest(busybox=use_busybox, records=records), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    (root/'fstab').write_text('existing target file\n', encoding='utf-8')
                    (root/'fstab').chmod(0o600)
                    result = self.run_late_fstab_renderer(root, records, use_busybox)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual((root/'fstab').read_text(encoding='utf-8'), 'existing target file\n')
                    self.assertEqual(stat.S_IMODE((root/'fstab').stat().st_mode), 0o600)
                    self.assertEqual(list(root.glob('.fstab.*')), [])

    def test_partman_validates_spool_policy_before_writing_fstab(self):
        source = SEED/'hooks/installer/partman/finish.d/99-storage-layout.sh'
        functions = '\n'.join(shell_function(source, name) for name in
                              ('layout_bool_is_true', 'layout_bool_is_false',
                               'require_layout_bool', 'validate_tmpfs_policy_config'))
        profile = SEED/'hosts/profiles/btrfs-de.env'
        for override, accepted in (('', True),
                                   ('TMPFS_VAR_SPOOL_RSYSLOG=false', True),
                                   ('TMPFS_VAR_SPOOL_RSYSLOG=invalid', False),
                                   ('SIZE_TMPFS_VAR_SPOOL_RSYSLOG_MIB=01', False),
                                   ('DIR_VAR_SPOOL_RSYSLOG=/unmanaged', False)):
            with self.subTest(override=override):
                result = self.shell(f'''
. '{profile}'
. '{SEED}/hosts/installer/runtime.env'
. '{SEED}/hosts/installer/layout.env'
{override}
fatal() {{ printf '%s\\n' "$*" >&2; exit 91; }}
{functions}
validate_tmpfs_policy_config
''')
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_finish_normalizer_accepts_only_the_selected_spool_mount(self):
        source = SEED/'hooks/installer/finish-install.d/99-normalize-finish'
        functions = '\n'.join(shell_function(source, name) for name in
                              ('managed_tmpfs_mount_mode', 'normalize_target_fstab_tmpfs_dirs'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'etc').mkdir()
            options = ('rw,nodev,nosuid,noexec,mode=0700,huge=within_size,'
                       'size=256M,x-systemd.requires-mounts-for=/var/spool')
            spool = f'tmpfs /var/spool/rsyslog tmpfs {options} 0 0\n'
            cases = ((True, spool, True), (False, '', True),
                     (True, '', False), (False, spool, False),
                     (True, spool + spool, False),
                     (True, spool.replace('mode=0700', 'mode=0755'), False),
                     (True, 'tmpfs /unmanaged tmpfs defaults 0 0\n', False))
            for enabled, extra, accepted in cases:
                with self.subTest(enabled=enabled, extra=extra, accepted=accepted):
                    (root/'etc/fstab').write_text('tmpfs /tmp tmpfs defaults 0 0\n' + extra)
                    result = self.shell(f'''
. '{SEED}/hosts/profiles/btrfs-de.env'
. '{SEED}/hosts/installer/runtime.env'
. '{SEED}/hosts/installer/layout.env'
set -eu
TARGET='{root}'
TMPFS_VAR_SPOOL_RSYSLOG={'true' if enabled else 'false'}
log() {{ printf '%s\\n' "$*" >&2; }}
bool_is_true() {{ [ "$1" = true ]; }}
require_absolute_path() {{ case "$1" in /*) :;; *) exit 90;; esac; }}
target_path_for() {{ printf '%s%s\\n' "$TARGET" "$1"; }}
ensure_empty_dir_mode() {{ printf '%s %s\\n' "$2" "$3"; }}
{functions}
normalize_target_fstab_tmpfs_dirs
''')
                    self.assertEqual(result.returncode == 0, accepted, result.stderr)
                    if accepted and enabled:
                        self.assertIn('target fstab tmpfs mountpoint /var/spool/rsyslog 0700',
                                      result.stdout)
                    if accepted and not enabled:
                        self.assertNotIn('/var/spool/rsyslog 0700', result.stdout)

    def test_actual_initramfs_function_rejects_current_and_obsolete_secret(self):
        # Source fixture only. All image metadata, enumeration and commands are
        # synthetic; this does not read /boot or invoke a package utility.
        owner = ROOT/'d-i/debian/hooks/target/usr/local/libexec/common/tpm2-policy-check'
        crypto = module(owner)
        crypto.BOOT = Path('/fixture/boot')
        crypto.STATE = Path('/fixture/state')
        safe = ['scripts/local-top/00-tpm2-cryptroot', 'scripts/local-top/cryptroot',
                '__INSTALLER_PATH_FILE_TPM2_CRYPTROOT_CONFIG__',
                '__INSTALLER_PATH_DIR_USR_LIB__/native/libcryptsetup-token-systemd-tpm2.so']
        safe += ['__INSTALLER_PATH_DIR_USR_LIB__/native/' + name + '.so.0' for name in
                 ('libtss2-esys', 'libtss2-mu', 'libtss2-rc', 'libtss2-tcti-device', 'libcrypto')]
        image_info = types.SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFREG | 0o644,
            st_uid=0, st_gid=0, st_nlink=1, st_size=8, st_mtime_ns=1, st_ctime_ns=1)
        directory_info = types.SimpleNamespace(st_dev=1, st_ino=1, st_mode=stat.S_IFDIR | 0o755,
            st_uid=0, st_gid=0, st_nlink=2, st_size=8, st_mtime_ns=1, st_ctime_ns=1)
        def metadata(path):
            if path == crypto.BOOT/'initrd.img-test':
                return image_info
            if path == crypto.BOOT or path in crypto.BOOT.parents:
                return directory_info
            raise AssertionError('unmapped fixture metadata path')
        paths = ('', 'anywhere/install-passphrase', './anywhere/install-passphrase.cred',
                 '/anywhere/crypthome.key', 'usr/local/lib/crypto/install-passphrase',
                 '/fixture/state/config.env', './fixture/state/mutation.json')
        for member in paths:
            with self.subTest(member=member):
                entries = mock.MagicMock()
                entry = types.SimpleNamespace(name='initrd.img-test',
                    stat=lambda *, follow_symlinks: image_info)
                entries.__enter__.return_value = iter((entry,))
                with mock.patch.object(crypto.Path, 'lstat', metadata), \
                     mock.patch.object(crypto.os, 'scandir', return_value=entries), \
                     mock.patch.object(crypto, 'command', return_value=('\n'.join(safe + [member]) + '\n').encode()) as capture:
                    if member:
                        with self.assertRaisesRegex(ValueError, 'private crypto material'):
                            crypto.verify_initramfs({'CRYPTO_LUKS2_ROOT': 'true'})
                    else:
                        crypto.verify_initramfs({'CRYPTO_LUKS2_ROOT': 'true'})
                    self.assertEqual(capture.call_args.args[0][-1], '/fixture/boot/initrd.img-test')
                    self.assertLessEqual(capture.call_args.kwargs['timeout'], 120)


@unittest.skipUnless(os.geteuid() == 0, 'real root/nonroot metadata fixtures')
class TailscaleMetadata(unittest.TestCase):
    def test_safe_package_modes_and_unsafe_metadata(self):
        text = (SEED/'scripts/late/tailscale.sh').read_text()
        start = text.index('for config_file in "$FILE_TAILSCALED_DEFAULT"')
        block = text[start:text.index('unset config_file config_parent', start)]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'etc/default').mkdir(parents=True, mode=0o755)
            a, b = root/'etc/default/tailscaled', root/'etc/default/syncthing'
            for mode in (0o400, 0o440, 0o444, 0o600, 0o640, 0o644, 0o700, 0o750, 0o755, 0o660, 0o666, 0o777):
                a.write_text('not executed\n'); a.chmod(mode)
                code = f'''. '{installed_script(SEED / 'scripts/common/lib.sh')}'
target_root='{root}'
FILE_TAILSCALED_DEFAULT=/etc/default/tailscaled
FILE_MANAGED_SYNCTHING_DEFAULT=/etc/default/syncthing
tailscale_fatal() {{ echo "$*" >&2; exit 94; }}
''' + block
                result = subprocess.run(['/bin/sh','-c', code], capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, not bool(mode & 0o022), (oct(mode), result.stderr))
            a.chmod(0o644)
            for attack in ('symlink', 'hardlink', 'nonroot'):
                a.unlink(missing_ok=True)
                b.unlink(missing_ok=True)
                b.write_text('fixture'); b.chmod(0o644)
                if attack == 'symlink': a.symlink_to(b)
                elif attack == 'hardlink': os.link(b, a)
                else: a.write_text('fixture'); os.chown(a, pwd.getpwnam('nobody').pw_uid, 0)
                result = subprocess.run(['/bin/sh','-c', code], capture_output=True)
                self.assertNotEqual(result.returncode, 0, attack)


class SudoAndFirewall(unittest.TestCase):
    def test_readonly_sudo_excludes_mutating_arguments(self):
        text = (SEED/'hooks/target/etc/sudoers.d/account.tmpl').read_text()
        regexes = re.findall(r'/usr/bin/(?:systemctl|journalctl) (\^[^\n]+\$)', text)
        self.assertEqual(len(regexes), 2)
        accepted = ('--no-pager status ssh.service', '--no-pager -u ssh.service -n 200')
        rejected = ('--no-pager status ssh --force', '--no-pager status --root=/tmp',
                    '--no-pager -u ssh --vacuum-size=1 -n 200', '--no-pager -u ssh --rotate -n 200',
                    '--no-pager status ssh.service\nreboot', '--no-pager status ssh.service --system')
        for value in accepted: self.assertTrue(any(re.fullmatch(r, value) for r in regexes), value)
        for value in rejected: self.assertFalse(any(re.fullmatch(r, value) for r in regexes), value)
        self.assertIn('/usr/bin/dmesg "",', text)
        self.assertNotRegex(text, r'/usr/bin/dmesg\s*,')
        if shutil.which('visudo'):
            with tempfile.NamedTemporaryFile(mode='w') as stream:
                stream.write(text.replace('__INSTALLER_ACCOUNT_USERNAME__', 'nobody')); stream.flush()
                result = subprocess.run(['visudo','-cf',stream.name],capture_output=True)
                self.assertEqual(result.returncode,0,result.stderr)

    def test_nft_only_owns_fixed_tables(self):
        m = module(SEED/'hooks/target/usr/local/sbin/desktop/nft-policy-generate.py')
        paths = {k: Path('/etc/nftables.d')/(k+'.nft') for k in ('defines','base','filter','nat','local')}
        text = m.render_nftables_conf({}, paths)
        self.assertNotIn('flush ruleset', text)
        self.assertEqual(re.findall(r'^destroy table (.*)$',text,re.M), ['inet labwc_filter','ip labwc_nat'])
        for p in ({'generator':{'nftables_conf':{'flush_ruleset': True}}},
                  {'nftables':{'filter_table':'crowdsec'}}, {'nftables':{'nat_table':'tailscale'}}):
            with self.assertRaises(m.PolicyError): m.render_nftables_conf(p, paths)
        self.assertIn('include "/etc/nftables.local.d/*.nft"', m.render_local({}))
        unit = (SEED/'hooks/target/etc/systemd/common/system/nftables.service.d/override.conf').read_text()
        self.assertNotIn('flush ruleset', unit)
        self.assertEqual(re.findall(r'^ExecStop=/usr/sbin/nft (.*)$', unit, re.M),
                         ['destroy table inet labwc_filter', 'destroy table ip labwc_nat'])

    @unittest.skipUnless(shutil.which('nft') and shutil.which('unshare'), 'nft/unshare are unavailable')
    def test_nft_foreign_table_survives_real_transaction(self):
        code = '''nft add table inet foreign_fixture &&
nft add chain inet foreign_fixture keep &&
nft -f - <<'EOF'
destroy table inet labwc_filter
destroy table ip labwc_nat
table inet labwc_filter { chain input { } }
EOF
nft list chain inet foreign_fixture keep
'''
        probe = subprocess.run(['unshare','-n','true'],capture_output=True)
        if probe.returncode: self.skipTest('network namespace creation is not permitted')
        result = subprocess.run(['unshare','-n','/bin/sh','-ec',code],capture_output=True)
        self.assertEqual(result.returncode,0,result.stderr)


class OpenVPN(unittest.TestCase):
    def setUp(self): self.m = module(LIBEXEC/'network-openvpn-import')

    def test_self_contained_profile(self):
        self.m.validate_profile(b'client\nremote vpn.example 1194 udp\nauth-user-pass\n<ca>\nfixture\n</ca>\n')

    def test_external_references_and_grammar_differentials_rejected(self):
        for value in (b'config /etc/shadow', b'ca /etc/shadow', b'auth-user-pass /etc/shadow',
                      b'up /bin/sh', b'plugin /tmp/m.so', b'--client', b'client\\\nup /tmp/a',
                      b'<ca>\n</ca>junk\nca /etc/shadow\n</ca>', b'client\x00', b'client\vup /bin/sh',
                      b'<key>\nx\n', b'http-proxy host 443 /etc/shadow', b'<ca>\nx\n</ca>\n<ca>\ny\n</ca>'):
            with self.subTest(value=value), self.assertRaises((ValueError, UnicodeError)):
                self.m.validate_profile(value)

    @unittest.skipUnless(os.geteuid() == 0, 'unprivileged subprocess credential-drop fixture')
    def test_reader_drops_privilege_and_rejects_links(self):
        uid = pwd.getpwnam('nobody').pw_uid
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory); parent.chmod(0o755)
            source = parent/'test.ovpn'; source.write_bytes(b'client\n'); os.chown(source,uid,0); source.chmod(0o600)
            argv = ['/usr/bin/python3','-I',str(LIBEXEC/'network-openvpn-import'),'--read',str(uid),str(source)]
            result = subprocess.run(argv,capture_output=True)
            self.assertEqual((result.returncode,result.stdout),(0,b'client\n'),result.stderr)
            source.unlink(); source.symlink_to('/etc/shadow')
            self.assertNotEqual(subprocess.run(argv,capture_output=True).returncode,0)
            source.unlink(); source.write_bytes(b'client\n'); source.chmod(0o600)
            self.assertNotEqual(subprocess.run(argv,capture_output=True).returncode,0)

    @unittest.skipUnless(os.geteuid() == 0, 'root-private snapshot fixture')
    def test_parser_receives_snapshot_not_reopened_caller_path(self):
        captured = []
        with tempfile.TemporaryDirectory() as directory:
            original = Path(directory)/'input.ovpn'; original.write_bytes(b'client\n')
            def run(argv, **kwargs):
                if '--read' in argv:
                    data = original.read_bytes(); original.write_bytes(b'ca /etc/shadow\n')
                    return types.SimpleNamespace(returncode=0,stdout=data)
                snapshot = Path(argv[-1]); captured.append(snapshot)
                self.assertNotEqual(snapshot,original)
                self.assertEqual(snapshot.read_bytes(),b'client\n')
                self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode),0o600)
                self.assertEqual(stat.S_IMODE(snapshot.parent.stat().st_mode),0o700)
                self.assertEqual(kwargs['env']['HOME'],'/root')
                return types.SimpleNamespace(returncode=0)
            old = os.umask(0o077)
            try:
                with mock.patch.object(self.m.subprocess,'run',side_effect=run):
                    self.assertEqual(self.m.main(['65534',str(original)]),0)
            finally: os.umask(old)
            self.assertTrue(captured)
            self.assertFalse(captured[0].exists())


class TutaExtraction(unittest.TestCase):
    def setUp(self): self.m = module(LIBEXEC/'tuta-extract')

    def test_repository_adapter_preserves_parser_file_limit_headroom(self):
        repository = module(LIBEXEC / 'apt-repo-local')
        with mock.patch.object(repository, 'digest_file', side_effect=AssertionError('post-download checksum pass')), \
             mock.patch.object(repository, 'run') as run:
            repository.extract_appimage(Path('/fixture/artifact'), Path('/fixture/output'))
        argv = run.call_args.args[0]
        self.assertEqual(argv[:2], ['/usr/local/libexec/tuta-extract', '--repository-appimage'])
        self.assertEqual(len(argv), 4)
        self.assertGreaterEqual(run.call_args.kwargs['file_limit'], self.m.MAX_IMAGE)
        self.assertEqual(run.call_args.kwargs['file_limit'], 2 * repository.MAX_DEB)

    def test_repository_stream_has_no_package_payload_wall_clock_deadline(self):
        repository = module(LIBEXEC / 'apt-repo-local')
        self.assertTrue(hasattr(repository, 'StreamReader'))
        self.assertFalse(hasattr(repository, 'DeadlineReader'))
        source = (ROOT / 'd-i/debian/hooks/target/usr/local/libexec/common/apt-repo-local.tmpl').read_text()
        self.assertNotIn('package payload streaming timed out', source)

    def test_uncertain_parser_cleanup_preserves_its_outer_vendor_workspace(self):
        repository = module(LIBEXEC / 'apt-repo-local')
        with tempfile.TemporaryDirectory() as directory:
            inbox = Path(directory)
            work = None
            with self.assertRaisesRegex(repository.OutcomeUnknown, 'workspace retained at'):
                with repository.vendor_workspace(inbox, 'postman') as work:
                    (work / 'evidence').write_bytes(b'previous parser state')
                    with mock.patch.object(repository, 'digest_file', return_value='a' * 64), \
                         mock.patch.object(repository, 'run', side_effect=repository.CommandFailure('fixture unknown', 3)):
                        repository.extract_postman(Path('/fixture/archive'), work / 'tree')
            self.assertEqual((work / 'evidence').read_bytes(), b'previous parser state')
            with self.assertRaises(repository.Error):
                with repository.vendor_workspace(inbox, 'postman') as failed:
                    raise repository.Error('ordinary parse rejection')
            self.assertFalse(failed.exists())

    def test_repository_tar_stream_limits_reject_before_over_budget_write(self):
        for attack in ('entries', 'bytes', 'sparse', 'fifo', 'hardlink', 'symlink', 'traversal'):
            with self.subTest(attack=attack), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                artifact = root / 'artifact.tar.gz'
                output = root / 'output'
                output.mkdir()
                with tarfile.open(artifact, 'w:gz', format=tarfile.PAX_FORMAT) as archive:
                    count = 3 if attack == 'entries' else 1
                    for index in range(count):
                        info = tarfile.TarInfo('Postman/item' + str(index))
                        data = b'x' * (9 if attack == 'bytes' else 1)
                        info.size = len(data)
                        if attack == 'sparse':
                            info.pax_headers = {'GNU.sparse.major': '1', 'GNU.sparse.minor': '0'}
                        elif attack == 'fifo':
                            info.type, info.size = tarfile.FIFOTYPE, 0
                        elif attack == 'hardlink':
                            info.type, info.size, info.linkname = tarfile.LNKTYPE, 0, 'Postman/item'
                        elif attack == 'symlink':
                            info.type, info.size, info.linkname = tarfile.SYMTYPE, 0, '../../escape'
                        elif attack == 'traversal':
                            info.name = '../escape'
                        archive.addfile(info, io.BytesIO(data) if info.isfile() else None)
                script = self.m.REPOSITORY_TAR.replace("'/output/tree'", repr(str(output / 'tree')))
                script = script.replace("'/artifact'", repr(str(artifact))).replace('count > 5000', 'count > 2')
                script = script.replace('total > 2147483648', 'total > 8')
                with self.assertRaises(ValueError):
                    self.m.run_parser([sys.executable, '-I', '-B', '-c', script], output)
                self.assertFalse((root / 'escape').exists())
                self.assertFalse((output / 'tree/Postman/item2').exists())
                if attack == 'bytes':
                    self.assertFalse((output / 'tree/Postman/item0').exists())

    def test_live_tree_budget_bounds_entries_expansion_and_sparse_logical_size(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index in range(3):
                (root / str(index)).touch()
            with mock.patch.object(self.m, 'MAX_ENTRIES', 2), self.assertRaises(ValueError):
                self.m.tree_budget(root)
            with (root / '0').open('wb') as stream:
                stream.truncate(1024 * 1024)
            with mock.patch.object(self.m, 'MAX_TREE', 1024), self.assertRaises(ValueError):
                self.m.tree_budget(root)

    def image(self):
        header = bytearray(64); header[:6]=b'\x7fELF\x02\x01';header[8:11]=b'AI\x02'
        struct.pack_into('<H',header,18,62);struct.pack_into('<Q',header,40,64);struct.pack_into('<HH',header,58,64,1)
        section=bytes(64);sq=bytearray(96);sq[:4]=b'hsqs';struct.pack_into('<I',sq,4,1)
        struct.pack_into('<HH',sq,28,4,0);struct.pack_into('<Q',sq,40,96)
        return bytes(header)+section+sq

    def test_offset_reads_metadata_without_execution(self):
        with tempfile.TemporaryFile() as stream:
            stream.write(self.image()); stream.seek(0)
            self.assertEqual(self.m.squashfs_offset(stream),128)
        # A padded runtime is still a Type-2 AppImage; do not execute it to
        # discover the payload offset or mistake a magic string for a superblock.
        padded = self.image()[:128] + b'hsqs' + bytes(124) + self.image()[128:]
        with tempfile.TemporaryFile() as stream:
            stream.write(padded); stream.seek(0)
            self.assertEqual(self.m.squashfs_offset(stream),256)
        stripped = bytearray(64)
        stripped[:6]=b'\x7fELF\x02\x01'; stripped[8:11]=b'AI\x02'
        struct.pack_into('<H',stripped,18,62)
        struct.pack_into('<Q',stripped,32,64)
        struct.pack_into('<HH',stripped,54,56,1)
        program = bytearray(56)
        struct.pack_into('<Q',program,8,64)
        struct.pack_into('<Q',program,32,56)
        with tempfile.TemporaryFile() as stream:
            stream.write(stripped + program + self.image()[128:]); stream.seek(0)
            self.assertEqual(self.m.squashfs_offset(stream),120)
        with mock.patch.object(self.m, 'MAX_RUNTIME_TRAILER', 64):
            with tempfile.TemporaryFile() as stream:
                stream.write(padded); stream.seek(0)
                with self.assertRaises(ValueError): self.m.squashfs_offset(stream)
        for bad in (b'#!/bin/sh\n', self.image()[:100], self.image().replace(b'hsqs',b'bad!')):
            with tempfile.TemporaryFile() as stream:
                stream.write(bad); stream.seek(0)
                with self.assertRaises(ValueError): self.m.squashfs_offset(stream)

    def test_sandbox_is_dedicated_no_network_no_host_home_and_no_appimage_exec(self):
        argv=self.m.sandbox_command(Path('/private/image'),Path('/private/output'),128,123,124)
        for value in ('--unshare-pid','--unshare-net','--unshare-ipc','--no-new-privs','--bounding-set=-all','--reuid=123','--regid=124','/usr/bin/unsquashfs'):
            self.assertIn(value,argv)
        # bwrap changes directory before setpriv changes uid. The private
        # /output mount must only be entered by the parser after that switch.
        self.assertEqual(argv[argv.index('--chdir') + 1], '/')
        self.assertEqual(argv[argv.index('--bind') + 1:argv.index('--bind') + 3],
                         ['/private/output', '/output'])
        self.assertEqual(argv[argv.index('-dest') + 1], '/output/tree')
        self.assertNotIn('--appimage-extract',argv);self.assertNotIn('/root',argv);self.assertNotIn('/home',argv)
        self.assertIn('tuta-extract', (SEED/'hooks/target/usr/lib/sysusers.d/tuta-extract.conf').read_text())

    def test_failure_reports_the_rejected_condition(self):
        result=subprocess.run([sys.executable,'-I',str(LIBEXEC/'tuta-extract')],capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('ValueError: usage: tuta-extract ARTIFACT NEW_DESTINATION',result.stderr)

    def test_parser_reports_child_failure_without_blocking_on_output(self):
        with tempfile.TemporaryDirectory() as directory:
            command = [
                sys.executable, '-I', '-c',
                'import os,sys; os.write(1,b"x"*131072); '
                'os.write(2,b"bwrap: failed to open /proc\\n"); sys.exit(42)',
            ]
            failure = r'isolated packaged extractor exited 42: .*bwrap: failed to open /proc'
            with self.assertRaisesRegex(ValueError, failure):
                self.m.run_parser(command, Path(directory))

    def test_extraction_requires_procfs_and_the_installer_target_executor(self):
        with mock.patch.object(self.m.Path,'read_text',side_effect=FileNotFoundError):
            with self.assertRaisesRegex(ValueError,'procfs is required'):
                self.m.extractor_identity()
        source = (SEED/'scripts/late/software.sh.tmpl').read_text()
        begin = source.index("# d-i's target executor mounts /proc")
        tuta = source[begin:source.index('tuta_icon_source=', begin)]
        self.assertIn('INSTALLER_TARGET_DIR="$target_root" target_exec /bin/sh -eu -c',tuta)
        self.assertNotIn('chroot "$target_root" /bin/sh -eu -c',tuta)

    @unittest.skipUnless(os.geteuid()==0,'root publication metadata fixture')
    def test_tree_modes_and_escape_special_hardlink_rejection(self):
        for attack in ('none','internal-apprun-link','escape','fifo','hardlink','escape-apprun'):
            with tempfile.TemporaryDirectory() as directory:
                root=Path(directory)/'extracted';root.mkdir()
                app=root/'AppRun';app.write_bytes(b'fixture');app.chmod(0o6755)
                if attack=='escape':(root/'bad').symlink_to('/etc/shadow')
                if attack=='fifo':os.mkfifo(root/'bad')
                if attack=='hardlink':os.link(app,root/'bad')
                if attack=='internal-apprun-link':
                    (root/'bin').mkdir()
                    app.rename(root/'bin/tuta')
                    app.symlink_to('bin/tuta')
                if attack=='escape-apprun':
                    app.unlink();app.symlink_to('/etc/shadow')
                if attack in ('none','internal-apprun-link'):
                    self.m.normalize_tree(root)
                    self.assertEqual(stat.S_IMODE(app.stat().st_mode),0o755)
                    if attack=='internal-apprun-link':
                        published=Path(directory)/'published'
                        shutil.copytree(root,published,symlinks=True)
                        self.assertTrue((published/'AppRun').is_file())
                        self.assertTrue(os.access(published/'AppRun',os.X_OK))
                else:
                    with self.assertRaises(ValueError):self.m.normalize_tree(root)

    @unittest.skipUnless(os.geteuid()==0,'root publication fixture')
    def test_hardlinked_input_never_starts_parser_or_publishes(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);image=root/'input';image.write_bytes(self.image());destination=root/'new'
            os.link(image, root / 'alias')
            with mock.patch.object(self.m.subprocess,'Popen') as parser:
                with self.assertRaises(ValueError):self.m.extract(image,destination,65534,65534)
                parser.assert_not_called()
            self.assertFalse(destination.exists())
            self.assertFalse(list(root.glob('.tuta-extract-*')))

    def test_inner_sandbox_exceptions_are_removed(self):
        text=(SEED/'hooks/target/usr/local/lib/desktop/python3/dist-packages/labwc_managed_app/profiles.py.tmpl').read_text()
        self.assertNotIn('MOZ_DISABLE_RDD_SANDBOX',text)
        self.assertIn('"inner_sandbox_args": ("--enable-sandbox",)',text)
        self.assertNotIn('"inner_sandbox_args": ("--no-sandbox",)',text)

    def test_privileged_helper_apparmor_transitions_are_explicit_and_scoped(self):
        text=(SEED/'hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        def profile(name):
            begin=text.index('profile '+name+' ')
            return text[begin:text.index('\n}\n',begin)+3]
        root=profile('labwc-network-control-action-root')
        update=profile('apt-repo-local-software-update')
        reader=profile('network-openvpn-import')
        extract=profile('tuta-extract')
        self.assertIn('/usr/local/libexec/network-openvpn-import rPx -> network-openvpn-import,',root)
        self.assertIn('/usr/local/libexec/tuta-extract rPx -> tuta-extract,',update)
        self.assertNotIn('tutanota-desktop-linux.AppImage',update)
        self.assertIn('capability setuid,',reader)
        self.assertIn('capability setgid,',reader)
        self.assertIn('owner /**.ovpn r,',reader)
        self.assertIn('/run/network-openvpn-*/*.ovpn rw,',reader)
        self.assertIn('/usr/bin/bwrap rCx -> unpack,',extract)
        self.assertIn('  profile unpack flags=(attach_disconnected, mediate_deleted) {',extract)
        self.assertIn('    / r,\n    /usr/bin/{bwrap,setpriv,unsquashfs} rix,',extract)
        self.assertIn('/output/{,**} rwkl,',extract)
        self.assertNotRegex(extract,r'AppImage.*[puPU]?[ix],')
        self.assertNotIn('flags=(unconfined',extract)


class TPMPolicy(unittest.TestCase):
    def setUp(self):
        self.m=module(ROOT/'d-i/debian/hooks/target/usr/local/libexec/common/tpm2-policy-check')

    def token(self):
        return {'tokens':{'0':{'type':'systemd-tpm2','tpm2-pin':True,'tpm2-pcr-bank':'sha256',
                               'tpm2-pcrs':[7,8,9,14],'keyslots':['1']}},'keyslots':{'1':{'type':'luks2'}}}

    def test_installer_handoff_requires_verified_exact_selected_volumes(self):
        # Data/authority fixture: native evidence is not exercised. The reader
        # is explicitly mocked and never accesses the configured target path.
        values={'CRYPTO_LUKS2_ROOT':'true','CRYPTO_LUKS2_HOME':'false',
                'ROOT_LUKS_UUID':'11111111-1111-1111-1111-111111111111','HOME_LUKS_UUID':''}
        record={'format':1,'state':'verified','devices':{'5':{'uuid':values['ROOT_LUKS_UUID']}},
                'after_sha256':{'5':'a'*64}}
        with mock.patch.object(self.m,'private_read',return_value=json.dumps(record).encode()) as reader:
            self.m.verify_bootstrap_transaction(values)
            reader.assert_called_once_with(self.m.BOOTSTRAP_TRANSACTION,1048576)
        for invalid in ('absent','malformed','pending','other-volume','extra-volume','missing-proof'):
            candidate=copy.deepcopy(record)
            if invalid=='pending':candidate['state']='enrolling'
            if invalid=='other-volume':candidate['devices']['5']['uuid']='22222222-2222-2222-2222-222222222222'
            if invalid=='extra-volume':candidate['devices']['6']={'uuid':'22222222-2222-2222-2222-222222222222'}
            if invalid=='missing-proof':candidate['after_sha256']={}
            options={'side_effect':FileNotFoundError()} if invalid=='absent' else {
                'return_value':b'{' if invalid=='malformed' else json.dumps(candidate).encode()}
            with mock.patch.object(self.m,'private_read',**options):
                with self.assertRaises(self.m.OutcomeUnknown):self.m.verify_bootstrap_transaction(values)

    def test_incomplete_installer_handoff_precedes_permanent_native_operations(self):
        with mock.patch.object(self.m.os,'geteuid',return_value=0), \
             mock.patch.object(self.m,'config',return_value={}), \
             mock.patch.object(self.m,'verify_bootstrap_transaction',side_effect=self.m.OutcomeUnknown('fixture')), \
             mock.patch.object(self.m,'pin_devices') as native:
            with self.assertRaises(self.m.OutcomeUnknown):self.m.main(['--pin-devices'])
            native.assert_not_called()

    def test_strict_final_token_policy(self):
        self.assertEqual(self.m.validate_token(self.token()),'0')
        for key,value in (('tpm2-pin',False),('tpm2-pcr-bank','sha1'),('tpm2-pcrs',[7]),('tpm2-pcrlock',True),('keyslots',['9'])):
            document=self.token();document['tokens']['0'][key]=value
            with self.assertRaises(ValueError):self.m.validate_token(document)
        document=self.token();document['tokens']['2']=copy.deepcopy(document['tokens']['0'])
        with self.assertRaises(ValueError):self.m.validate_token(document)

    def test_verification_is_token_only_nonmutating_and_detects_metadata_change(self):
        m=self.m;document=self.token()
        device=m.FD_ROOT+'5'
        with mock.patch.object(m,'metadata',return_value=document),mock.patch.object(m,'command') as command:
            m.verify_pin(device,b'123456')
            argv=command.call_args.args[0]
            for value in ('--token-only','--test-passphrase','--token-id'):self.assertIn(value,argv)
            self.assertNotIn('--key-file',argv);self.assertNotIn('systemd-cryptenroll',argv[0])
            self.assertEqual(command.call_args.kwargs['pass_fds'],(5,))
        with mock.patch.object(m,'metadata',side_effect=[document,{}]),mock.patch.object(m,'command'):
            with self.assertRaises(ValueError):m.verify_pin(device,b'123456')

    def eventlog(self):
        spec=bytearray(33);spec[:16]=b'Spec ID Event03\x00';struct.pack_into('<I',spec,24,1);struct.pack_into('<HH',spec,28,11,32)
        data=struct.pack('<II',0,3)+bytes(20)+struct.pack('<I',len(spec))+spec
        for index,kind,event in ((7,13,b'secureboot'),(8,13,b'kernel_cmdline: root=fixture'),(9,6,b'/initrd.img'),(14,13,b'mok')):
            data+=struct.pack('<IIIH',index,kind,1,11)+hashlib.sha256(event).digest()+struct.pack('<I',len(event))+event
        return data

    def test_eventlog_replay_requires_actual_measured_events(self):
        values,initrd,cmdline=self.m.replay_eventlog(self.eventlog())
        self.assertTrue(initrd and cmdline);self.assertEqual(set(values),{7,8,9,14})
        self.assertTrue(all(v!=bytes(32) for v in values.values()))
        for raw in (b'',self.eventlog()[:-1],self.eventlog()+b'bad'):
            with self.assertRaises(ValueError):self.m.replay_eventlog(raw)

    def test_completion_requires_another_boot_and_unchanged_proof(self):
        # State-machine fixture only: native evidence and authority checks are
        # mocked. Every read/write is confined to this private owned directory.
        with tempfile.TemporaryDirectory(prefix='crypto-state-fixture-') as directory:
            self.m.STATE=Path(directory)
            (self.m.STATE/'tpm2-enroll.pending').write_bytes(b'pending');(self.m.STATE/'tpm2-enroll.pending').chmod(0o600)
            def private_read(path):
                self.assertEqual(path.parent,self.m.STATE)
                return path.read_bytes()
            def atomic_write(path,data,mode=0o600):
                self.assertEqual(path.parent,self.m.STATE)
                path.write_bytes(data);path.chmod(mode)
            values={'BOOTSTRAP_CREDENTIAL_FILE':str(self.m.STATE/'install-passphrase.cred')}
            with mock.patch.object(self.m,'verify_boot_evidence',return_value={'7':'a'}), \
                 mock.patch.object(self.m,'verify_initramfs'), \
                 mock.patch.object(self.m,'fingerprints',return_value={'root':'digest'}), \
                 mock.patch.object(self.m,'private_read',side_effect=private_read), \
                 mock.patch.object(self.m,'atomic_write',side_effect=atomic_write), \
                 mock.patch.object(self.m,'boot_id',return_value='first') as boot:
                self.m.record_state(values,'enrolled')
                with self.assertRaises(ValueError):self.m.record_state(values,'complete')
                self.assertTrue((self.m.STATE/'tpm2-enroll.pending').exists())
                boot.return_value='second';self.m.record_state(values,'complete')
                self.assertFalse((self.m.STATE/'tpm2-enroll.pending').exists())
                record=json.loads((self.m.STATE/'enrollment.json').read_text())
                self.assertEqual((record['enrolled_boot_id'],record['verified_boot_id']),('first','second'))


@unittest.skipUnless(os.geteuid()==0,'root-private sealing fixture; journalctl is mocked')
class JournalSealing(unittest.TestCase):
    def setUp(self):
        self.m=module(LIBEXEC/'journal-sealing')
        self.temp=tempfile.TemporaryDirectory(dir='/root');self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name);self.m.STATE=root/'state';self.runtime=root/'run'
        self.m.STATE.mkdir(mode=0o700);self.runtime.mkdir(mode=0o700)
        self.m.KEY=self.m.STATE/'verification-key'
        self.m.RECORD=self.m.STATE/'status.json'
        self.fss=root/'fss';self.key=b'aaaaaa-bbbbbb-cccccc-dddddd-eeeeee-ff/1234-abcd\n'

    def fake_setup(self,argv,**kwargs):
        self.assertIn('--setup-keys',argv);self.assertNotIn('--force',argv)
        kwargs['stdout'].write(self.key);self.fss.write_bytes(b'fixture-fss');self.fss.chmod(0o640)
        return types.SimpleNamespace(returncode=0)

    def test_explicit_key_setup_and_rotation_not_repeated(self):
        with mock.patch.object(self.m.subprocess,'run',side_effect=self.fake_setup) as setup,mock.patch.object(self.m,'command') as command:
            record=self.m.setup('machine',self.fss)
            self.assertFalse(record['exported']);self.assertTrue(record['rotated'])
            self.assertEqual(record['verification_sha256'],hashlib.sha256(self.key).hexdigest())
            self.m.setup('machine',self.fss)
            self.assertEqual(setup.call_count,1);self.assertEqual(command.call_count,1)
            self.assertNotIn(self.key.strip(),self.m.RECORD.read_bytes())

    def test_lost_seed_never_replaces_existing_fss_generation(self):
        with mock.patch.object(self.m.subprocess,'run',side_effect=self.fake_setup),mock.patch.object(self.m,'command'):
            self.m.setup('machine',self.fss)
        self.m.KEY.unlink()
        with mock.patch.object(self.m.subprocess,'run') as setup:
            with self.assertRaisesRegex(ValueError,'cannot be recovered automatically'):
                self.m.setup('machine',self.fss)
            setup.assert_not_called()

    def test_unexported_key_survives_runtime_recreation(self):
        with mock.patch.object(self.m.subprocess,'run',side_effect=self.fake_setup) as setup,mock.patch.object(self.m,'command') as command:
            self.m.setup('machine',self.fss)
            self.runtime.rmdir()
            self.runtime.mkdir(mode=0o700)
            self.assertFalse(self.m.setup('machine',self.fss)['exported'])
            self.assertEqual(self.m.verification_key(),self.key)
            setup.assert_called_once();command.assert_called_once()


    def test_acknowledgement_deletes_persistent_key_and_survives_reboot(self):
        machine='a'*32
        real_path=Path
        self.m.JOURNAL=self.m.STATE.parent/'journal'
        (self.m.JOURNAL/machine).mkdir(parents=True)
        fss=self.m.JOURNAL/machine/'fss'
        fss.write_bytes(b'fixture-fss');fss.chmod(0o640)
        self.m.KEY.write_bytes(self.key);self.m.KEY.chmod(0o600)
        digest=hashlib.sha256(self.key).hexdigest()
        self.m.write_record({'version':1,'machine_id':machine,'exported':False,
                             'rotated':True,'verification_sha256':digest})
        with mock.patch.object(self.m,'enabled_policy',return_value=True), \
             mock.patch.object(self.m,'Path',side_effect=lambda path: self.m.STATE.parent/'machine-id' if path == '/etc/machine-id' else real_path(path)), \
             mock.patch.object(self.m,'command') as command:
            (self.m.STATE.parent/'machine-id').write_text(machine)
            self.assertEqual(self.m.main(['--acknowledge-export',digest]),0)
            self.assertFalse(self.m.KEY.exists())
            self.assertTrue(self.m.read_record(machine)['exported'])
            self.assertEqual(self.m.main(['--setup']),0)
            self.assertEqual(self.m.main(['--release-check']),0)
            command.assert_not_called()

    def test_foreign_preexisting_state_requires_recovery(self):
        self.fss.write_bytes(b'existing');self.fss.chmod(0o600)
        with mock.patch.object(self.m.subprocess,'run') as setup:
            with self.assertRaises(OSError):self.m.setup('machine',self.fss)
            setup.assert_not_called()

    def test_fss_may_be_group_readable_only_to_systemd_journal(self):
        self.fss.write_bytes(b'fixture-fss')
        self.fss.chmod(0o640)
        self.m.sealing_file(self.fss)
        self.fss.chmod(0o644)
        with self.assertRaisesRegex(ValueError,'unsafe systemd FSS'):
            self.m.sealing_file(self.fss)

    def test_verification_seed_remains_private_when_fss_is_group_readable(self):
        self.m.KEY.write_bytes(self.key)
        self.m.KEY.chmod(0o640)
        with self.assertRaisesRegex(ValueError,'unsafe private journal provisioning file'):
            self.m.verification_key()


if __name__=='__main__':unittest.main()
