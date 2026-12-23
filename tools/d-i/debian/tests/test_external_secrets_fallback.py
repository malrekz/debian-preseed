"""Exercise optional credential selection with simulated media; no real mounts."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

SOURCE = Path(__file__).resolve().parents[1] / 'scripts/common'
SCRIPT = r'''
set -eu
. "$1/lifecycle.sh"
. "$1/credentials.sh"
. "$1/modules/external-storage.sh"
fixture=$2
scenario=$3
EXTERNAL_SECRETS_ENABLE=true
EXTERNAL_SECRETS_REQUIRED=$4
INSTALLER_HOST_PROFILE_ENV_NAME=btrfs-de-p15s
SSH_SERVER_ENABLE=true
SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE=true
installer_runtime_state_dir() { printf '%s/state\n' "$fixture"; }
installer_info() { :; }
installer_error() { :; }
installer_desktop_class_selected() { return 0; }
installer_class_selected() { return 1; }
installer_cmdline_value() { return 1; }
external_tools_ready() { [ "$scenario" != tools-unavailable ]; }
external_find_volume() {
    printf 'probe\n' >>"$fixture/calls"
    case "$scenario" in absent) return 1 ;; ambiguous) return 2 ;; esac
    printf '/dev/fixture|fs-uuid|part-uuid|fixture\n'
}
external_volume_unused() { [ "$scenario" != busy ]; }
external_cache_identity() { printf '42|8:1\n'; }
external_mounted_single_device() { [ "$scenario" != identity-rejected ]; }
external_regular_size() { wc -c <"$1" | awk '{print $1}'; }
# Simulate mount contents only in the allocated fixture directory; no real
# devices, mount syscalls, kernel state or host credential paths are accessed.
mount() {
    for point do :; done
    case "$point" in "$fixture"/state/.secrets-mount.??????) ;; *) return 99 ;; esac
    [ "$scenario" != mount-failed ] || return 1
    printf 'mount\n' >>"$fixture/calls"
    if [ "$scenario" != missing-directory ]; then
        mkdir -m 0755 "$point/$INSTALLER_HOST_PROFILE_ENV_NAME" || return 1
        folder="$point/$INSTALLER_HOST_PROFILE_ENV_NAME"
        case "$scenario" in
            empty-file) : >"$folder/preseed.env" ;;
            valid|partial-pair)
                printf 'PRESEED_PRIMARY_USERNAME=fixture\n' >"$folder/preseed.env"
                chmod 0644 "$folder/preseed.env"
                if [ "$scenario" = partial-pair ]; then
                    printf 'fixture-only\n' >"$folder/git_ed25519"
                fi ;;
            indirect)
                ln -s "$fixture/indirect" "$folder/preseed.env" ;;
        esac
    fi
}
umount() {
    point=$1
    case "$point" in "$fixture"/state/.secrets-mount.??????) ;; *) return 99 ;; esac
    printf 'unmount\n' >>"$fixture/calls"
    [ "$scenario" != unmount-failed ] || return 1
    folder="$point/$INSTALLER_HOST_PROFILE_ENV_NAME"
    if [ -d "$folder" ]; then
        rm -f "$folder/preseed.env" "$folder/git_ed25519" "$folder/git_ed25519.pub"
        rmdir "$folder"
    fi
}
installer_external_secrets_prepare || exit "$?"
# The early hook calls the selector a second time after answers.sh. A
# frozen fallback must not probe or mount again.
installer_external_secrets_prepare || exit "$?"
installer_secret_asset_path preseed.env
installer_secret_asset_path git_ed25519
installer_secret_asset_path git_ed25519.pub
installer_secret_asset_path lan_ed25519.pub
'''


@unittest.skipUnless(os.geteuid() == 0, 'private installer state requires root')
class ExternalSecretsFallbackTests(unittest.TestCase):
    def invoke(self, root, scenario, required=False):
        (root / 'state').mkdir(mode=0o700)
        (root / 'calls').write_text('')
        (root / 'indirect').write_text('fixture must never be copied')
        return subprocess.run(
            ['/bin/sh', '-c', SCRIPT, 'fixture', str(SOURCE), str(root),
             scenario, 'true' if required else 'false'],
            cwd=root, env={'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent',
                           'LC_ALL': 'C', 'TMPDIR': str(root)},
            capture_output=True, text=True, timeout=15)

    def test_optional_misses_freeze_initrd_and_never_repeat_probe(self):
        for scenario in ('empty-directory', 'empty-file', 'missing-directory',
                         'tools-unavailable', 'absent', 'ambiguous', 'busy',
                         'mount-failed', 'identity-rejected', 'indirect'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                result = self.invoke(root, scenario)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(),
                                 ['/preseed.env', '/git_ed25519',
                                  '/git_ed25519.pub', '/lan_ed25519.pub'])
                staged = root / 'state/external-secrets'
                self.assertEqual({p.name for p in staged.iterdir()}, {'.profile'})
                calls = (root / 'calls').read_text().splitlines()
                self.assertLessEqual(calls.count('probe'), 1)
                self.assertEqual(calls.count('mount'), calls.count('unmount'))
                self.assertEqual(list((root / 'state').glob('.secrets-mount.*')), [])

    def test_markerless_media_and_ordinary_modes_are_accepted(self):
        for scenario in ('valid', 'partial-pair'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                result = self.invoke(root, scenario)
                self.assertEqual(result.returncode, 0, result.stderr)
                selected = root / 'state/external-secrets/preseed.env'
                self.assertEqual(result.stdout.splitlines(),
                                 [str(selected), '/git_ed25519',
                                  '/git_ed25519.pub', '/lan_ed25519.pub'])
                self.assertEqual(selected.read_text(), 'PRESEED_PRIMARY_USERNAME=fixture\n')
                self.assertEqual(selected.stat().st_mode & 0o777, 0o600)
                self.assertEqual((root / 'calls').read_text().splitlines(),
                                 ['probe', 'mount', 'unmount'])

    def test_required_media_is_not_silently_downgraded(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            result = self.invoke(root, 'empty-directory', required=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertFalse((root / 'state/external-secrets').exists())

    def test_unknown_unmount_outcome_still_stops_preflight(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            result = self.invoke(root, 'unmount-failed')
            self.assertEqual(result.returncode, 76, result.stderr)
            self.assertFalse((root / 'state/external-secrets').exists())
            self.assertEqual((root / 'calls').read_text().splitlines(),
                             ['probe', 'mount', 'unmount'])

    def test_external_tools_ready_rejects_busybox_blkid_and_installs_util_linux_udeb(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            bindir = root / 'bin'
            bindir.mkdir()
            busybox = bindir / 'busybox'
            busybox.write_text('#!/bin/sh\n[ "$1" = -p ] && exit 1\nprintf \'/dev/sda1: LABEL="DEBIAN_CACHE" UUID="11111111-1111-4111-8111-111111111111" TYPE="btrfs"\\n\'\n')
            busybox.chmod(0o755)
            (bindir / 'blkid').symlink_to(busybox)
            marker = root / 'anna-called'
            code = f'''
set -eu
. "{SOURCE}/source.sh"
. "{SOURCE}/modules/external-storage.sh"
anna-install() {{
    printf '%s\\n' "$*" >"{marker}"
    rm -f "{bindir}/blkid"
    printf '#!/bin/sh\\n[ "$1" = -p ] && [ "$2" = -o ] && [ "$3" = export ] && exit 2\\nexit 1\\n' >"{bindir}/blkid"
    chmod 0755 "{bindir}/blkid"
}}
grep() {{
    [ "$1" = -qw ] && [ "$2" = btrfs ] && return 0
    command grep "$@"
}}
external_tools_ready
'''
            result = subprocess.run(
                ['/bin/sh', '-c', code],
                env={'PATH': f'{bindir}:/usr/bin:/bin', 'LC_ALL': 'C', 'TMPDIR': str(root)},
                capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(marker.read_text().strip(), 'util-linux-udeb')

    def test_external_probe_block_export_busybox_fallback(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            bindir = root / 'bin'
            bindir.mkdir()
            busybox = bindir / 'busybox'
            busybox.write_text('#!/bin/sh\n[ "$1" = -p ] && exit 1\nprintf \'/dev/sda1: LABEL="DEBIAN_CACHE" UUID="11111111-1111-4111-8111-111111111111" TYPE="btrfs" PARTUUID="22222222-2222-4222-8222-222222222222"\\n\'\n')
            busybox.chmod(0o755)
            (bindir / 'blkid').symlink_to(busybox)
            code = f'. "{SOURCE}/source.sh"\nexternal_probe_block_export /dev/sda1\n'
            result = subprocess.run(
                ['/bin/sh', '-c', code],
                env={'PATH': f'{bindir}:/usr/bin:/bin', 'LC_ALL': 'C', 'TMPDIR': str(root)},
                capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = set(result.stdout.splitlines())
            self.assertIn('LABEL=DEBIAN_CACHE', lines)
            self.assertIn('UUID=11111111-1111-4111-8111-111111111111', lines)
            self.assertIn('TYPE=btrfs', lines)
            self.assertIn('PART_ENTRY_UUID=22222222-2222-4222-8222-222222222222', lines)


if __name__ == '__main__':
    unittest.main()
