"""Exercise USB artifact partition secrets staging with simulated media; no real mounts."""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / 'scripts/common'
SCRIPT = r'''
set -eu
. "$1/lifecycle.sh"
. "$1/credentials.sh"
. "$1/modules/usb-artifacts.sh"
fixture=$2
scenario=$3
USB_ARTIFACT_PART=3
USB_ARTIFACT_SECRETS_PATH=preseed/desktop/secrets
INSTALLER_HOST_PROFILE_ENV_NAME=btrfs-de-p15s
DEVOPS_APTLY_SIGNING_KEY_FILE_NAME=aptly-jcramer.xyz-gpg.asc
installer_runtime_state_dir() { printf '%s/state\n' "$fixture"; }
installer_info() { :; }
installer_error() { printf '%s\n' "$*" >&2; }
bootstrap_parser_asset_path() { printf '%s/credential-data.awk\n' "$1_source"; }
bootstrap_repo_file_value() { printf '%s\n' "$1"; }
usb_artifact_resolve_partition() {
    printf 'probe\n' >>"$fixture/calls"
    [ "$scenario" != absent ] || return 1
    printf '/dev/fixture3\n'
}
# Simulate mount contents only in the allocated fixture directory; no real
# devices, mount syscalls, kernel state or host credential paths are accessed.
mount() {
    for point do :; done
    case "$point" in "$fixture"/state/.usb-secrets-mount.??????) ;; *) return 99 ;; esac
    [ "$scenario" != mount-failed ] || return 1
    printf 'mount\n' >>"$fixture/calls"
    if [ "$scenario" != missing-directory ]; then
        mkdir -p "$point/$USB_ARTIFACT_SECRETS_PATH" || return 1
        folder="$point/$USB_ARTIFACT_SECRETS_PATH"
        case "$scenario" in
            empty-file) : >"$folder/preseed.env" ;;
            valid)
                printf 'PRESEED_PRIMARY_USERNAME=fixture\n' >"$folder/preseed.env"
                printf 'private-git-key\n' >"$folder/git_ed25519"
                printf 'ssh-ed25519 AAAA fixture\n' >"$folder/git_ed25519.pub"
                printf 'ssh-ed25519 BBBB fixture\n' >"$folder/lan_ed25519.pub"
                printf 'aptly-gpg-key\n' >"$folder/aptly-jcramer.xyz-gpg.asc"
                chmod 0644 "$folder/preseed.env" "$folder/git_ed25519" "$folder/git_ed25519.pub" \
                    "$folder/lan_ed25519.pub" "$folder/aptly-jcramer.xyz-gpg.asc"
                ;;
            partial-pair)
                printf 'PRESEED_PRIMARY_USERNAME=fixture\n' >"$folder/preseed.env"
                printf 'fixture-only\n' >"$folder/git_ed25519"
                ;;
            indirect)
                ln -s "$fixture/indirect" "$folder/preseed.env" ;;
        esac
    fi
}
umount() {
    point=$1
    case "$point" in "$fixture"/state/.usb-secrets-mount.??????) ;; *) return 99 ;; esac
    printf 'unmount\n' >>"$fixture/calls"
    [ "$scenario" != unmount-failed ] || return 1
    rm -rf "$point/preseed"
}
source_dir=$1
bootstrap_parser_asset_path() { printf '%s/credential-data.awk\n' "$source_dir"; }
installer_usb_artifact_secrets_prepare || exit "$?"
# A second call after answers.sh must reuse staged usb-secrets without re-mounting.
installer_usb_artifact_secrets_prepare || exit "$?"
installer_secret_asset_path preseed.env
installer_secret_asset_path git_ed25519
installer_secret_asset_path git_ed25519.pub
installer_secret_asset_path lan_ed25519.pub
installer_secret_asset_path aptly-jcramer.xyz-gpg.asc
'''


@unittest.skipUnless(os.geteuid() == 0, 'private installer state requires root')
class UsbArtifactSecretsTests(unittest.TestCase):
    def invoke(self, root, scenario):
        (root / 'state').mkdir(mode=0o700)
        (root / 'calls').write_text('')
        (root / 'indirect').write_text('fixture must never be copied')
        return subprocess.run(
            ['/bin/sh', '-c', SCRIPT, 'fixture', str(SOURCE), str(root), scenario],
            cwd=root, env={'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent',
                           'LC_ALL': 'C', 'TMPDIR': str(root)},
            capture_output=True, text=True, timeout=15)

    def test_valid_usb_partition_secrets_stage_privately_once_and_unmount(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            result = self.invoke(root, 'valid')
            self.assertEqual(result.returncode, 0, result.stderr)
            staged = root / 'state/usb-secrets'
            self.assertEqual(result.stdout.splitlines(), [
                str(staged / 'preseed.env'),
                str(staged / 'git_ed25519'),
                str(staged / 'git_ed25519.pub'),
                str(staged / 'lan_ed25519.pub'),
                str(staged / 'aptly-jcramer.xyz-gpg.asc'),
            ])
            self.assertEqual((staged / 'preseed.env').read_text(), 'PRESEED_PRIMARY_USERNAME=fixture\n')
            self.assertEqual((staged / 'preseed.env').stat().st_mode & 0o777, 0o600)
            self.assertEqual((staged / 'git_ed25519').stat().st_mode & 0o777, 0o600)
            self.assertEqual((staged / '.ready').read_text(), 'ready\n')
            self.assertEqual((root / 'calls').read_text().splitlines(),
                             ['probe', 'mount', 'unmount'])
            self.assertEqual(list((root / 'state').glob('.usb-secrets-mount.*')), [])

    def test_missing_or_invalid_usb_secrets_fail_without_initrd_fallback(self):
        for scenario in ('absent', 'mount-failed', 'missing-directory',
                         'empty-file', 'partial-pair', 'indirect'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                result = self.invoke(root, scenario)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse((root / 'state/usb-secrets').exists())
                calls = (root / 'calls').read_text().splitlines()
                self.assertEqual(calls.count('mount'), calls.count('unmount'))
                self.assertEqual(list((root / 'state').glob('.usb-secrets-mount.*')), [])

    def test_absent_staged_secrets_return_1_with_zero_initrd_fallback(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'state').mkdir(mode=0o700)
            code = f'''
set -eu
. "{SOURCE}/lifecycle.sh"
. "{SOURCE}/credentials.sh"
DIR_INSTALLER_RUNTIME_STATE="{root}/state"
INSTALLER_HOST_PROFILE_ENV_NAME=btrfs-de-p15s
for asset in preseed.env git_ed25519 git_ed25519.pub lan_ed25519.pub aptly-jcramer.xyz-gpg.asc; do
    if installer_secret_asset_path "$asset"; then exit 91; fi
done
'''
            result = subprocess.run(
                ['/bin/sh', '-c', code],
                cwd=root, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TMPDIR': str(root)},
                capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, '')

    def test_unknown_unmount_outcome_stops_with_status_76(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            result = self.invoke(root, 'unmount-failed')
            self.assertEqual(result.returncode, 76, result.stderr)
            self.assertFalse((root / 'state/usb-secrets').exists())
            self.assertEqual((root / 'calls').read_text().splitlines(),
                             ['probe', 'mount', 'unmount'])


if __name__ == '__main__':
    unittest.main()
