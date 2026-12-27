"""Contract tests for USB artifact partition 3 secrets and snapshot/restore.

Verifies profile variables, zero-leak retirement of external cache/offline mode
and DEBIAN_SECRETS/DEBIAN_CACHE labels, zero initrd root secret fallback,
BusyBox/Dash portability of usb-artifacts.sh, non-fatal finish-install snapshot
capture, graceful restore miss fallback, and restored-target finalization.
"""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[3]
SEED = ROOT / 'd-i/debian'
PROFILES = SEED / 'hosts/profiles'

DESKTOP_PROFILES = (
    'btrfs-de-duo', 'btrfs-de-flex-duo', 'btrfs-de-flex-trio', 'btrfs-de-flex',
    'btrfs-de-hp8570', 'btrfs-de-p15s-duo', 'btrfs-de-p15s-trio', 'btrfs-de-p15s',
    'btrfs-de-trio', 'btrfs-de', 'f2fs-de-300e', 'f2fs-de-hp14-duo',
    'f2fs-de-hp14-trio', 'f2fs-de-hp14', 'f2fs-de-hp14g7', 'f2fs-de-hp8570',
    'f2fs-de-x360-duo', 'f2fs-de-x360-trio', 'f2fs-de-x360', 'f2fs-de-x360g2',
    'f2fs-de-x360g3',
)
SERVER_PROFILES = (
    'btrfs-srv-flex-duo', 'btrfs-srv-flex-trio', 'btrfs-srv-flex', 'btrfs-srv-hp8570',
    'f2fs-srv-300e', 'f2fs-srv-hp14', 'f2fs-srv-hp14g7', 'f2fs-srv-hp8570',
    'f2fs-srv-x360g2', 'f2fs-srv-x360g3',
)
TEMPLATES = (
    ('btrfs-desktop', 'desktop'), ('btrfs-desktop-duo', 'desktop'), ('btrfs-desktop-trio', 'desktop'),
    ('btrfs-server', 'server'), ('btrfs-server-duo', 'server'), ('btrfs-server-trio', 'server'),
    ('f2fs-desktop', 'desktop'), ('f2fs-desktop-duo', 'desktop'), ('f2fs-desktop-trio', 'desktop'),
    ('f2fs-server', 'server'), ('f2fs-server-duo', 'server'), ('f2fs-server-trio', 'server'),
)


class UsbArtifactSecretsAndSnapshotTests(unittest.TestCase):
    def test_profile_usb_artifact_variables(self):
        shared = (PROFILES / 'shared.env').read_text(encoding='utf-8')
        self.assertIn("USB_ARTIFACT_PART='3'", shared)
        self.assertIn('DEVOPS_APTLY_SIGNING_KEY_FILE_NAME="aptly-jcramer.xyz-gpg.asc"', shared)
        for retired in (
            'INSTALLATION_MODE=',
            'EXTERNAL_SECRETS_',
            'EXTERNAL_CACHE_',
            'EXTERNAL_PREFETCH_',
            'DEVOPS_APTLY_SIGNING_KEY_FILE_DI_PATH',
            'DEVOPS_APTLY_SIGNING_KEY_FILE_FALLBACK',
        ):
            self.assertNotIn(retired, shared, retired)

        shared_de = (PROFILES / 'desktop/shared-de.env').read_text(encoding='utf-8')
        self.assertIn("USB_ARTIFACT_SECRETS_PATH='preseed/desktop/secrets'", shared_de)
        shared_srv = (PROFILES / 'server/shared-srv.env').read_text(encoding='utf-8')
        self.assertIn("USB_ARTIFACT_SECRETS_PATH='preseed/server/secrets'", shared_srv)

        for name in DESKTOP_PROFILES:
            text = (PROFILES / 'desktop' / f'{name}.env').read_text(encoding='utf-8')
            self.assertIn("USB_ARTIFACT_SNAPSHOT_ENABLE='false'", text, name)
            self.assertIn("USB_ARTIFACT_SNAPSHOT_MODE='snapshot'", text, name)
            self.assertIn(f"USB_ARTIFACT_SNAPSHOT_PATH='preseed/desktop/snapshot/{name}'", text, name)
        for name in SERVER_PROFILES:
            text = (PROFILES / 'server' / f'{name}.env').read_text(encoding='utf-8')
            self.assertIn("USB_ARTIFACT_SNAPSHOT_ENABLE='false'", text, name)
            self.assertIn("USB_ARTIFACT_SNAPSHOT_MODE='snapshot'", text, name)
            self.assertIn(f"USB_ARTIFACT_SNAPSHOT_PATH='preseed/server/snapshot/{name}'", text, name)
        for name, family in TEMPLATES:
            text = (PROFILES / 'templates' / f'{name}.env').read_text(encoding='utf-8')
            self.assertIn("USB_ARTIFACT_SNAPSHOT_ENABLE='false'", text, name)
            self.assertIn("USB_ARTIFACT_SNAPSHOT_MODE='snapshot'", text, name)
            self.assertIn(f"USB_ARTIFACT_SNAPSHOT_PATH='preseed/{family}/snapshot/{name}'", text, name)

    def test_zero_retired_external_cache_or_label_references_in_active_source(self):
        forbidden = re.compile(
            r'DEBIAN_SECRETS|DEBIAN_CACHE|EXTERNAL_CACHE_|EXTERNAL_SECRETS_|'
            r'EXTERNAL_PREFETCH_|INSTALLATION_MODE|prefer-offline|'
            r'artifact-input\.py|python-wheelhouse\.py|--repack-cache|'
            r'cache\.secret|deployment-restored|deployment-personal|'
            r'deployment-assets|--offline-bundle|--prefer-bundle|'
            r'--acquisition-plan|--artifact-stage|vendor-cache-keys|'
            r'AI_CACHE_STAGE|AI_CACHE_MODE|--restore-cached'
        )
        self_path = Path(__file__).resolve()
        for base in (SEED, ROOT / 'tools'):
            for path in sorted(base.rglob('*')):
                if not path.is_file():
                    continue
                if path.resolve() == self_path:
                    continue
                rel = path.relative_to(ROOT).as_posix()
                if rel.startswith('d-i/debian/catalog/'):
                    continue
                if '__pycache__' in path.parts:
                    continue
                try:
                    text = path.read_text(encoding='utf-8')
                except UnicodeDecodeError:
                    continue
                match = forbidden.search(text)
                self.assertIsNone(match, f'retired symbol {match.group(0) if match else ""} in {rel}')

    def test_secrets_resolution_has_zero_initrd_root_or_sda2_fallback(self):
        creds = (SEED / 'scripts/common/credentials.sh').read_text(encoding='utf-8')
        self.assertIn('root=$state/usb-secrets', creds)
        self.assertIn('aptly-jcramer.xyz-gpg.asc', creds)
        for forbidden in ('/$name', '/preseed.env', '/git_ed25519', '/lan_ed25519.pub', 'native-cache.key'):
            self.assertNotIn(forbidden, creds, forbidden)

        signing = (SEED / 'scripts/late/devops/signing-key.sh').read_text(encoding='utf-8')
        self.assertIn('installer_secret_asset_path', signing)
        self.assertNotIn('/aptly-jcramer.xyz-gpg.asc', signing)
        self.assertNotIn('/dev/sda2', signing)

        ssh = (SEED / 'scripts/common/ssh.sh').read_text(encoding='utf-8')
        self.assertIn('installer_secret_asset_path git_ed25519', ssh)
        self.assertIn('installer_secret_asset_path git_ed25519.pub', ssh)
        self.assertIn('installer_secret_asset_path lan_ed25519.pub', ssh)
        self.assertNotIn('preseed_env_check_file /git_ed25519', ssh)
        self.assertNotIn('preseed_env_check_file /lan_ed25519.pub', ssh)

    def test_usb_artifacts_module_portability_and_snapshot_restore_contracts(self):
        mod = (SEED / 'scripts/common/modules/usb-artifacts.sh').read_text(encoding='utf-8')
        for fn in (
            'usb_artifact_partition_path()',
            'usb_artifact_parent_disk()',
            'usb_artifact_is_install_disk()',
            'usb_artifact_resolve_partition()',
            'installer_usb_artifact_secrets_prepare()',
            'usb_snapshot_mount_source()',
            'usb_snapshot_select_di_compressor()',
            'usb_snapshot_select_target_compressor()',
            'usb_snapshot_compress_stream()',
            'usb_snapshot_decompress_file()',
            'usb_snapshot_estimate_required_kb()',
            'usb_snapshot_f2fs_xattrs_capture()',
            'usb_snapshot_f2fs_xattrs_restore()',
            'usb_snapshot_btrfs_delete_subvol()',
            'usb_snapshot_tar_capture()',
            'usb_snapshot_tar_restore()',
            'installer_usb_snapshot_capture()',
            'installer_usb_snapshot_try_restore()',
            'installer_usb_snapshot_finalize_restored_target()',
        ):
            self.assertIn(fn, mod, fn)
        # Strictly BusyBox/Dash-portable shell outside target Python3 heredocs:
        # no external stat or lsblk commands, no bash pipefail.
        shell_only = re.sub(r"<<'PYEOF'.*?^PYEOF$", '', mod, flags=re.S | re.M)
        self.assertIsNone(re.search(r'\b(lsblk|stat)\b', shell_only))
        self.assertNotIn('pipefail', shell_only)
        # Atomic staging promotion, space preflight, live /proc/mounts device lookup,
        # streaming compression, and distinct Btrfs + F2FS snapshot/restore paths.
        for token in (
            'DEV_INSTALL_DISK',
            'dns_upstream_tls_ca_name_custom',
            'installer_secret_ca_name_valid',
            'dns-upstream-ca.name',
            'snapshot.ready',
            'snapshot.meta',
            'FORMAT=2',
            'ROOT_COMPRESS=',
            'PART_COMPRESS=',
            'HAS_HOME_PART=',
            'HAS_POOL_PART=',
            'SYNCTHING_SUBVOL=',
            '.staging.$$',
            '.prev.$$',
            'df -kP',
            'du -sk',
            'live_root_dev=$(usb_snapshot_mount_source',
            'btrfs subvolume snapshot -r',
            'btrfs send',
            'btrfs receive',
            'btrfs subvolume list -o',
            'root.xattrs.json',
            'home.xattrs.json',
            'FS_IOC_GETFLAGS',
            'FS_IOC_SETFLAGS',
            'SPECIAL_MODE_BITS',
            'umask 000',
            'tar -xpf -',
            'usb-snapshot.restored',
        ):
            self.assertIn(token, mod, token)
        # Restored-target finalization renders late modules cleanly and regenerates
        # unique host identity, ZRAM/swap bindings, initramfs, and GRUB/EFI boot chain.
        for token in (
            'systemd-machine-id-setup',
            'SYSTEM_HOSTNAME',
            '/etc/hostname',
            '/etc/hosts',
            'random-seed',
            'ssh-keygen -A',
            'bootstrap_fetch_seed_file',
            'scripts/late/crypto.sh',
            'zram-swap.sh',
            'late_command_set_grub_arch_policy',
            'rebind_target_personal_storage',
            'update-initramfs -u -k all',
            'refresh_target_grub_efi',
            'install_target_grub_profiles',
            'run_target_grub_config_update',
        ):
            self.assertIn(token, mod, token)

        snap_hook = (SEED / 'hooks/installer/finish-install.d/94zz-40-usb-snapshot').read_text(encoding='utf-8')
        self.assertIn('installer_usb_snapshot_capture', snap_hook)
        self.assertIn('exit 0', snap_hook)
        self.assertNotIn('installer_fatal', snap_hook)

        cleanup_hook = (SEED / 'hooks/installer/finish-install.d/94zz-90-usb-artifacts-cleanup').read_text(encoding='utf-8')
        self.assertIn('usb-secrets', cleanup_hook)

        layout = (SEED / 'hooks/installer/partman/finish.d/99-storage-layout.sh').read_text(encoding='utf-8')
        self.assertIn('installer_usb_snapshot_try_restore btrfs', layout)
        self.assertIn('installer_usb_snapshot_try_restore f2fs', layout)

        guard = (SEED / 'scripts/preseed/guard-hook.sh').read_text(encoding='utf-8')
        self.assertIn('usb-snapshot.restored', guard)
        self.assertIn('installer_usb_snapshot_finalize_restored_target', guard)
        for skipped in (
            'hook-component-bootstrap-base.postinst',
            'hook-component-apt-setup-udeb.postinst',
            'hook-component-pkgsel.postinst',
            'hook-finish-07preseed',
        ):
            self.assertIn(skipped, guard, skipped)


if __name__ == '__main__':
    unittest.main()
