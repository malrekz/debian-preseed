"""Isolated fixture tests for ISO-backed USB ESP discovery and MOK export cleanup."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from isolation import require_test_isolation

require_test_isolation()

SOURCE = Path(__file__).resolve().parents[1] / "scripts/late/grub.sh"


def function_source(text, name):
    start = re.search(r"^" + re.escape(name) + r"\(\) [({]", text, re.M)
    if start is None:
        raise ValueError(name)
    following = re.search(r"^\w+\(\) [({]", text[start.end():], re.M)
    end = start.end() + following.start() if following else len(text)
    return text[start.start():end]


class USBESPTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        for directory in ("dev", "sys/class/block", "sys/devices", "proc", "target/state", "runtime"):
            (self.root / directory).mkdir(parents=True)
        (self.root / "dev/null").touch()
        for disk in ("sda", "sdb", "nvme0n1"):
            parent = self.root / "sys/devices" / disk
            (parent / "device").mkdir(parents=True)
            (self.root / "sys/class/block" / disk).symlink_to(parent)
            (self.root / "dev" / disk).touch()
            for number in (1, 2):
                leaf = disk + ("p" if disk.startswith("nvme") else "") + str(number)
                partition = parent / leaf
                partition.mkdir()
                (partition / "partition").write_text(str(number) + "\n")
                (self.root / "sys/class/block" / leaf).symlink_to(partition)
                (self.root / "dev" / leaf).touch()
        virtual = self.root / "sys/devices/loop0"
        virtual.mkdir()
        (self.root / "sys/class/block/loop0").symlink_to(virtual)
        (self.root / "dev/loop0").touch()
        self.mounts = self.root / "proc/mounts"
        self.mounts.write_text(
            f"{self.root}/dev/sda2 /hd-media ext4 ro 0 0\n"
            f"{self.root}/dev/loop0 /cdrom iso9660 ro 0 0\n")
        for cert in ("MOK.pem", "MOK.der", "MOK.key"):
            (self.root / "target/state" / cert).write_text(cert)
        names = (
            "installer_usb_block_device", "installer_usb_parent_disk",
            "installer_usb_fat_device", "installer_usb_first_partition",
            "installer_usb_source_for_path", "installer_usb_efi_device_from_seed_context",
            "installer_rescue_usb_search_uuid", "installer_canonical_device_path",
            "installer_same_device_path", "installer_usb_mountpoint_for_device",
            "installer_usb_mount_options", "installer_mountpoint_is_writable",
            "sync_target_secure_boot_bundle_to_installer_usb",
        )
        source = SOURCE.read_text()
        self.code = "\n".join(function_source(source, name) for name in names)
        for marker, directory in (("DEV", "dev"), ("SYS", "sys"), ("PROC", "proc")):
            self.code = self.code.replace("__INSTALLER_PATH_DIR_" + marker + "__",
                                          str(self.root / directory))

    def invoke(self, operation, *, fdisk_mode="typed", scenario="normal", shell=("/bin/dash",)):
        stubs = r'''
installer_usb_block_device() {
    case "$1" in "$ROOT"/dev/*) [ -f "$1" ] ;; *) return 1 ;; esac
}
fdisk() {
    case "$5" in "$ROOT"/dev/sda|"$ROOT"/dev/sdb) ;; *) return 91 ;; esac
    case "$FDISK_MODE" in
      typed) printf '%s EFI System\n' "$5"1 ;;
      ambiguous) printf '%s EFI System\n' "$5"1 "$5"2 ;;
      foreign) printf '%s EFI System\n' "$ROOT/dev/sdb1" ;;
      legacy) printf '%s Linux filesystem\n' "$5"1 ;;
      error) return 1 ;;
    esac
}
blkid() {
    case "$5" in
      "$ROOT/dev/sda1"|"$ROOT/dev/sdb1")
        case "$2" in TYPE) printf 'vfat\n' ;; UUID) printf 'ABCD-1234\n' ;; *) return 1 ;; esac ;;
      "$ROOT/dev/sda2"|"$ROOT/dev/nvme0n1p1") printf 'ext4\n' ;;
      *) return 1 ;;
    esac
}
warn() { printf '%s\n' "$*" >&2; }
installer_fatal() { printf '%s\n' "$*" >&2; exit 1; }
installer_fatal_status() { status=$1; shift; printf 'fatal\n' >>"$ROOT/trace"; printf '%s\n' "$*" >&2; exit "$status"; }
mount() {
    case "$1:$2" in
      -o:remount,rw,*|-o:remount,ro,*)
        [ "$3" = "$ROOT/borrowed" ] || return 92
        opts=${2#remount,}
        printf '%s\n' "$opts" >>"$ROOT/trace"
        case "$opts:$SCENARIO" in ro,*:restore-error) return 1 ;; esac
        awk -v path="$3" -v opts="$opts" '$2 == path {$4=opts} {print}' \
            "$ROOT/proc/mounts" >"$ROOT/mounts.next" &&
          mv "$ROOT/mounts.next" "$ROOT/proc/mounts"
        return $? ;;
    esac
    case "$1:$2:$3:$4" in
      -t:vfat:-o:rw,nodev,nosuid,noexec)
        [ "$5" = "$ROOT/dev/sda1" ] || return 92
        case "$6" in "$ROOT"/runtime/mnt/usb-efi.*) ;; *) return 92 ;; esac
        printf '%s %s vfat rw,nodev,nosuid,noexec 0 0\n' "$5" "$6" >>"$ROOT/proc/mounts"
        printf 'mount\n' >>"$ROOT/trace"
        [ "$SCENARIO" != mount-error ] ;;
      *) return 92 ;;
    esac
}
umount() {
    case "$1" in "$ROOT"/runtime/mnt/usb-efi.*) ;; *) return 93 ;; esac
    printf 'umount\n' >>"$ROOT/trace"
    [ "$SCENARIO" != cleanup-error ] || return 1
    if [ -d "$1/SB_MOK" ]; then
        cp "$1/SB_MOK/MOK.pem" "$ROOT/published.pem" || return 1
        cp "$1/SB_MOK/MOK.der" "$ROOT/published.der" || return 1
        [ ! -e "$1/SB_MOK/MOK.key" ] || return 93
        rm -f "$1/SB_MOK/MOK.pem" "$1/SB_MOK/MOK.der" && rmdir "$1/SB_MOK" || return 1
    fi
    awk -v path="$1" '$2 != path' "$ROOT/proc/mounts" >"$ROOT/mounts.next" &&
        mv "$ROOT/mounts.next" "$ROOT/proc/mounts"
}
installer_mountpoint_is_writable() {
    [ "$SCENARIO" != probe-error ]
}
installer_run_bounded() { return 94; }
DEV_INSTALL_DISK=$ROOT/dev/nvme0n1
TARGET_ROOT=$ROOT/target
DIR_SECURE_BOOT_STATE=/state
RUNTIME_DIR=$ROOT/runtime
'''
        return subprocess.run(
            [*shell, "-eu", "-c", self.code + "\n" + stubs + "\n" + operation],
            cwd=self.root, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                                "HOME": str(self.root), "TMPDIR": str(self.root),
                                "TMP": str(self.root), "TEMP": str(self.root),
                                "ROOT": str(self.root), "FDISK_MODE": fdisk_mode,
                                "SCENARIO": scenario},
            capture_output=True, text=True, timeout=10)

    def test_hd_media_and_rescue_uuid_agree_in_both_shells(self):
        for shell in (("/bin/dash",), ("/bin/busybox", "sh")):
            with self.subTest(shell=shell):
                result = self.invoke("installer_usb_efi_device_from_seed_context\n"
                                     "installer_rescue_usb_search_uuid", shell=shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(),
                                 [str(self.root / "dev/sda1"), "ABCD-1234"])

    def test_loop_and_target_disk_are_not_boot_media(self):
        self.mounts.write_text(
            f"{self.root}/dev/nvme0n1p1 /hd-media ext4 ro 0 0\n"
            f"{self.root}/dev/loop0 /cdrom iso9660 ro 0 0\n")
        result = self.invoke("installer_usb_efi_device_from_seed_context")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_ambiguous_foreign_and_uninspectable_esp_are_rejected(self):
        for mode in ("ambiguous", "foreign", "error"):
            with self.subTest(mode=mode):
                result = self.invoke("installer_usb_efi_device_from_seed_context", fdisk_mode=mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)

    def test_legacy_first_partition_uses_sysfs_not_lsblk(self):
        result = self.invoke("installer_usb_efi_device_from_seed_context", fdisk_mode="legacy")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(self.root / "dev/sda1"))

    def test_mount_is_released_even_when_mount_or_write_probe_fails(self):
        for scenario in ("mount-error", "probe-error"):
            with self.subTest(scenario=scenario):
                result = self.invoke("sync_target_secure_boot_bundle_to_installer_usb", scenario=scenario)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(list((self.root / "runtime/mnt").iterdir()), [])
                self.assertNotIn("usb-efi.", self.mounts.read_text())
        self.assertEqual((self.root / "trace").read_text().splitlines(),
                         ["mount", "umount", "fatal", "mount", "umount", "fatal"])

    def borrow_readonly(self):
        borrowed = self.root / "borrowed"
        borrowed.mkdir()
        with self.mounts.open("a") as stream:
            stream.write(f"{self.root}/dev/sda1 {borrowed} vfat ro,nodev,nosuid,noexec 0 0\n")
        return borrowed

    def test_borrowed_readonly_mount_is_restored_on_success(self):
        borrowed = self.borrow_readonly()
        original = self.mounts.read_text()
        result = self.invoke("sync_target_secure_boot_bundle_to_installer_usb")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.mounts.read_text(), original)
        self.assertEqual((borrowed / "SB_MOK/MOK.der").read_text(), "MOK.der")
        self.assertFalse((borrowed / "SB_MOK/MOK.key").exists())
        self.assertEqual((self.root / "trace").read_text().splitlines(),
                         ["rw,nodev,nosuid,noexec", "ro,nodev,nosuid,noexec"])

    def test_borrowed_mount_is_restored_before_terminal_probe_failure(self):
        self.borrow_readonly()
        original = self.mounts.read_text()
        result = self.invoke("sync_target_secure_boot_bundle_to_installer_usb", scenario="probe-error")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.mounts.read_text(), original)
        self.assertEqual((self.root / "trace").read_text().splitlines(),
                         ["rw,nodev,nosuid,noexec", "ro,nodev,nosuid,noexec", "fatal"])

    def test_borrowed_mount_restore_failure_is_unknown(self):
        self.borrow_readonly()
        result = self.invoke("sync_target_secure_boot_bundle_to_installer_usb", scenario="restore-error")
        self.assertEqual(result.returncode, 76, result.stderr)
        self.assertIn("cleanup outcome unknown", result.stderr)
        self.assertIn("vfat rw,nodev,nosuid,noexec", self.mounts.read_text())

    def test_ambiguous_mount_records_are_not_modified(self):
        borrowed = self.borrow_readonly()
        with self.mounts.open("a") as stream:
            stream.write(f"{self.root}/dev/sda1 {borrowed} vfat rw,nodev 0 0\n")
        original = self.mounts.read_text()
        result = self.invoke("sync_target_secure_boot_bundle_to_installer_usb")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("ambiguous", result.stderr)
        self.assertEqual(self.mounts.read_text(), original)
        self.assertEqual((self.root / "trace").read_text().splitlines(), ["fatal"])

    def test_public_certificates_only_and_clean_unmount(self):
        result = self.invoke("sync_target_secure_boot_bundle_to_installer_usb")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "published.pem").read_text(), "MOK.pem")
        self.assertEqual((self.root / "published.der").read_text(), "MOK.der")
        self.assertEqual(list((self.root / "runtime/mnt").iterdir()), [])

    def test_unmount_failure_retains_owned_mount_and_status(self):
        result = self.invoke("sync_target_secure_boot_bundle_to_installer_usb", scenario="cleanup-error")
        self.assertEqual(result.returncode, 76, result.stderr)
        self.assertIn("cleanup outcome unknown", result.stderr)
        self.assertIn("usb-efi.", self.mounts.read_text())
        self.assertEqual(len(list((self.root / "runtime/mnt").iterdir())), 1)


if __name__ == "__main__":
    unittest.main()
