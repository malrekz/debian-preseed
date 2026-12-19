"""Isolated, data-only offline replay and bootstrap preparation regressions."""

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[2] / "tools"))
_isolation_sys.path.insert(0, "/workspace/repository/tools")
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from contextlib import contextmanager
from pathlib import Path
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "d-i/debian/scripts/common/source.sh"
PUBLIC = ROOT / "d-i/debian/scripts/common/modules/offline-public.sh"

import offline_apt_replay as replay
import offline_boot_media as boot
import offline as offline_catalog
import offline_snapshot as snapshot
from class_compiler import installation_mode_default, assignment_data
from build import generate_preseed
from check_shells import embedded_devops_shells, preseed_commands


def sha(data):
    return hashlib.sha256(data).hexdigest()


def private_write(path, data):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o600)
    return sha(data)


class VerifiedArtifactHandoffTests(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, "root-private fixture")
    def test_verified_input_retained_before_later_failure_without_second_copy(self):
        bridge = ROOT / "d-i/debian/scripts/common/artifact-input.py"
        spec = importlib.util.spec_from_file_location("verified_artifact_handoff", bridge)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            stage = root / "stage"
            stage.mkdir(mode=0o700)
            private_write(stage / ".publish", b"")
            source = root / "download"
            expected = private_write(source, b"authenticated archive")
            inode = source.stat().st_ino
            owner = module.ArtifactInput(stage)
            retained = owner.retain(source, expected, 4096)
            self.assertEqual(retained, stage / ("output-" + expected))
            self.assertEqual(retained.stat().st_ino, inode)
            self.assertEqual(retained.read_bytes(), b"authenticated archive")
            self.assertFalse(source.exists())
            private_write(stage / ("input-" + expected), retained.read_bytes())
            self.assertEqual(owner.candidate(expected, 4096), stage / ("input-" + expected))
            owner.mark_used(expected)
            self.assertTrue(module.private_file((stage / ("verified-" + expected)).lstat()))
            (stage / ".publish").unlink()
            uncached = root / "uncached"
            pin = private_write(uncached, b"no publication")
            self.assertEqual(owner.retain(uncached, pin, 4096), uncached)
            self.assertTrue(uncached.is_file())

    def test_definite_failure_collects_verified_public_archives_only(self):
        source = (ROOT / "d-i/debian/scripts/late/devops/upstream-rust.sh").read_text()
        block = source.split('case "$devops_status" in', 1)[1].split('unset plugins_manifest', 1)[0]
        self.assertIn("76|124|125|129|130|137|143)", block)
        self.assertIn('if [ "$devops_mode" != offline ]; then', block)
        self.assertIn('verified-$expected', block)
        self.assertLess(block.index('installer_offline_record_public artifact'),
                        block.index('if [ "$devops_status" -eq 0 ]'))


class ReflinkPreparationTests(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0, "private fixture requires root")
    def test_only_stable_reflinks_share_verification(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            source = root / "source"
            pin = private_write(source, b"package")

            def clone(destination, operation, origin):
                self.assertEqual(operation, replay.FICLONE)
                os.write(destination, os.pread(origin, 7, 0))

            checked = set()
            with mock.patch.object(replay.fcntl, "ioctl", side_effect=clone), \
                 mock.patch.object(replay, "hash_file", wraps=replay.hash_file) as check:
                for n in range(2):
                    replay.clone_verified(source, root / str(n), pin, 7, False,
                                          checked_sources=checked)
                self.assertEqual(check.call_count, 1)
                before = source.stat()
                source.write_bytes(b"damaged")
                os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns + 1000000000))
                with self.assertRaises(ValueError):
                    replay.clone_verified(source, root / "changed", pin, 7, False,
                                          checked_sources=checked)
                self.assertEqual(check.call_count, 2)


class WalletPeerPolicyTests(unittest.TestCase):
    def test_wallet_dbus_receive_has_individual_exact_peer_conditions(self):
        path = ROOT / "d-i/debian/hooks/target/etc/apparmor.d/desktop/labwc-session"
        wallet = path.read_text().split("profile ksecretd ", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("peer=(label={", wallet)
        for peer in ("labwc-session-check", "calix-fruux-bootstrap", "labwc-calendar-native-network"):
            self.assertEqual(wallet.count("peer=(label=" + peer + "),"), 1)
        self.assertEqual(wallet.count('path="/org/freedesktop/secrets{,/**}"'), 3)
        self.assertEqual(wallet.count('interface="{org.freedesktop.DBus.Introspectable,org.freedesktop.DBus.Properties}"'), 3)


class ModeAndPublicTests(unittest.TestCase):
    def shell(self, script, *args, command_line="", runtime=None):
        with tempfile.TemporaryDirectory() as name:
            return subprocess.run(
                ["/bin/dash", "-eu", "-c", script, "fixture", str(SOURCE), str(PUBLIC), *args],
                text=True, capture_output=True, timeout=10,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "INSTALLER_CMDLINE": command_line,
                     "INSTALLER_RUNTIME_DIR": str(runtime or Path(name))})

    def test_boot_modes_are_explicit_and_strict_transport_is_disabled(self):
        for command, expected in (("", "online"), ("installation_mode=online", "online"),
                                  ("installation_mode=prefer-offline", "prefer-offline"),
                                  ("installation_mode=offline", "offline")):
            with self.subTest(command=command):
                result = self.shell('. "$1"; source_installation_mode_effective', command_line=command)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)
        for command in ("installation_mode=invalid", "installation_mode=online installation_mode=offline"):
            result = self.shell('. "$1"; source_installation_mode_requested', command_line=command)
            self.assertNotEqual(result.returncode, 0)
        result = self.shell('. "$1"; source_network_acquisition_allowed', command_line="installation_mode=offline")
        self.assertNotEqual(result.returncode, 0)

    def test_external_cache_admission_rejects_invalid_policy_before_storage_or_network(self):
        module = SOURCE.parent / "modules/external-storage.sh"
        command = r'''
. "$1"
. "$3"
EXTERNAL_CACHE_ENABLE=true
EXTERNAL_CACHE_REQUIRED=false
# All storage and acquisition boundaries are inert. No real tool lookup,
# device probe, mount or service operation is reachable in this fixture.
fixture_mode=$4
source_installation_mode_effective() {
    printf 'mode-read\n' >&2
    case "$fixture_mode" in
      invalid) printf 'invalid\n' ;;
      failed) printf 'online\n'; return 1 ;;
      *) printf '%s\n' "$fixture_mode" ;;
    esac
}
installer_runtime_state_dir() { printf 'state-admission\n' >&2; return 1; }
external_tools_ready() { printf 'unexpected tools\n' >&2; return 99; }
external_find_volume() { printf 'unexpected device probe\n' >&2; return 99; }
mount() { printf 'unexpected mount\n' >&2; return 99; }
umount() { printf 'unexpected umount\n' >&2; return 99; }
installer_external_cache_prepare "$5"
'''
        for stage in ("preflight", "install"):
            for mode in ("invalid", "failed", "online", "prefer-offline", "offline"):
                with self.subTest(stage=stage, mode=mode):
                    result = self.shell(command, str(module), mode, stage)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    expected = ["mode-read"]
                    if mode not in ("invalid", "failed"):
                        expected.append("state-admission")
                    self.assertEqual(result.stderr.splitlines(), expected)

    def test_private_git_capture_requires_explicit_authorization_and_uuid(self):
        module = SOURCE.parent / "modules/external-storage.sh"
        command = '''
. "$1"
. "$3"
EXTERNAL_SECRETS_ENABLE=true
EXTERNAL_SECRETS_GIT_CACHE=$4
EXTERNAL_SECRETS_UUID=$5
installer_private_git_cache_enabled
'''
        uuid = "12345678-1234-1234-1234-123456789abc"
        for enabled, pin, success in (("false", uuid, False), ("true", "", False),
                                     ("true", "invalid", False), ("true", uuid, True)):
            result = self.shell(command, str(module), enabled, pin)
            self.assertEqual(result.returncode == 0, success, result.stderr)

    def test_shared_mode_is_compiled_before_first_fetch(self):
        for mode in ("online", "prefer-offline", "offline"):
            source = {"hosts/profiles/shared.env": f'INSTALLATION_MODE="{mode}"\n'.encode()}
            self.assertEqual(installation_mode_default(source), mode)
            for suite in ("forky", "trixie"):
                generated = generate_preseed("1" * 64, "2" * 64, suite, "3" * 64,
                                             SOURCE.read_text(), "", mode).decode()
                with tempfile.TemporaryDirectory() as name:
                    frontend = Path(name) / "preseed.cfg"
                    frontend.write_text(generated, encoding="utf-8")
                    command = preseed_commands(frontend)["preseed/include_command"]
                self.assertIn(f"source_installation_mode_freeze {mode}", command)
                self.assertLess(command.index(f"source_installation_mode_freeze {mode}"),
                                command.index('base=$(source_resolve_seed)'))
        for value in (b"", b'INSTALLATION_MODE="invalid"\n',
                      b'INSTALLATION_MODE="online"\nINSTALLATION_MODE="offline"\n',
                      b'INSTALLATION_MODE="${MODE}"\n'):
            with self.assertRaises(ValueError):
                installation_mode_default({"hosts/profiles/shared.env": value})
        with self.assertRaises(ValueError):
            assignment_data('INSTALLATION_MODE="offline"\n', {}, {},
                            "hosts/profiles/desktop/example.env")
        values = {}
        assignment_data('INSTALLATION_MODE="offline"\n', values, {},
                        "catalog/compiled/forky/profiles/desktop/example.env", literals=True)
        self.assertEqual(values["INSTALLATION_MODE"], "offline")

    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, "root-owned bootstrap receipts")
    def test_mode_survives_child_shell_and_explicit_boot_override(self):
        with tempfile.TemporaryDirectory() as name:
            runtime = Path(name) / "runtime"
            result = self.shell('. "$1"; source_installation_mode_freeze offline; source_installation_mode_effective',
                                runtime=runtime)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "offline")
            result = self.shell('. "$1"; source_installation_mode_effective', runtime=runtime)
            self.assertEqual(result.stdout.strip(), "offline")
            self.assertNotEqual(self.shell('. "$1"; source_installation_mode_freeze online',
                                          runtime=runtime).returncode, 0)
            override = Path(name) / "override"
            result = self.shell('. "$1"; source_installation_mode_freeze offline; source_installation_mode_requested',
                                runtime=override, command_line="installation_mode=online")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "online")
            result = self.shell('. "$1"; source_installation_mode_requested', runtime=override)
            self.assertEqual(result.stdout.strip(), "online")

    def test_offline_modules_parse_in_both_installer_shells(self):
        # Parse only; no sourced module or installer operation is executed.
        modules = sorted(PUBLIC.parent.glob("offline-*.sh"))
        self.assertIn(PUBLIC, modules)
        self.assertIn(PUBLIC.parent / "offline-apt.sh", modules)
        for module in modules:
            for interpreter in (("/bin/dash",), ("busybox", "sh")):
                with self.subTest(module=module.name, interpreter=interpreter):
                    result = subprocess.run(
                        [*interpreter, "-n", str(module)],
                        text=True, capture_output=True, timeout=15,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_embedded_devops_programs_parse_in_both_shells(self):
        programs = embedded_devops_shells(ROOT)
        self.assertEqual({label.rsplit(":", 1)[-1] for label in programs},
                         {"bazelisk", "node-runtimes", "rustup"})
        for label, body in programs.items():
            for interpreter in (("/bin/dash",), ("busybox", "sh")):
                with self.subTest(program=label, interpreter=interpreter):
                    result = subprocess.run(
                        [*interpreter, "-n", "-c", body],
                        text=True, capture_output=True, timeout=15,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_strict_cache_capture_does_not_access_storage(self):
        modules = PUBLIC.parent
        script = r'''
. "$1"
. "$2"
. "$3"
. "$4"
. "$5"
. "$6"
# No removable-media read or write is permitted by capture entry points.
external_cache_mount_root() { printf '%s\n' 'unexpected cache access' >&2; return 99; }
external_artifact_directory() { printf '%s\n' 'unexpected artifact access' >&2; return 99; }
installer_offline_record_public
installer_offline_publish_public_receipts
installer_offline_publish_apt_archives
installer_offline_retain_payload
installer_offline_capture_target_packages
installer_offline_auto_prepare
installer_offline_retain_artifact_digest
installer_external_apt_checkpoint
installer_external_apt_spool_prepare
installer_external_debootstrap_checkpoint
if installer_artifact_publish_verified; then exit 1; fi
if installer_artifact_hint_publish; then exit 1; fi
'''
        result = self.shell(script, str(modules / "offline-apt.sh"),
                            str(modules / "offline-snapshot.sh"),
                            str(modules / "external-storage.sh"),
                            str(modules / "external-apt-cache.sh"),
                            command_line="installation_mode=offline")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")

    def test_preferred_selection_does_not_require_local_frontend_or_snapshot(self):
        script = r'''
. "$1"
. "$2"
. "$3"
installer_runtime_state_dir() { printf '%s\n' "$INSTALLER_RUNTIME_DIR"; }
external_private_directory() { [ -d "$1" ]; }
installer_offline_pin() { printf '%s\n' 'unexpected offline pin' >&2; return 99; }
source_offline_pin() { printf '%s\n' 'unexpected offline pin' >&2; return 99; }
installer_external_cache_prepare() { printf '%s\n' 'unexpected mount' >&2; return 99; }
installer_desktop_class_selected() { return 1; }
installer_info() { :; }
installer_warn() { :; }
installer_error() { :; }
EXTERNAL_CACHE_ENABLE=$4
EXTERNAL_CACHE_APT=true
EXTERNAL_CACHE_DEBOOTSTRAP=true
EXTERNAL_CACHE_ARTIFACTS=true
installer_offline_select_mode "$5"
cat "$INSTALLER_RUNTIME_DIR/installation-mode"
'''
        snapshot_module = str(PUBLIC.parent / "offline-snapshot.sh")
        for enabled, seed in (("false", "/local/preseed"), ("false", "https://example.com/preseed"),
                              ("true", "https://example.com/preseed")):
            for requested in ("offline", "prefer-offline"):
                with self.subTest(enabled=enabled, seed=seed, requested=requested):
                    result = self.shell(script, snapshot_module, enabled, seed,
                                        command_line=f"installation_mode={requested}")
                    self.assertNotIn("unexpected", result.stderr)
                    if requested == "offline":
                        self.assertNotEqual(result.returncode, 0)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout.strip(), "prefer-offline")

    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, "root-owned mode receipts")
    def test_preferred_local_frontend_never_promotes_to_strict_replay(self):
        script = r'''
. "$1"
. "$2"
. "$3"
installer_runtime_state_dir() { printf '%s\n' "$INSTALLER_RUNTIME_DIR/state"; }
external_private_directory() { [ -d "$1" ]; }
installer_info() { :; }
installer_warn() { :; }
installer_error() { :; }
installer_desktop_class_selected() { return 1; }
source_offline_pin() { printf '%s\n' 'unexpected pin lookup' >&2; return 99; }
installer_external_cache_prepare() { printf '%s\n' 'unexpected cache preflight' >&2; return 99; }
offline_selection_prepare() { printf '%s\n' 'unexpected strict selection' >&2; return 99; }
EXTERNAL_CACHE_ENABLE=true
EXTERNAL_CACHE_APT=true
EXTERNAL_CACHE_DEBOOTSTRAP=true
EXTERNAL_CACHE_ARTIFACTS=true
EXTERNAL_CACHE_PYTHON=true
EXTERNAL_CACHE_OFFLINE_TRUST=true
mkdir -m 0700 "$INSTALLER_RUNTIME_DIR/state"
installer_offline_select_mode "$4"
source_network_acquisition_allowed
source_installation_mode_effective
'''
        module = str(PUBLIC.parent / "offline-snapshot.sh")
        for seed in ("/local/preseed", "https://example.com/preseed"):
            result = self.shell(script, module, seed,
                                command_line="installation_mode=prefer-offline")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertEqual(result.stdout.strip(), "prefer-offline")

    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, "root-owned mode receipts")
    def test_selected_receipt_must_match_requested_policy(self):
        modes = ("online", "prefer-offline", "offline")
        for requested in modes:
            for selected in modes:
                with self.subTest(requested=requested, selected=selected), tempfile.TemporaryDirectory() as name:
                    runtime = Path(name)
                    state = runtime / "state"
                    private_write(state / "installation-mode", (selected + "\n").encode())
                    result = self.shell('. "$1"; source_installation_mode_effective',
                                        runtime=runtime, command_line=f"installation_mode={requested}")
                    if requested == selected:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout.strip(), requested)
                        network = self.shell('. "$1"; source_network_acquisition_allowed',
                                             runtime=runtime, command_line=f"installation_mode={requested}")
                        self.assertEqual(network.returncode == 0, requested != "offline")
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        network = self.shell('. "$1"; source_network_acquisition_allowed',
                                             runtime=runtime, command_line=f"installation_mode={requested}")
                        self.assertNotEqual(network.returncode, 0)

    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, "root-owned mode receipts")
    def test_strict_offline_still_selects_prepared_inputs_and_forbids_network(self):
        script = r'''
. "$1"
. "$2"
. "$3"
installer_runtime_state_dir() { printf '%s\n' "$INSTALLER_RUNTIME_DIR/state"; }
external_private_directory() { [ -d "$1" ]; }
installer_info() { :; }
installer_warn() { :; }
installer_error() { :; }
installer_desktop_class_selected() { return 1; }
source_offline_pin() { printf '%064d\n' 1; }
installer_external_cache_prepare() { [ "$1" = preflight ]; }
installer_external_cache_finish() { :; }
offline_selection_prepare() { [ "$1" = "$(printf '%064d\n' 1)" ]; }
EXTERNAL_CACHE_ENABLE=true
EXTERNAL_CACHE_APT=true
EXTERNAL_CACHE_DEBOOTSTRAP=true
EXTERNAL_CACHE_ARTIFACTS=true
EXTERNAL_CACHE_OFFLINE_TRUST=false
mkdir -m 0700 "$INSTALLER_RUNTIME_DIR/state"
installer_offline_select_mode /local/preseed
if source_network_acquisition_allowed; then exit 1; fi
source_installation_mode_effective
'''
        result = self.shell(script, str(PUBLIC.parent / "offline-snapshot.sh"),
                            command_line="installation_mode=offline")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "offline")

    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, "root-owned mode receipts")
    def test_personal_snapshot_does_not_require_public_replay(self):
        # The real mode/receipt logic runs against inert fixture boundaries.
        # No devices, mounts, APT, network or target processes are accessed.
        script = r'''
. "$1"
. "$2"
. "$3"
fixture=$4
INSTALLER_RELEASE_ID=$(printf '%064d\n' 7)
INSTALLER_ARCH_CLASS=amd64
EXTERNAL_CACHE_ENABLE=true
EXTERNAL_CACHE_DEPLOYMENT_PERSONAL=true
EXTERNAL_CACHE_OFFLINE_TRUST=true
EXTERNAL_CACHE_APT=false
EXTERNAL_CACHE_DEBOOTSTRAP=false
EXTERNAL_CACHE_ARTIFACTS=false
state="$INSTALLER_RUNTIME_DIR/state"
cache="$INSTALLER_RUNTIME_DIR/cache"
mkdir -m 0700 "$state" "$cache" "$cache/metadata" "$cache/deployment-personal"
printf '%s\n' debian-preseed-personal-deployments-v1 >"$cache/metadata/personal-deployments"
chmod 0600 "$cache/metadata/personal-deployments"
installer_runtime_state_dir() { printf '%s\n' "$state"; }
installer_plan_value() { [ "$1" = mode ] && printf '%s\n' fresh; }
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_regular_size() { wc -c <"$1"; }
installer_info() { :; }
installer_warn() { :; }
installer_error() { :; }
installer_external_cache_prepare() {
    [ "$1" = preflight ] || return 1
    printf '%s\n' fixture-cache-identity >"$state/external-cache.ready"
    chmod 0600 "$state/external-cache.ready"
}
installer_external_cache_finish() { rm -f "$state/external-cache.ready"; }
external_cache_mount_root() { printf '%s\n' "$cache"; }
deployment_personal_selected() { [ "$fixture" = personal ]; }
source_offline_pin() { return 1; }
offline_selection_current() { printf '%064d\n' 3; }
offline_selection_prepare() {
    [ "$fixture" = public ] && [ "$1" = "$(printf '%064d\n' 3)" ] || return 1
    printf '%s\n' replay >"$state/public-called"
}
installer_offline_select_mode /local/preseed
[ -f "$state/offline-personal-pending" ]
[ -f "$state/offline-cache-identity" ]
[ ! -e "$state/public-called" ]
if source_network_acquisition_allowed; then exit 1; fi
if installer_offline_personal_resolve; then
    [ "$fixture" != neither ] || exit 1
    [ ! -e "$state/offline-personal-pending" ]
    if [ "$fixture" = personal ]; then
        [ ! -e "$state/public-called" ]
    else
        [ -f "$state/public-called" ]
    fi
else
    [ "$fixture" = neither ] || exit 1
    [ -f "$state/offline-personal-pending" ]
fi
printf '%s\n' verified
'''
        for case in ("personal", "public", "neither"):
            with self.subTest(case=case):
                result = self.shell(script, str(PUBLIC.parent / "offline-snapshot.sh"),
                                    case, command_line="installation_mode=offline")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "verified")

    def test_automatic_selection_requires_explicit_media_trust(self):
        script = r'''
. "$1"
. "$2"
. "$3"
installer_runtime_state_dir() { printf '%s\n' "$INSTALLER_RUNTIME_DIR"; }
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_regular_size() { wc -c <"$1"; }
external_digest_valid() { [ "${#1}" = 64 ] && case "$1" in *[!0-9a-f]*) false;; *) true;; esac; }
external_cache_mount_root() { printf '%s\n' "$INSTALLER_RUNTIME_DIR/cache"; }
installer_plan_value() { printf '%064d\n' 1; }
EXTERNAL_CACHE_OFFLINE_TRUST=$4
plan=$(installer_plan_value input_key)
mkdir -p "$INSTALLER_RUNTIME_DIR/cache/offline/selections/$plan"
printf '%064d\n' 2 >"$INSTALLER_RUNTIME_DIR/cache/offline/selections/$plan/current"
offline_selection_current
'''
        module = str(PUBLIC.parent / "offline-snapshot.sh")
        denied = self.shell(script, module, "false")
        self.assertNotEqual(denied.returncode, 0)
        allowed = self.shell(script, module, "true")
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertEqual(allowed.stdout.strip(), "0" * 63 + "2")

    def test_preferred_public_reuse_records_verified_digest_without_rehash(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            state = root / "state"
            state.mkdir()
            cache = root / "cache"
            data = b"verified public payload"
            digest = sha(data)
            private_write(cache / "artifacts/objects" / digest, data)
            url = "https://example.com/archive"
            key = sha(f"public-https-v1|artifact|{url}\n".encode())
            private_write(state / "offline-prefer-public.tsv",
                          f"fixture\n{key}|{digest}|{len(data)}|artifact\n".encode())
            script = r'''
. "$1"
. "$2"
external_digest_valid() { [ "${#1}" = 64 ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_regular_size() { wc -c <"$1"; }
installer_runtime_state_dir() { printf '%s\n' "$INSTALLER_RUNTIME_DIR"; }
offline_public_retention_dir() { mkdir -p "$1/retained"; printf '%s\n' "$1/retained"; }
offline_private_child() { mkdir -p "$1/$2"; printf '%s\n' "$1/$2"; }
external_artifact_digest_matches() { printf '%s\n' 'unexpected object rehash' >&2; return 99; }
installer_artifact_publish_verified() { printf '%s\n' 'unexpected object publication' >&2; return 99; }
source_verify_sha256() { actual=$(sha256sum <"$1"); [ "${actual%% *}" = "$2" ]; }
cache=$3
external_cache_mount_root() { printf '%s\n' "$cache"; }
installer_prefer_cache_allowed() { return 0; }
installer_prefer_cached_public artifact "$4" "$5"
'''
            output = root / "output"
            result = self.shell(script, str(cache), url, str(output), runtime=state)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertEqual(output.read_bytes(), data)
            self.assertEqual((state / "offline-public-receipts" / key).read_text(),
                             f"{key}|{digest}|{len(data)}|artifact\n")

    def test_preferred_request_survives_incomplete_installation(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            state = root / "state"
            state.mkdir()
            cache = root / "cache"
            data = b"public artifact without vendor SHA256"
            digest = sha(data)
            private_write(cache / "artifacts/objects" / digest, data)
            url = "https://example.com/archive"
            key = sha(f"public-https-v1|artifact|{url}\n".encode())
            script = r'''
. "$1"
. "$2"
external_digest_valid() { [ "${#1}" = 64 ] && case "$1" in *[!0-9a-f]*) false;; *) true;; esac; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_regular_size() { wc -c <"$1"; }
installer_runtime_state_dir() { printf '%s\n' "$INSTALLER_RUNTIME_DIR"; }
offline_public_retention_dir() { mkdir -p "$1/retained"; printf '%s\n' "$1/retained"; }
offline_private_child() { mkdir -p "$1/$2"; printf '%s\n' "$1/$2"; }
source_verify_sha256() { actual=$(sha256sum <"$1"); [ "${actual%% *}" = "$2" ]; }
cache=$3
external_cache_mount_root() { printf '%s\n' "$cache"; }
installer_prefer_cache_allowed() { return 0; }
key=$(offline_public_request_key artifact "$4") || exit 1
offline_public_request_publish "$cache" "$key" "$6" "$7" || exit 1
# No plan-wide receipt or successful finish-install exists.
installer_prefer_cached_public artifact "$4" "$5" || exit 1
if offline_public_restore_request "$4" "$5" "$(printf '%064d' 1)"; then exit 99; fi
'''
            output = root / "output"
            result = self.shell(script, str(cache), url, str(output), digest,
                                str(len(data)), runtime=state)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(output.read_bytes(), data)
            self.assertEqual((cache / "offline/public-requests" / key).read_text(),
                             f"{key}|{digest}|{len(data)}|artifact\n")

    def test_public_query_endpoints_only_accept_authored_shapes(self):
        script = r'''
. "$1"
. "$2"
external_digest_valid() { [ "$#" = 1 ] && [ "${#1}" = 64 ]; }
offline_public_request_key "$3" "$4"
'''
        for kind, url in (
                ("artifact", "https://bitwarden.com/download/?app=desktop&platform=linux&variant=deb"),
                ("metadata", "https://updates.discord.com/distributions/app/manifests/latest?channel=stable&platform=linux&arch=x64"),
                ("artifact", "https://www.postman.com/download/linux64"),
                ("artifact", "https://example.com/public/file(1).tar.gz")):
            result = self.shell(script, kind, url)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), sha(f"public-https-v1|{kind}|{url}\n".encode()))
        for url in (
                "https://example.com/download?token=fixture",
                "https://user:fixture@example.com/file",
                "https://bitwarden.com/download/?app=desktop&platform=linux&variant=deb&token=fixture",
                "http://example.com/file"):
            self.assertNotEqual(self.shell(script, "artifact", url).returncode, 0)


@unittest.skipUnless(os.geteuid() == 0, "private root-owned replay fixtures")
class CacheAdmissionProofTests(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, "root-private fixture")
    def test_persistent_tree_proof_reuses_metadata_and_rejects_mutation(self):
        with tempfile.TemporaryDirectory() as name:
            cache = Path(name) / "cache"
            cache.mkdir(mode=0o700)
            (cache / "offline").mkdir(mode=0o700)
            tree = cache / "export"
            (tree / "objects").mkdir(parents=True, mode=0o755)
            payload = b"fixture package bytes"
            expected = sha(payload)
            relative = "objects/" + expected
            member = tree / relative
            member.write_bytes(payload)
            member.chmod(0o444)
            inventory = {relative: (expected, len(payload))}
            pin = "1" * 64
            proof = replay.ensure_tree_proof(cache, tree, pin, inventory)
            original = replay.regular

            class MetadataOnly:
                def __init__(self, stream):
                    self.stream = stream

                def fileno(self):
                    return self.stream.fileno()

                def read(self, *args):
                    raise AssertionError("warm proof must not read payload bytes")

            @contextmanager
            def metadata_only(path, *args, **kwargs):
                with original(path, *args, **kwargs) as (stream, info):
                    yield (MetadataOnly(stream) if path == member else stream), info

            with mock.patch.object(replay, "regular", side_effect=metadata_only):
                self.assertEqual(replay.ensure_tree_proof(cache, tree, pin, inventory), proof)
            old = member.stat()
            member.chmod(0o600)
            member.write_bytes(b"x" * len(payload))
            member.chmod(0o444)
            os.utime(member, ns=(old.st_atime_ns, old.st_mtime_ns))
            with self.assertRaises(ValueError):
                replay.ensure_tree_proof(cache, tree, pin, inventory)
            member.unlink()
            with self.assertRaises((ValueError, OSError)):
                replay.ensure_tree_proof(cache, tree, pin, inventory)

    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, "root-private fixture")
    def test_cas_admission_survives_reload_without_rehashing_reflink(self):
        with tempfile.TemporaryDirectory() as name:
            cache = Path(name) / "cache"
            cache.mkdir(mode=0o700)
            (cache / "offline").mkdir(mode=0o700)
            (cache / "apt").mkdir(mode=0o700)
            (cache / "apt/objects").mkdir(mode=0o700)
            payload = b"cached Debian package"
            expected = sha(payload)
            member = cache / "apt/objects" / expected
            private_write(member, payload)
            admitted = replay.CasAdmissions(cache)
            self.assertTrue(admitted.verify(member, expected, len(payload)))
            admitted.flush()
            reloaded = replay.CasAdmissions(cache)

            def clone(dst, op, src):
                self.assertEqual(op, replay.FICLONE)
                os.write(dst, os.pread(src, len(payload), 0))

            with mock.patch.object(replay.fcntl, "ioctl", side_effect=clone), \
                 mock.patch.object(replay, "hash_file", side_effect=AssertionError("warm CAS rehashed")):
                replay.clone_verified(member, cache / "clone", expected, len(payload),
                                      False, admissions=reloaded)
            self.assertEqual((cache / "clone").read_bytes(), payload)
            old = member.stat()
            member.write_bytes(b"x" * len(payload))
            os.utime(member, ns=(old.st_atime_ns, old.st_mtime_ns))
            with mock.patch.object(replay.fcntl, "ioctl", side_effect=clone):
                with self.assertRaises(ValueError):
                    replay.clone_verified(member, cache / "bad-clone", expected, len(payload),
                                          False, admissions=reloaded)
            self.assertFalse(reloaded.verify(member, expected, len(payload)))


class NativeAPTReplayTests(unittest.TestCase):
    def test_receipt_pins_and_local_acquisition(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            cache = root / "cache"
            cache.mkdir(mode=0o700)
            plan, archive, release = "1" * 64, "2" * 64, "3" * 64
            common = f"trixie|{plan}|{archive}|{release}"
            package = b"fixture package bytes"
            release_bytes = b"fixture release bytes (not a signed Release)"
            index = b"fixture package index"
            objects = cache / "apt/objects"
            pd = private_write(objects / sha(package), package)
            rd = private_write(objects / sha(release_bytes), release_bytes)
            ix = private_write(objects / sha(index), index)
            base = "https://mirrors.glesys.net/debian"
            ruri = base + "/dists/trixie/InRelease"
            iuri = base + "/dists/trixie/main/binary-amd64/Packages"
            archive_rows = (f"apt-archives-v1|{common}|all\n"
                            f"bootstrap|a_1_amd64.deb|{pd}|{len(package)}\n").encode()
            index_rows = (f"apt-indexes-v1|{common}|bootstrap\n"
                          f"release|{replay.request_key(ruri)}|repo_InRelease|{rd}|{len(release_bytes)}\n"
                          f"index|{replay.request_key(iuri)}|repo_Packages|{ix}|{len(index)}\n").encode()
            for group, rows in (("apt-index-receipts", index_rows), ("apt-archive-receipts", archive_rows)):
                private_write(cache / "offline" / group / plan / (sha(rows) + ".tsv"), rows)
            candidate = (f"offline-candidate-v1|{common}|unqualified\n"
                         f"component|apt-bootstrap|{sha(index_rows)}\n"
                         f"component|apt-archives|{sha(archive_rows)}\n").encode()
            pin = sha(candidate)
            private_write(cache / "offline/snapshots" / plan / (pin + ".tsv"), candidate)
            output = root / "replay"
            catalog_pin = replay.export(cache, plan, pin, "bootstrap", output, True)
            published = replay.publish_export(cache, plan, pin, "bootstrap", True)
            self.assertEqual(published, catalog_pin)
            with mock.patch.object(replay, "export", side_effect=AssertionError("warm export rebuilt")):
                self.assertEqual(replay.publish_export(cache, plan, pin, "bootstrap", True), published)
            method = replay.Replay(output / "catalog.tsv", catalog_pin)
            request = {"URI": base + "/pool/main/a/a/a_1_amd64.deb", "Expected-SHA256": pd,
                       "Expected-Checksum-FileSize": str(len(package))}
            response = method.acquire(request)
            self.assertEqual(Path(response["Filename"]).read_bytes(), package)
            self.assertEqual(response["SHA256-Hash"], pd)
            self.assertEqual(Path(method.acquire({"URI": ruri})["Filename"]).read_bytes(), release_bytes)
            self.assertEqual(Path(method.acquire({"URI": iuri})["Filename"]).read_bytes(), index)
            for changed in (
                    {**request, "Expected-SHA256": "f" * 64},
                    {**request, "Maximum-Size": "1"},
                    {"URI": base + "/dists/trixie/missing"},
                    {**request, "URI": "https://example.invalid/a.deb"}):
                with self.assertRaises(ValueError):
                    method.acquire(changed)
            corrupt = output / "objects" / pd
            corrupt.chmod(0o600)
            corrupt.write_bytes(b"x" * len(package))
            with self.assertRaises(ValueError):
                method.acquire(request)
            with self.assertRaises(ValueError):
                replay.Replay(output / "catalog.tsv", "0" * 64)


@unittest.skipUnless(os.geteuid() == 0, "private root-owned bootstrap fixtures")
class BootstrapArchiveTests(unittest.TestCase):
    def test_native_bootstrap_index_selects_exact_installed_versions(self):
        from offline_bootstrap_capture import parse_package_index, parse_release
        data = (b"Origin: Debian\nCodename: trixie\nSHA256:\n " +
                b"1" * 64 + b" 23 main/binary-amd64/Packages.gz\n")
        self.assertEqual(parse_release(data, "trixie")["main/binary-amd64/Packages.gz"], ("1" * 64, 23))
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "Packages"
            path.write_bytes(b"Package: python3\nVersion: 3.13-1\nArchitecture: amd64\n"
                             b"Filename: pool/main/p/python3/python3_3.13-1_amd64.deb\n"
                             b"SHA256: " + b"2" * 64 + b"\nSize: 123\n\n")
            rows = list(parse_package_index(path, "deb", "amd64"))
            self.assertEqual(rows, [(("python3", "3.13-1", "amd64"),
                                     "pool/main/p/python3/python3_3.13-1_amd64.deb", "2" * 64, 123)])
            path.write_bytes(path.read_bytes().replace(b"pool/main/p/", b"pool/../p/"))
            with self.assertRaises(ValueError):
                list(parse_package_index(path, "deb", "amd64"))

    def test_signed_index_can_describe_packages_larger_than_local_object_limit(self):
        from offline_bootstrap_capture import parse_package_index
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "Packages"
            payload = (b"Package: unrelated-large\nVersion: 1\nArchitecture: amd64\n"
                       b"Filename: pool/main/u/unrelated-large/unrelated-large_1_amd64.deb\n"
                       b"SHA256: " + b"2" * 64 + b"\nSize: 12884901888\n\n")
            path.write_bytes(payload)
            rows = list(parse_package_index(path, "deb", "amd64"))
            self.assertEqual(rows[0][3], 12884901888)
            with self.assertRaisesRegex(ValueError, "exceeds limit"):
                replay.size(str(rows[0][3]))
            self.assertEqual(replay.size("8589934592"), 8589934592)
            path.write_bytes(payload.replace(b"12884901888", b"9223372036854775808"))
            with self.assertRaisesRegex(ValueError, "signed 64-bit range"):
                list(parse_package_index(path, "deb", "amd64"))

    def test_selected_package_and_unrequested_udeb_are_retained_without_network(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            cache = root / "cache"
            cache.mkdir(mode=0o700)
            meta = root / "metadata"
            meta.mkdir(mode=0o700)
            suite, arch = "trixie", "amd64"
            repo_id = "1" * 24
            prefix = "dists/trixie/"
            package = b"ordinary deb fixture"
            udeb = b"additional hardware udeb fixture"
            dp = "pool/main/a/a/a_1_amd64.deb"
            up = "pool/main/u/u/u_1_amd64.udeb"
            index = b"Package: a\nArchitecture: amd64\n"
            installer_index = (f"Package: u\nArchitecture: amd64\nFilename: {up}\n"
                               f"SHA256: {sha(udeb)}\nSize: {len(udeb)}\n\n").encode()
            indexes = [("main/binary-amd64/Packages", index, "deb"),
                       ("main/debian-installer/binary-amd64/Packages", installer_index, "udeb")]
            release = ("Origin: Debian\nCodename: trixie\nSHA256:\n" + "".join(
                f" {sha(data)} {len(data)} {leaf}\n" for leaf, data, _ in indexes)).encode()
            repo = {"id": repo_id, "official": True, "url": boot.MIRROR, "archive": suite,
                    "status": "available", "architectures": [arch],
                    "release": {"url": boot.MIRROR + "/" + prefix + "Release", "sha256": sha(release)},
                    "indexes": [{"url": boot.MIRROR + "/" + prefix + leaf,
                                 "sha256": sha(data), "size": len(data), "type": kind, "architecture": arch}
                                for leaf, data, kind in indexes]}
            catalog = {"format": 3, "mirror": boot.MIRROR, "repositories": [repo],
                       "packages": [{"repository": repo_id, "type": "deb", "architecture": arch,
                                     "filename": dp, "url": boot.MIRROR + "/" + dp,
                                     "sha256": sha(package), "size": len(package)}]}
            evidence = "metadata/repositories/" + repo_id + "/release"
            members = {"bundle.json": json.dumps({"format": 3}).encode(),
                       "official.json": json.dumps(catalog).encode(),
                       evidence: release, evidence + ".gpg": b"fixture signature, not genuine"}
            bundle = root / "payload.tar.gz"
            with tarfile.open(bundle, "w:gz") as archive:
                for leaf, data in members.items():
                    info = tarfile.TarInfo(leaf)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
            bundle.chmod(0o600)
            pin = sha(bundle.read_bytes())
            for leaf, data, _ in indexes:
                url = boot.MIRROR + "/" + prefix + leaf
                private_write(meta / ("url-" + sha(url.encode())), data)
            (cache / "apt").mkdir(mode=0o700)
            objects = cache / "apt/objects"
            private_write(objects / sha(package), package)
            private_write(objects / sha(udeb), udeb)
            output = root / "mirror"
            with mock.patch.object(boot, "PublicArchive", side_effect=AssertionError("network transport constructed")):
                receipt, count = boot.prepare(bundle, pin, meta, cache, suite, arch, output, True)
            self.assertEqual(count, 2)
            self.assertEqual((output / dp).read_bytes(), package)
            self.assertEqual((output / up).read_bytes(), udeb)
            self.assertEqual((output / prefix / "Release").read_bytes(), release)
            self.assertEqual(receipt, sha((output / ".offline-bootstrap.tsv").read_bytes()))
            self.assertIn(b"|unqualified\n", (output / ".offline-bootstrap.tsv").read_bytes())
            (objects / sha(udeb)).unlink()
            with mock.patch.object(boot, "PublicArchive", side_effect=AssertionError("network transport constructed")):
                with self.assertRaisesRegex(ValueError, "missing local archive object"):
                    boot.prepare(bundle, pin, meta, cache, suite, arch, root / "missing", True)
            self.assertFalse((root / "missing").exists())


@unittest.skipUnless(os.geteuid() == 0, "root-owned wheel fixtures")
class WheelLocalityTests(unittest.TestCase):
    def test_direct_reference_is_rejected_before_local_resolution(self):
        source = ROOT / "d-i/debian/scripts/desktop/python-wheelhouse.py"
        spec = importlib.util.spec_from_file_location("offline_wheelhouse_fixture", source)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as name:
            stage = Path(name)
            wheels = stage / "wheels"
            wheels.mkdir(mode=0o755)
            wheel = wheels / "example-1-py3-none-any.whl"
            for requirement in ("dependency (>=1)", "dependency @ https://example.invalid/package.whl"):
                with zipfile.ZipFile(wheel, "w") as archive:
                    archive.writestr("example-1.dist-info/METADATA",
                                     "Metadata-Version: 2.1\nName: example\nVersion: 1\nRequires-Dist: "
                                     + requirement + "\n\n")
                wheel.chmod(0o644)
                if "@" in requirement:
                    with self.assertRaisesRegex(ValueError, "non-local wheel dependency"):
                        module.check_local(stage, ["example==1"])
                else:
                    module.check_local(stage, ["example==1"])


class LegacyCUDAArchiveTests(unittest.TestCase):
    def test_explicit_legacy_archive_does_not_invoke_signature_verifier(self):
        repo = {"id": "1" * 24, "official": False,
                "url": offline_catalog.CUDA_LEGACY_ARCHIVE, "archive": "/",
                "architectures": ["amd64"], "components": [],
                "declarations": [{"source": "frontends/forky/classes/class-select/optional/cuda-legacy.cfg"}]}
        record = (b"Package: cuda-fixture\nArchitecture: amd64\nVersion: 1\n"
                  b"Filename: cuda-fixture_1_amd64.deb\nSize: 4\nSHA256: " + b"a" * 64 + b"\n\n")
        reader = mock.Mock()
        reader.mirror = repo["url"]
        reader.optional.side_effect = lambda leaf, maximum: record if leaf == "Packages" else None
        database = mock.Mock()
        verifier = mock.Mock()
        with mock.patch.object(offline_catalog, "MetadataReader", return_value=reader):
            evidence = offline_catalog.load_repository(repo, database, verifier, None, mock.Mock(), None)
        verifier.verify.assert_not_called()
        verifier.key.assert_not_called()
        self.assertEqual(evidence, {})
        self.assertFalse(repo["release"]["signature"]["verified"])
        self.assertEqual(repo["indexes"][0]["sha256"], sha(record))
        database.binary.assert_called_once()
        self.assertFalse(any("gpg" in call.args[0] for call in reader.optional.call_args_list))
        self.assertFalse(offline_catalog.is_legacy_cuda({**repo, "url": repo["url"] + "/other"}))
        self.assertFalse(offline_catalog.is_legacy_cuda({**repo, "declarations": []}))


class SnapshotQualificationTests(unittest.TestCase):
    def test_incomplete_capture_rejected_before_export(self):
        plan, archive, release = "1" * 64, "2" * 64, "3" * 64
        rows = [["offline-candidate-v1", "trixie", plan, archive, release, "unqualified"],
                ["component", "payload", archive]]
        with mock.patch.object(snapshot, "directory"), \
             mock.patch.object(snapshot, "manifest", return_value=rows), \
             mock.patch.object(snapshot, "publish_export") as export:
            with self.assertRaisesRegex(ValueError, "candidate lacks required capture components: .*apt-bootstrap"):
                snapshot.auto_prepare(Path("/fixture"), plan, "4" * 64, "trixie", "amd64", 85, 10)
            export.assert_not_called()

    def test_capture_payload_must_bind_header(self):
        plan, archive, release = "1" * 64, "2" * 64, "3" * 64
        rows = [["offline-candidate-v1", "trixie", plan, archive, release, "unqualified"]]
        rows.extend(["component", name, "4" * 64] for name in sorted(snapshot.COMPONENTS))
        with mock.patch.object(snapshot, "manifest", return_value=rows):
            with self.assertRaisesRegex(ValueError, "payload digest differs"):
                snapshot.capture_components(Path("/fixture"), plan, "5" * 64)

    def test_external_report_binds_every_gate_to_prepared_digest(self):
        prepared = "1" * 64
        lines = ["offline-qualification-v1|" + prepared]
        lines.extend(gate + "|pass|" + "2" * 64 for gate in sorted(snapshot.GATES))
        report = ("\n".join(lines) + "\n").encode("ascii")
        snapshot.qualification_report(report, prepared)
        for altered in (
            report.replace(b"|pass|", b"|fail|", 1),
            ("\n".join(lines[:-1]) + "\n").encode("ascii"),
            report + (lines[-1] + "\n").encode("ascii"),
            report.replace(prepared.encode(), b"3" * 64, 1),
        ):
            with self.assertRaises(ValueError):
                snapshot.qualification_report(altered, prepared)



def load_late_helper(name):
    source = ROOT / "d-i/debian/scripts/late" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name.replace("-", "_") + "_fixture", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class NativePublicDependencyTests(unittest.TestCase):
    def test_upstream_parallel_results_preserve_authored_order_and_join_on_failure(self):
        module = load_late_helper("devops-tools")
        from threading import Barrier, Event
        active = Barrier(2, timeout=5)
        finished = Event()
        def first():
            active.wait()
            finished.wait(5)
            return "first"
        def second():
            active.wait()
            finished.set()
            return "second"
        self.assertEqual(module.upstream_parallel([(first, ()), (second, ())], 2),
                         ["first", "second"])
        active = Barrier(2, timeout=5)
        finished.clear()
        def failing():
            active.wait()
            raise ValueError("fixture failure")
        def completing():
            active.wait()
            finished.set()
        with self.assertRaises(ValueError):
            module.upstream_parallel([(failing, ()), (completing, ())], 2)
        self.assertTrue(finished.is_set())

    def test_npm_config_layers_are_distinct_private_workspace_paths(self):
        module = load_late_helper("devops-tools")
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            policy = SimpleNamespace(wrangler_node_root=path / "node",
                                     wrangler_npm_registry_url="https://registry.npmjs.org/")
            for local_only in (False, True):
                environment = module.npm_environment(policy, path, local_only=local_only)
                user = Path(environment["NPM_CONFIG_USERCONFIG"])
                global_config = Path(environment["NPM_CONFIG_GLOBALCONFIG"])
                self.assertEqual(user.parent, path)
                self.assertEqual(global_config.parent, path)
                self.assertNotEqual(user, global_config)
                self.assertEqual(environment.get("NPM_CONFIG_OFFLINE") == "true", local_only)

    def test_preferred_packer_reuses_complete_bundle_without_repacking(self):
        module = load_late_helper("packer-plugins")
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            old, new = path / "old.zip", path / "new.zip"
            url = "https://example.invalid/release"
            with zipfile.ZipFile(old, "w", compression=zipfile.ZIP_STORED) as archive:
                archive.writestr(module.PublicInputs.key(url), b"native-input")
            inputs = module.PreferredInputs(old, new)
            self.assertTrue(inputs.restore(url, path / "input", 1024))
            inputs.finish(True)
            self.assertTrue((path / "reused").is_file())
            self.assertFalse(new.exists())
            (path / "reused").unlink()
            inputs = module.PreferredInputs(old, new)
            self.assertTrue(inputs.restore(url, path / "other", 1024))
            missing = "https://example.invalid/second"
            self.assertFalse(inputs.restore(missing, path / "missing", 1024))
            (path / "missing").write_bytes(b"fresh-native-input")
            inputs.capture(missing, path / "missing")
            inputs.finish(True)
            self.assertFalse((path / "reused").exists())
            with zipfile.ZipFile(new) as archive:
                self.assertEqual(archive.read(module.PublicInputs.key(url)), b"native-input")
                self.assertEqual(archive.read(module.PublicInputs.key(missing)), b"fresh-native-input")

    def test_cargo_source_closure_rejects_untrusted_paths_and_replacement(self):
        module = load_late_helper("cargo-source-closure")
        for name in ("../a", "source/../a", "/source/a", "source/.git/config", "source\\a"):
            with self.assertRaises(ValueError):
                module.safe_member(name)
        self.assertEqual(str(module.safe_member("vendor/crate/Cargo.toml")), "vendor/crate/Cargo.toml")
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            mapping = b'[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\ndirectory = "vendor"\n'
            self.assertIn(str(path / "vendor").encode(), module.render_vendor_mapping(mapping, path / "vendor"))
            with self.assertRaises(ValueError):
                module.render_vendor_mapping(mapping.replace(b'directory = "vendor"', b'directory = "/etc"'), path / "vendor")
            (path / "Cargo.lock").write_text('version = 4\n[[package]]\nname="private"\nversion="1.0.0"\nsource="git+ssh://git@example.invalid/private#' + "a" * 40 + '"\n')
            with self.assertRaises(ValueError):
                module.public_lock(path)
        self.assertTrue(module.git_source("git+https://github.com/example/public?rev=abc#" + "a" * 40))
        self.assertFalse(module.git_source("git+https://token@github.com/example/private#" + "a" * 40))

    def test_rustup_component_selection_is_exact(self):
        module = load_late_helper("rustup-dist")
        triple = "x86_64-unknown-linux-gnu"
        date = "2026-11-01"
        packages = ("rustc", "cargo", "rust-std", "rustfmt-preview", "rust-src")
        rows = ['manifest-version = "2"', f'date = "{date}"',
                '[profiles]', 'minimal = ["rustc", "cargo", "rust-std"]',
                '[renames.rustfmt]', 'to = "rustfmt-preview"',
                f'[pkg.rust.target.{triple}]', 'available = true']
        for name in packages:
            target = "*" if name == "rust-src" else triple
            rows.extend([f'[[pkg.rust.target.{triple}.components]]',
                         f'pkg = "{name}"', f'target = "{target}"'])
        for name in packages:
            target = '"*"' if name == "rust-src" else triple
            rows.extend([f'[pkg.{name}.target.{target}]', 'available = true',
                         f'xz_url = "https://static.rust-lang.org/dist/{date}/{name}.tar.xz"',
                         'xz_hash = "' + "1" * 64 + '"',
                         f'zst_url = "https://static.rust-lang.org/dist/{date}/{name}.tar.zst"',
                         'zst_hash = "' + "2" * 64 + '"'])
        data = ("\n".join(rows) + "\n").encode()
        selected = module.verify_manifest(data, (sha(data) + "\n").encode(), triple)
        self.assertEqual(len(selected), 5)
        self.assertTrue(all(leaf.endswith(".tar.zst") and pin == "2" * 64
                            for leaf, pin in selected.items()))
        with self.assertRaises(ValueError):
            module.verify_manifest(data, b"0" * 64, triple)
        altered = data.replace(b"https://static.rust-lang.org/", b"https://example.invalid/", 1)
        # Alter the chosen zstd URL, not the unused xz fallback.
        altered = altered.replace(b"https://static.rust-lang.org/dist/2026-11-01/rustc.tar.zst",
                                  b"https://example.invalid/rustc.tar.zst", 1)
        with self.assertRaises(ValueError):
            module.verify_manifest(altered, sha(altered).encode(), triple)

    def test_rustup_native_inputs_capture_and_restore_without_network(self):
        module = load_late_helper("rustup-dist")
        triple = "x86_64-unknown-linux-gnu"
        date = "2026-11-01"
        packages = ("rustc", "cargo", "rust-std", "rustfmt-preview", "rust-src")
        rows = ['manifest-version = "2"', f'date = "{date}"',
                '[profiles]', 'minimal = ["rustc", "cargo", "rust-std"]',
                '[renames.rustfmt]', 'to = "rustfmt-preview"',
                f'[pkg.rust.target.{triple}]', 'available = true']
        for name in packages:
            target = "*" if name == "rust-src" else triple
            rows.extend([f'[[pkg.rust.target.{triple}.components]]',
                         f'pkg = "{name}"', f'target = "{target}"'])
        inputs = {}
        for name in packages:
            target = '"*"' if name == "rust-src" else triple
            leaf = f"dist/{date}/{name}.tar.zst"
            inputs[leaf] = ("fixture archive for " + name).encode()
            rows.extend([f'[pkg.{name}.target.{target}]', 'available = true',
                         f'zst_url = "{module.ORIGIN}/{leaf}"',
                         f'zst_hash = "{sha(inputs[leaf])}"'])
        manifest, checksum = module.manifest_paths("nightly")
        inputs[manifest] = ("\n".join(rows) + "\n").encode()
        inputs[checksum] = (sha(inputs[manifest]) + "\n").encode()

        def fixture_download(curl, leaf, output, maximum):
            self.assertEqual(curl, "/fixture/curl")
            self.assertLessEqual(len(inputs[leaf]), maximum)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(inputs[leaf])

        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            bundle = root / "inputs.zip"
            with mock.patch.object(module, "download", side_effect=fixture_download) as fetch:
                module.prepare("capture", root / "capture", bundle, "nightly",
                               triple, "/fixture/curl")
                self.assertEqual(fetch.call_count, len(inputs))
            with mock.patch.object(module, "download", side_effect=AssertionError("network used")):
                module.prepare("restore", root / "restore", bundle, "nightly",
                               triple, "/fixture/curl")
            for leaf, expected in inputs.items():
                self.assertEqual((root / "capture" / leaf).read_bytes(), expected)
                self.assertEqual((root / "restore" / leaf).read_bytes(), expected)
            with zipfile.ZipFile(bundle) as archive:
                self.assertEqual(set(archive.namelist()), set(inputs))
            damaged = root / "damaged.zip"
            with zipfile.ZipFile(damaged, "w", compression=zipfile.ZIP_STORED) as archive:
                for leaf, content in inputs.items():
                    archive.writestr(leaf, b"wrong bytes" if leaf.endswith("/rustc.tar.zst") else content)
            with mock.patch.object(module, "download", side_effect=AssertionError("network used")):
                with self.assertRaises(ValueError):
                    module.prepare("restore", root / "rejected", damaged, "nightly",
                                   triple, "/fixture/curl")

    def test_rustup_target_triple_accepts_architecture_underscores(self):
        module = load_late_helper("rustup-dist")
        for triple in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
                       "x86_64-pc-windows-msvc"):
            with self.subTest(triple=triple):
                self.assertIsNotNone(module.TRIPLE.fullmatch(triple))
        for triple in ("", "x86__64-unknown-linux-gnu", "../x86_64-unknown-linux-gnu",
                       "x86_64-unknown-linux-gnu/other", "x86_64-unknown-linux-gnu\n"):
            with self.subTest(triple=triple):
                self.assertIsNone(module.TRIPLE.fullmatch(triple))

    def test_native_dependency_preparation_recovery_does_not_record_fatal_failure(self):
        # Exercise the actual sourced callers and the real target wrapper's
        # distinction between recoverable attempts and mandatory execution.
        seed = ROOT / "d-i/debian/scripts"
        for function, scope, label in (
            ("devops_install_rustup_toolchain", "rustup-dist",
             "initialize Rustup toolchain and selected components"),
            ("devops_install_bpf_linker", "bpf-linker-release",
             "install BPF linker using cargo-binstall"),
        ):
            for mode, preferred, status, expected_status, expected_calls in (
                ("online", "no", 0, 0, ["capture", "native", "publish"]),
                ("online", "yes", 0, 0, ["restore", "native", "retain"]),
                ("offline", "no", 0, 0, ["restore", "native"]),
                ("online", "no", 1, 0, ["capture", "native"]),
                ("online", "yes", 1, 0, ["restore", "capture", "native"]),
                ("offline", "no", 1, 1, ["restore"]),
                ("online", "no", 124, 124, ["capture"]),
                ("online", "yes", 125, 125, ["restore"]),
            ):
                with self.subTest(function=function, mode=mode, preferred=preferred, status=status):
                    with tempfile.TemporaryDirectory() as name:
                        fixture = Path(name)
                        target = fixture / "target"
                        (target / "var/tmp").mkdir(parents=True)
                        script = r'''
set -eu
. "$1"
. "$2"
target_root=$3
mode_fixture=$4
preferred=$5
prepare_status=$6
function=$7
native_label=$8
scope=$9
DIR_VAR_TMP=/var/tmp
DIR_USR_BIN=/usr/bin
DIR_BIN=/bin
DEVOPS_RUSTUP_BINARY_PATH=/fixture/rustup-init
DEVOPS_RUSTUP_TOOLCHAIN=nightly
DEVOPS_RUSTUP_TARGET_TRIPLE=x86_64-unknown-linux-gnu
CARGO_INSTALL_ROOT=/fixture/cargo
seed_base=/fixture/seed
source_installation_mode_effective() { printf '%s\n' "$mode_fixture"; }
external_artifact_directory() { return 0; }
installer_apt_safe_path() { case "$1" in "$target_root"/*) return 0 ;; *) return 1 ;; esac; }
installer_repo_file_value() { printf '%s\n' "$1"; }
bootstrap_fetch_seed_file() {
  case "$3" in "$target_root"/var/tmp/.installer-*/prepare.py) : >"$3" ;; *) exit 94 ;; esac
}
installer_offline_restore_dependency() { [ "$1" = "$scope" ] && : >"$2"; }
installer_prefer_restore_dependency() {
  [ "$preferred" = yes ] && [ "$1" = "$scope" ] && : >"$2"
}
installer_warn() { :; }
installer_info() { :; }
installer_error() { :; }
installer_runtime_temp_log_path() { mktemp "$target_root/log.XXXXXX"; }
target_log_command_start() { :; }
target_log_command_complete() { :; }
target_log_should_emit() { return 1; }
target_exec_logged() {
  capture=$1
  shift
  : >"$capture"
  # Both preparation commands pass their mode as the fifth argument.
  [ "$1" = /usr/bin/python3 ] && [ "$2" = -I ] && [ "$3" = -B ] || exit 95
  case "$5" in restore|capture) printf '%s\n' "$5" ;; *) exit 96 ;; esac
  return "$prepare_status"
}
target_output_line_count() { printf '0\n'; }
target_record_command_failure() { : >"$target_root/first-failure"; }
installer_append_log_category() { :; }
installer_log_target_command_output() { :; }
TARGET_LOG_CATEGORY=late
TARGET_LOG_STAGE=late_command
devops_run_as_account() {
  if [ "$scope" = bpf-linker-release ] && [ "$prepare_status" -eq 0 ]; then
    [ "$1" = "install verified upstream BPF linker" ] || exit 97
  else
    [ "$1" = "$native_label" ] || exit 97
  fi
  shift
  case "$*" in
    *RUSTUP_DIST_SERVER=file://*)
      [ "$scope" = rustup-dist ] && [ "$prepare_status" -eq 0 ] || exit 98 ;;
    *)
      [ "$scope" != rustup-dist ] || [ "$prepare_status" -ne 0 ] || exit 98 ;;
  esac
  printf 'native\n'
}
installer_offline_publish_dependency() {
  [ "$1" = "$scope" ] || exit 99
  printf 'publish\n'
}
installer_prefer_retain_dependency() {
  [ "$1" = "$scope" ] || exit 99
  printf 'retain\n'
}
devops_fatal() { exit 1; }
"$function"
'''
                        result = subprocess.run(
                            ["/bin/dash", "-eu", "-c", script, "fixture",
                             str(seed / "common/target.sh"), str(seed / "late/devops/upstream-rust.sh"),
                             str(target), mode, preferred, str(status), function, label, scope],
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(fixture),
                                 "TMPDIR": str(fixture)},
                            text=True, capture_output=True, timeout=10,
                        )
                        self.assertEqual(result.returncode, expected_status, result.stderr)
                        self.assertEqual(result.stdout.splitlines(), expected_calls)
                        self.assertFalse((target / "first-failure").exists())
                        retained = list((target / "var/tmp").glob(".installer-*"))
                        self.assertEqual(bool(retained), status in (124, 125))

    def test_bpf_linker_requires_official_asset_digest_and_size(self):
        module = load_late_helper("bpf-linker-release")
        asset = {"name": module.ASSET, "state": "uploaded", "size": 1234,
                 "digest": "sha256:" + "a" * 64,
                 "browser_download_url": module.REPOSITORY + "v0.1.0/" + module.ASSET}
        release = {"draft": False, "prerelease": False, "tag_name": "v0.1.0",
                   "assets": [asset]}
        encoded = lambda value: json.dumps(value).encode()
        self.assertEqual(module.asset_identity(encoded(release)),
                         (asset["browser_download_url"], "a" * 64, 1234))
        for change in ({"digest": None}, {"size": 0}, {"size": True},
                       {"browser_download_url": "https://example.invalid/file"}):
            with self.assertRaises((ValueError, TypeError)):
                module.asset_identity(encoded({**release, "assets": [{**asset, **change}]}))
        with self.assertRaises(ValueError):
            module.asset_identity(encoded({**release, "assets": [asset, asset]}))

    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, "root-owned public CAS fixtures")
    def test_large_object_copy_removes_only_its_failed_output(self):
        module = load_late_helper("ai-runtime-archive")
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            content = b"pinned-public-model-fixture"
            pin = sha(content)
            source = root / pin
            private_write(source, content)
            target = root / "model"
            module.restore_cached_object(source, pin, target, 17179869184)
            self.assertEqual(target.read_bytes(), content)
            with self.assertRaises(OSError):
                module.restore_cached_object(source, pin, target, 17179869184)
            self.assertEqual(target.read_bytes(), content)
            target.unlink()
            source.write_bytes(b"corrupt")
            with self.assertRaises(module.ArchiveValidationError):
                module.restore_cached_object(source, pin, target, 17179869184)
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
