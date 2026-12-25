"""Fixture-only regressions for native apt-setup signing-key preparation.

No native downloader, chroot, debconf, removable mount, or APT operation runs
in these tests. The production shell plan, worker and publication code is
sourced, with transport and external state interfaces confined to fixtures.
"""

import base64
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from isolation import require_test_isolation

require_test_isolation()

SOURCE = Path(__file__).resolve().parents[1] / "scripts"
MODULE = SOURCE / "common/modules/offline-apt.sh"
GUARD = SOURCE / "preseed/guard-hook.sh"
URL = "https://fixture.invalid/"
WAYSCRIBER = "https://wayscriber.com/apt/WAYSCRIBER-GPG-KEY.asc"

FIXTURE = r"""
. "$1"
fixture=$2
mode=$3
workers=$4
cache=$5
rendezvous=$6
source_network_acquisition_allowed() { case "$mode" in online|prefer-offline) return 0 ;; *) return 1 ;; esac; }
installer_runtime_state_dir() { printf '%s\n' "$fixture/state"; }
installer_class_plan_path() { printf '%s\n' "$fixture/plan"; }
external_prefetch_workers() { printf '%s\n' "$workers"; }
installer_info() { printf '%s\n' "$*"; }
installer_warn() { printf '%s\n' "$*" >&2; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_regular_size() { wc -c <"$1" | awk '{print $1}'; }
offline_public_request_key() (
    printf '%s\n' "$2" >>"$fixture/identities"
    case "$2" in https://fixture.invalid/*) ;; *) exit 1 ;; esac
    sum=$(printf '%s' "$2" | sha256sum) || exit 1
    printf '%s\n' "${sum%% *}"
)
external_cache_mount_root() {
    printf 'probe\n' >>"$fixture/probes"
    [ "$cache" != absent ] || return 1
    printf '%s\n' "$fixture/cache"
}
installer_offline_record_public() {
    printf '%s\n' "$2" >>"$fixture/captures"
    [ "$cache" != broken ]
}
offline_apt_fetch_online_key() (
    printf '%s\n' "$1" >>"$fixture/fetches"
    source_network_acquisition_allowed || exit 99
    leaf=${1##*/}
    case "$leaf" in
      missing) exit 1 ;;
      interrupted) exit 76 ;;
      empty) : >"$2"; exit 0 ;;
      oversized) awk 'BEGIN {for (i=0;i<32769;i++) printf "x"}' >"$2"; exit 0 ;;
      alpha|beta)
        if [ "$rendezvous" = yes ]; then
          : >"$fixture/started-$leaf"
          case "$leaf" in alpha) peer=beta ;; beta) peer=alpha ;; esac
          remaining=30
          while [ ! -f "$fixture/started-$peer" ]; do
            [ "$remaining" -gt 0 ] || exit 1
            sleep 0.1
            remaining=$((remaining - 1))
          done
        fi
        ;;
    esac
    printf 'key-%s\n' "$leaf" >"$2"
)
offline_public_restore_pinned() (
    printf '%s\n' "$2" >>"$fixture/restores"
    [ "$mode" = offline ] || exit 99
    leaf=${2##*/}
    [ "$leaf" != missing ] || exit 1
    printf 'key-%s\n' "$leaf" >"$3"
)
installer_debconf_apply_file() { cp "$1" "$fixture/applied"; }
installer_offline_stage_repository_keys "$mode"
installer_offline_apply_repository_keys
"""

FALLBACK = r"""
. "$1"
fixture=$2
url=$3
scenario=$4
installer_warn() { :; }
external_regular_size() { wc -c <"$1" | awk '{print $1}'; }
offline_apt_target_https_key() {
    printf 'target|%s|%s|%s\n' "$1" "$3" "$4" >>"$fixture/fetches"
    case "$scenario:$3" in
      target:20|wayscriber:40) printf 'verified-key\n' >"$2"; return 0 ;;
      interrupted:20) return 76 ;;
      *)
        printf 'repository key HTTPS acquisition failed: URLError\n' >&2
        return 1
        ;;
    esac
}
source_http_get() {
    printf 'installer|%s\n' "$1" >>"$fixture/fetches"
    [ "$scenario" = installer ] || return 1
    printf 'verified-key\n' >"$2"
}
offline_apt_fetch_online_key "$url" "$fixture/key"
"""


class RepositoryKeyPreparationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "state").mkdir(mode=0o700)
        for log in ("identities", "probes", "captures", "fetches", "restores"):
            (self.root / log).write_text("")

    def invoke(self, script, *args):
        return subprocess.run(
            ["/bin/sh", "-eu", "-c", script, "fixture", str(MODULE),
             str(self.root), *args],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                 "HOME": str(self.root), "TMPDIR": str(self.root)},
            text=True, capture_output=True, timeout=15, check=False,
        )

    def plan(self, *urls):
        rows = [f"answer\td-i\tapt-setup/local{slot}/key\tstring\t{url}\n"
                for slot, url in enumerate(urls)]
        (self.root / "plan").write_text("".join(rows))

    def stage(self, mode="online", workers=1, cache="absent", rendezvous="no"):
        return self.invoke(FIXTURE, mode, str(workers), cache, rendezvous)

    def lines(self, name):
        return (self.root / name).read_text().splitlines()

    def answers(self, *entries):
        return [f"d-i apt-setup/local{slot}/key string base64://"
                + base64.b64encode(f"key-{leaf}\n".encode()).decode()
                for slot, leaf in entries]

    def test_partial_online_without_cache_deduplicates_successes_and_misses(self):
        self.plan(URL+"alpha", URL+"missing", URL+"beta", URL+"alpha",
                  URL+"missing", "http://fixture.invalid/unverified",
                  URL+"empty", URL+"oversized")
        result = self.stage(workers=2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.lines("applied"), self.answers(
            (0, "alpha"), (2, "beta"), (3, "alpha")))
        self.assertCountEqual(self.lines("fetches"),
                              [URL+x for x in ("alpha", "missing", "beta",
                                               "empty", "oversized")])
        self.assertEqual(len(self.lines("identities")), 6)
        self.assertEqual(self.lines("probes"), ["probe"])
        self.assertEqual(self.lines("captures"), [])
        self.assertEqual(self.lines("restores"), [])
        self.assertIn("prepared=3 native_fallback=5", result.stdout)

    def test_two_workers_overlap_independent_downloads(self):
        self.plan(URL+"alpha", URL+"beta", URL+"gamma")
        result = self.stage(workers=2, rendezvous="yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.lines("applied"), self.answers(
            (0, "alpha"), (1, "beta"), (2, "gamma")))
        self.assertIn("unique_urls=3 workers=2", result.stdout)

    def test_optional_cache_failure_does_not_discard_prepared_answers(self):
        self.plan(URL+"alpha", URL+"alpha", URL+"missing", URL+"beta")
        result = self.stage(cache="broken")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.lines("captures"), [URL+"alpha", URL+"beta"])
        self.assertEqual(self.lines("applied"), self.answers(
            (0, "alpha"), (1, "alpha"), (3, "beta")))
        self.assertIn("optional public APT key capture failed", result.stderr)

    def test_preferred_mode_retains_identity_and_fetches_current_signing_keys(self):
        self.plan(URL+"alpha", URL+"missing", URL+"alpha", URL+"beta")
        result = self.stage(mode="prefer-offline", workers=2, cache="present")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.lines("applied"), self.answers(
            (0, "alpha"), (2, "alpha"), (3, "beta")))
        self.assertCountEqual(self.lines("fetches"), [URL+"alpha", URL+"missing", URL+"beta"])
        self.assertEqual(self.lines("restores"), [])
        self.assertIn("mode=prefer-offline source=current-repository-keys", result.stdout)
        self.assertIn("mode=prefer-offline unique_urls=3 prepared=3 native_fallback=1", result.stdout)

    def test_strict_offline_restores_unique_keys_without_online_work(self):
        self.plan(URL+"alpha", URL+"beta", URL+"alpha")
        result = self.stage(mode="offline", workers=4)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.lines("applied"), self.answers(
            (0, "alpha"), (1, "beta"), (2, "alpha")))
        self.assertEqual(self.lines("restores"), [URL+"alpha", URL+"beta"])
        for log in ("fetches", "probes", "captures"):
            self.assertEqual(self.lines(log), [])

    def test_strict_offline_miss_does_not_publish_partial_answers(self):
        self.plan(URL+"alpha", URL+"missing", URL+"beta")
        published = self.root / "state/offline-apt-keys.cfg"
        published.write_text("previous\n")
        result = self.stage(mode="offline")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(published.read_text(), "previous\n")
        self.assertFalse((self.root / "applied").exists())
        self.assertEqual(self.lines("fetches"), [])

    def test_interrupted_worker_does_not_publish_partial_answers(self):
        self.plan(URL+"alpha", URL+"interrupted", URL+"beta")
        result = self.stage(workers=1)
        self.assertEqual(result.returncode, 76, result.stderr)
        self.assertFalse((self.root / "state/offline-apt-keys.cfg").exists())
        self.assertFalse((self.root / "applied").exists())

    def test_empty_plan_is_valid_without_native_debconf_write(self):
        self.plan()
        result = self.stage(workers=4)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "state/offline-apt-keys.cfg").read_bytes(), b"")
        self.assertFalse((self.root / "applied").exists())
        self.assertEqual(self.lines("fetches"), [])

    def test_verified_target_downloader_is_the_first_attempt(self):
        result = self.invoke(FALLBACK, URL+"alpha", "target")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.lines("fetches"), [f"target|{URL}alpha|20|8"])

    def test_ordinary_installer_fallback_uses_original_url(self):
        result = self.invoke(FALLBACK, URL+"alpha", "installer")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(self.lines("fetches"),
                         [f"target|{URL}alpha|20|8", f"installer|{URL}alpha"])

    def test_wayscriber_has_its_own_bounded_fallback(self):
        result = self.invoke(FALLBACK, WAYSCRIBER, "wayscriber")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(self.lines("fetches"),
                         [f"target|{WAYSCRIBER}|20|8",
                          f"installer|{WAYSCRIBER}", f"target|{WAYSCRIBER}|40|15"])

    def test_ordinary_key_failure_never_uses_wayscriber_endpoint(self):
        result = self.invoke(FALLBACK, URL+"alpha", "wayscriber")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("repository key HTTPS acquisition failed: URLError", result.stderr)
        self.assertEqual(self.lines("fetches"),
                         [f"target|{URL}alpha|20|8", f"installer|{URL}alpha"])

    def test_target_https_key_uses_bounded_multi_address_retry(self):
        source = MODULE.read_text(encoding="utf-8")
        self.assertIn("class BoundedHTTPSConnection", source)
        self.assertIn("socket.getaddrinfo(self.host, self.port", source)
        self.assertIn("for attempt in range(2):", source)

    def test_interrupted_transport_does_not_start_fallback(self):
        result = self.invoke(FALLBACK, URL+"alpha", "interrupted")
        self.assertEqual(result.returncode, 76, result.stderr)
        self.assertEqual(self.lines("fetches"), [f"target|{URL}alpha|20|8"])

    def test_guard_does_not_gate_online_preparation_on_cache(self):
        guard = GUARD.read_text()
        section = guard.split("# Prepare keys once", 1)[1].split(
            "  replay_phase=", 1)[0]
        self.assertIn('installer_offline_stage_repository_keys "$guard_mode"', section)
        self.assertIn("installer_offline_apply_repository_keys", section)
        self.assertNotIn("external_cache_mount_root", section)


if __name__ == "__main__":
    unittest.main()
