"""Fixture-only coverage of the bounded artifact prefetch coordinator.

Use private state and fake download jobs. Do not mount storage, acquire
network data, invoke target programs or touch native package-manager state.
"""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from isolation import require_test_isolation

require_test_isolation()

MODULE = (Path(__file__).resolve().parents[1]
          / "scripts/common/modules/external-storage.sh")


SCRIPT = r"""
. "$1"
fixture=$2
workers=$3
scenario=$4
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_prefetch_state() (
    temp=$(mktemp "$1/.fixture.XXXXXX") || exit 1
    printf '%s\n' "$3" >"$temp" && mv "$temp" "$1/$2"
)
# Normal fixture completion always reaps its own workers. Do not let a bug
# in the fixture exercise production process-tree termination on the host.
installer_stop_tree() { return 1; }
external_prefetch_job() (
    work=$1; digest=$2
    printf '%s\n' "$digest" >>"$work/started"
    external_prefetch_state "$work" "$digest" running || exit 76
    leaf=${digest%${digest#?}}
    case "$scenario:$leaf" in
      overlap:a)
        # A long job may complete only after a worker has started the third
        # job. A two-job batch barrier cannot satisfy this rendezvous.
        remaining=30
        while [ ! -f "$work/third-started" ]; do
          [ "$remaining" -gt 0 ] || {
            external_prefetch_state "$work" "$digest" failed
            exit 1
          }
          sleep 0.1
          remaining=$((remaining - 1))
        done
        ;;
      overlap:c) : >"$work/third-started" ;;
      miss:b)
        external_prefetch_state "$work" "$digest" failed || exit 76
        exit 1 ;;
      stop:a) : >"$work/stop" ;;
      unknown:b)
        external_prefetch_state "$work" "$digest" unknown || exit 76
        exit 76 ;;
    esac
    external_prefetch_state "$work" "$digest" ready || exit 76
)
state=$fixture/state
if [ "$scenario" = package ] || [ "$scenario" = cache ]; then
    if [ "$scenario" = package ]; then
        mkdir "$state/hook-component-apt-setup-udeb.postinst.running"
    else
        mkdir "$state/.apt-cache.fixture"
    fi
    (
        sleep 1
        [ ! -s "$fixture/started" ] || exit 91
        if [ "$scenario" = package ]; then
            # The gap between apt-setup, pkgsel, and grub-installer must stay closed too.
            : >"$state/hook-component-apt-setup-udeb.postinst.done"
            rmdir "$state/hook-component-apt-setup-udeb.postinst.running"
            sleep 2
            [ ! -s "$fixture/started" ] || exit 92
            mkdir "$state/hook-component-pkgsel.postinst.running"
            sleep 2
            [ ! -s "$fixture/started" ] || exit 93
            : >"$state/hook-component-pkgsel.postinst.done"
            rmdir "$state/hook-component-pkgsel.postinst.running"
            sleep 2
            [ ! -s "$fixture/started" ] || exit 94
            mkdir "$state/hook-component-grub-installer.postinst.running"
            sleep 2
            [ ! -s "$fixture/started" ] || exit 95
            : >"$state/hook-component-grub-installer.postinst.done"
            rmdir "$state/hook-component-grub-installer.postinst.running"
        else
            rmdir "$state/.apt-cache.fixture"
        fi
    ) &
    controller=$!
    external_prefetch_coordinator "$fixture" "$workers" "$state"
    wait "$controller"
elif [ "$scenario" = terminal ]; then
    mkdir "$state/hook-component-pkgsel.postinst.running"
    : >"$state/first-failure"
    external_prefetch_coordinator "$fixture" "$workers" "$state"
else
    external_prefetch_coordinator "$fixture" "$workers" "$state"
fi
"""


class ArtifactPrefetchCoordinatorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "state").mkdir(mode=0o700)
        self.digests = [character * 64 for character in "abcdef"]
        (self.root / "plan").write_text("".join(
            f"{digest}|https://fixture.invalid/{digest[0]}|512\n"
            for digest in self.digests))
        for digest in self.digests:
            (self.root / digest).write_text("queued\n")
        (self.root / "started").write_text("")

    def invoke(self, workers, scenario):
        return subprocess.run(
            ["/bin/sh", "-eu", "-c", SCRIPT, "fixture", str(MODULE),
             str(self.root), str(workers), scenario],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                 "HOME": str(self.root), "TMPDIR": str(self.root)},
            text=True, capture_output=True, timeout=15, check=False,
        )

    def statuses(self):
        return [(self.root / digest).read_text().strip()
                for digest in self.digests]

    def started(self):
        return (self.root / "started").read_text().splitlines()

    def done(self):
        return (self.root / "done").read_text().strip()

    def admission(self, sizes, capacity, workers=4, warm=()):
        cache = self.root / "objects"
        cache.mkdir()
        (self.root / "plan").write_text("".join(
            f"{digest}|https://fixture.invalid/{digest[0]}|{size}\n"
            for digest, size in zip(self.digests, sizes)))
        for index in warm:
            (cache / self.digests[index]).write_bytes(b"fixture")
        script = r'''
. "$1"
external_digest_valid() {
    [ "${#1}" = 64 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
}
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_prefetch_state() { printf '%s\n' "$3" >"$1/$2"; }
external_cache_space_allows() {
    printf '%s\n' "$2" >>"$TRACE"
    awk -v requested="$2" -v limit="$CAPACITY" 'BEGIN{exit !(requested<=limit)}'
}
external_prefetch_admit_workers "$2" "$3" "$4"
'''
        result = subprocess.run(
            ["/bin/sh", "-eu", "-c", script, "fixture", str(MODULE),
             str(cache), str(self.root), str(workers)],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                 "HOME": str(self.root), "TMPDIR": str(self.root),
                 "CAPACITY": str(capacity), "TRACE": str(self.root / "budgets")},
            text=True, capture_output=True, timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return int(result.stdout)

    def test_prefetch_admission_reserves_top_missing_sizes(self):
        self.assertEqual(self.admission([4096, 2048, 1024, 512], 7680), 4)

    def test_prefetch_admission_reduces_lanes_not_entire_queue(self):
        self.assertEqual(self.admission([4096, 2048, 1024], 6144), 2)

    def test_prefetch_admission_keeps_smaller_jobs_when_largest_will_not_fit(self):
        self.assertEqual(self.admission([4096, 512, 512], 1024), 1)

    def test_prefetch_admission_excludes_warm_members_from_reservation(self):
        self.assertEqual(self.admission([4096, 1024, 512], 1536, warm=(0,)), 2)
        self.assertEqual((self.root / self.digests[0]).read_text(), "ready\n")
        remaining = (self.root / "plan").read_text().splitlines()
        self.assertEqual([row.split("|")[0] for row in remaining], self.digests[1:3])
        self.assertEqual((self.root / self.digests[1]).read_text(), "queued\n")

    def test_prefetch_admission_no_workers_for_fully_warm_plan(self):
        self.assertEqual(self.admission([4096, 512], 0, warm=(0, 1)), 0)
        self.assertFalse((self.root / "budgets").exists())
        self.assertEqual((self.root / "plan").read_text(), "")
        for digest in self.digests[:2]:
            self.assertEqual((self.root / digest).read_text(), "ready\n")

    def test_idle_worker_claims_next_job_without_waiting_for_slow_peer(self):
        result = self.invoke(2, "overlap")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.done(), "0")
        self.assertEqual(self.statuses(), ["ready"] * len(self.digests))
        self.assertCountEqual(self.started(), self.digests)

    def test_multiple_workers_never_download_same_digest_twice(self):
        result = self.invoke(4, "normal")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.done(), "0")
        self.assertCountEqual(self.started(), self.digests)
        self.assertEqual(self.statuses(), ["ready"] * len(self.digests))

    def test_ordinary_download_failure_does_not_stop_remaining_work(self):
        result = self.invoke(2, "miss")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.done(), "0")
        self.assertEqual(self.statuses(),
                         ["ready", "failed", "ready", "ready", "ready", "ready"])
        self.assertCountEqual(self.started(), self.digests)

    def test_stop_marks_unclaimed_jobs_without_starting_them(self):
        result = self.invoke(1, "stop")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.done(), "0")
        self.assertEqual(self.started(), self.digests[:1])
        self.assertEqual(self.statuses(), ["ready"] + ["failed"] * 5)

    def test_native_package_phase_parks_new_transfers_and_resumes_queue(self):
        result = self.invoke(4, "package")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.done(), "0")
        self.assertCountEqual(self.started(), self.digests)
        self.assertEqual(self.statuses(), ["ready"] * len(self.digests))

    def test_native_cache_checkpoint_parks_new_transfers(self):
        result = self.invoke(4, "cache")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.done(), "0")
        self.assertCountEqual(self.started(), self.digests)

    def test_terminal_failure_releases_parked_lanes_without_downloads(self):
        result = self.invoke(4, "terminal")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.done(), "0")
        self.assertEqual(self.started(), [])
        self.assertEqual(self.statuses(), ["failed"] * len(self.digests))

    def test_bootstrap_capacity_keeps_only_one_background_lane(self):
        state = self.root / "state"
        (state / "hook-component-bootstrap-base.postinst.running").mkdir()
        code = r'''
. "$1"
if external_prefetch_lane_admission "$2" "$2/state" "$3" "$4"; then
    printf '0\n'
else
    printf '%s\n' "$?"
fi
'''
        for lane, workers, expected in ((1, 1, "1"), (1, 2, "0"), (2, 2, "1"), (4, 4, "1")):
            with self.subTest(lane=lane, workers=workers):
                result = subprocess.run(
                    ["/bin/sh", "-eu", "-c", code, "fixture", str(MODULE),
                     str(self.root), str(lane), str(workers)],
                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                         "HOME": str(self.root), "TMPDIR": str(self.root)},
                    text=True, capture_output=True, timeout=5, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), expected)

    def test_queued_foreground_demand_does_not_wait_or_start_duplicate(self):
        state = self.root / "state"
        work = state / "external-prefetch"
        work.mkdir(mode=0o700)
        digest = self.digests[0]
        (work / "plan").write_text(
            f"{digest}|https://fixture.invalid/a|512\n")
        (work / digest).write_text("queued\n")
        code = r'''
. "$1"
state=$2
digest=$3
installer_runtime_state_dir() { printf '%s\n' "$state"; }
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_digest_valid() { [ "$1" = "$digest" ]; }
# A queued request must not sleep or touch the acquisition path.
sleep() { exit 91; }
installer_artifact_directory() { : >"$state/unexpected-download"; return 1; }
installer_stop_tree() { return 1; }
installer_external_prefetch_wait "$digest"
[ -d "$state/external-prefetch/demand.$digest" ]
external_prefetch_coordinator "$state/external-prefetch" 1 "$state"
'''
        result = subprocess.run(
            ["/bin/sh", "-eu", "-c", code, "fixture", str(MODULE),
             str(state), digest],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                 "HOME": str(self.root), "TMPDIR": str(self.root)},
            text=True, capture_output=True, timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((work / digest).read_text(), "deferred\n")
        self.assertEqual((work / "done").read_text(), "0\n")
        self.assertFalse((state / "unexpected-download").exists())

    def test_running_foreground_demand_waits_only_for_active_transfer(self):
        state = self.root / "state"
        work = state / "external-prefetch"
        work.mkdir(mode=0o700)
        digest = self.digests[0]
        (work / digest).write_text("running\n")
        code = r'''
. "$1"
state=$2
digest=$3
installer_runtime_state_dir() { printf '%s\n' "$state"; }
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_digest_valid() { [ "$1" = "$digest" ]; }
sleep() {
    printf '%s\n' "$1" >>"$state/waits"
    printf 'ready\n' >"$state/external-prefetch/$digest"
}
installer_external_prefetch_wait "$digest"
'''
        result = subprocess.run(
            ["/bin/sh", "-eu", "-c", code, "fixture", str(MODULE),
             str(state), digest],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                 "HOME": str(self.root), "TMPDIR": str(self.root)},
            text=True, capture_output=True, timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((state / "waits").read_text(), "1\n")
        self.assertFalse((work / f"demand.{digest}").exists())

    def invoke_real_job(self, scenario):
        """Inject only bounded local effects into the real job owner."""
        cache = self.root / "objects"
        cache.mkdir()
        code = r'''
. "$1"
work=$2
cache=$work/objects
digest=$3
scenario=$4
external_digest_valid() { [ "$1" = "$digest" ]; }
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
installer_artifact_directory() { printf '%s\n' "$cache"; }
external_cache_space_allows() { return 0; }
installer_fetch_url() {
    case "$3" in "$cache"/.prefetch.??????/data) ;; *) return 91 ;; esac
    case "$scenario" in
      transport) return 4 ;;
      unknown) return 76 ;;
      *) printf 'fixture' >"$3" ;;
    esac
}
external_regular_size() { [ -f "$1" ] && wc -c <"$1"; }
external_artifact_digest_matches() { [ "$scenario" != corrupt ]; }
installer_warn() { printf '%s\n' "$*" >&2; }
logger() { printf '%s\n' "$*" >>"$work/syslog"; }
rm() {
    case "$1:$2" in
      -rf:"$cache"/.prefetch.??????)
        [ "$scenario" != cleanup ] || return 1 ;;
      -f:"$work"/.state.??????) ;;
      *) return 92 ;;
    esac
    command rm "$@"
}
external_prefetch_job "$work" "$digest" https://fixture.invalid/archive 512
'''
        return subprocess.run(
            ["/bin/sh", "-eu", "-c", code, "fixture", str(MODULE),
             str(self.root), self.digests[0], scenario],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                 "HOME": str(self.root), "TMPDIR": str(self.root),
                 "TMP": str(self.root), "TEMP": str(self.root)},
            cwd=self.root, text=True, capture_output=True, timeout=5, check=False)

    def test_transport_failure_records_digest_and_status_before_cleanup(self):
        result = self.invoke_real_job("transport")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.statuses()[0], "failed")
        diagnostic = (self.root / "syslog").read_text()
        self.assertIn("reason=transport", diagnostic)
        self.assertIn("digest=" + self.digests[0], diagnostic)
        self.assertIn("transport_status=4", diagnostic)
        self.assertNotIn("https://", diagnostic)
        self.assertEqual(list((self.root / "objects").iterdir()), [])

    def test_digest_failure_is_distinct_from_transport_failure(self):
        result = self.invoke_real_job("corrupt")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.statuses()[0], "failed")
        self.assertIn("reason=digest-verification", (self.root / "syslog").read_text())
        self.assertEqual(list((self.root / "objects").iterdir()), [])

    def test_worker_uncertainty_retains_owned_stage(self):
        result = self.invoke_real_job("unknown")
        self.assertEqual(result.returncode, 76, result.stderr)
        self.assertEqual(self.statuses()[0], "unknown")
        self.assertEqual(len(list((self.root / "objects").glob(".prefetch.*"))), 1)
        self.assertIn("result=unknown reason=transport", (self.root / "syslog").read_text())

    def test_cleanup_failure_cannot_be_reported_as_optional_miss(self):
        result = self.invoke_real_job("cleanup")
        self.assertEqual(result.returncode, 76, result.stderr)
        self.assertEqual(self.statuses()[0], "unknown")
        self.assertEqual(len(list((self.root / "objects").glob(".prefetch.*"))), 1)
        self.assertIn("result=unknown reason=cleanup", (self.root / "syslog").read_text())

    def test_unknown_completion_is_not_successful_cleanup(self):
        result = self.invoke(1, "unknown")
        self.assertEqual(result.returncode, 76, result.stderr)
        self.assertEqual(self.done(), "76")
        self.assertEqual(self.started(), self.digests[:2])
        self.assertEqual(self.statuses(), ["ready", "unknown"] + ["failed"] * 4)

    def test_prefetch_start_detaches_cdebconf_fd8_and_frontend_env(self):
        source = MODULE.read_text(encoding="utf-8")
        self.assertIn("8<&-", source)
        self.assertIn("unset DEBIAN_HAS_FRONTEND DEBCONF_REDIR", source)
        self.assertIn("INSTALLER_DEBCONF_STDIN_SAVED", source)
        self.assertIn("INSTALLER_FAILURE_GUARD_PID", source)


if __name__ == "__main__":
    unittest.main()
