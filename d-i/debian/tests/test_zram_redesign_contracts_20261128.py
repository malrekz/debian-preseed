"""Pure source contracts for the zram single-writer redesign.

This test reads repository data only. Runtime zram, sysfs, block devices,
systemd, and host package state are deliberately outside its boundary.
"""
from __future__ import annotations

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ZramRedesignContractTests(unittest.TestCase):
    def test_tuning_imports_the_optional_io_pressure_config_accessor(self):
        policy=(ROOT/'scripts/native/zram-maintenance.nim').read_text()
        config=(ROOT/'scripts/native/zram-config.nim').read_text()
        self.assertIn('runtimeIoPressure',policy)
        self.assertIn('ZRAM_IO_PSI_ENABLE',policy)
        self.assertIn('"ZRAM_IO_PSI_ENABLE", "ensure_bool", "1"',config)

    def test_capability_fixture_covers_full_partial_and_degraded_paths(self):
        fixture = json.loads((ROOT / "tests/fixtures/zram-capability-matrix-20261128.json").read_text())
        self.assertEqual(fixture["format"], 2)
        self.assertEqual({case["expected_fallback"] for case in fixture["cases"]},
                         {"native", "primary-only", "degraded"})

    def test_lifecycle_fixture_covers_identity_safety_cases(self):
        fixture = json.loads((ROOT / "tests/fixtures/zram-lifecycle-identity-20261128.json").read_text())
        names = {item["name"] for item in fixture["scenarios"]}
        self.assertIn("fresh-dedicated-provision", names)
        self.assertIn("matching-active-reconcile", names)
        self.assertIn("changed-device-number", names)

    def test_operation_fixture_distinguishes_retryable_errors(self):
        fixture = json.loads((ROOT / "tests/fixtures/zram-operation-outcomes-20261128.json").read_text())
        retryable = [item for item in fixture["outcomes"] if item["retryable"]]
        self.assertEqual([item["errno"] for item in retryable], [11])
        self.assertIn("one bounded retry", fixture["rules"]["eagain"])

    def test_wear_fixture_preserves_lifetime_across_kernel_reset(self):
        fixture = json.loads((ROOT / "tests/fixtures/zram-wear-ledger-reversions-20261128.json").read_text())
        reset_case = next(case for case in fixture["cases"] if case["name"] == "zram-reset-counter-rewind")
        self.assertTrue(reset_case["expected"]["reset_generation_incremented"])
        self.assertEqual(reset_case["expected"]["lifetime_pages"], 176)

    def test_controller_is_the_only_staged_policy_writer(self):
        foundation = (ROOT / "scripts/common/system-foundation.sh").read_text()
        late = (ROOT / "scripts/late/zram-swap.sh").read_text()
        self.assertIn("zram-controller.service", foundation)
        self.assertIn("zram-controller.service", late)
        self.assertNotIn("zram-idle-writeback.timer", foundation)
        self.assertNotIn("zram-cold-tier.timer", late)

    def test_controller_alias_has_one_owner(self):
        units = ROOT / "hooks/target/etc/systemd/common/system"
        controller = (units / "zram-controller.service.tmpl").read_text()
        self.assertNotIn("Alias=", controller)
        self.assertIn("ExecStart=__INSTALLER_FILE_ZRAM_CONTROLLER_HELPER__ --config", controller)
        for name in ("zram-writeback", "zram-writebackd"):
            self.assertFalse((units / (name + ".service.tmpl")).exists())

    def test_retired_perl_modules_templates_and_package_selections_are_absent(self):
        target=ROOT/'hooks/target/usr/local'
        self.assertFalse((target/'lib/common/perl5/site_perl/zram-writeback').exists())
        for name in ('zram-controller','zram-device-setup','zram-writeback'):
            self.assertFalse(list((target/'libexec').rglob(name+'.tmpl')))
        for suite in ('forky','trixie'):
            apt=(ROOT.parent/suite/'fragments/apt.cfg').read_text()
            selected=next(line.split()[3:] for line in apt.splitlines()
                          if line.startswith('d-i pkgsel/include string '))
            for name in ('libmoox-handlesvia-perl','libmoox-types-mooselike-numeric-perl',
                         'libtypes-path-tiny-perl'):
                self.assertNotIn(name,selected)
            # Other maintained Perl subsystems still need these.
            for name in ('perl','libmoo-perl','libmoox-strictconstructor-perl',
                         'libmoox-typetiny-perl','libffi-platypus-perl/'+suite):
                self.assertIn(name,selected)

    def test_policy_reaches_authoritative_block_state_scan(self):
        policy=(ROOT/'scripts/native/zram-maintenance.nim').read_text()
        maintenance=policy.split('proc runtimeMaintenance(',1)[1]
        self.assertIn('runtimeScan(cfg,',maintenance)
        self.assertIn('runtimeGuard(cfg)',maintenance)
        self.assertIn('runtimeBackingAttached(cfg)',policy)

    def test_cpu_threshold_and_working_set_guard_are_shared(self):
        policy=(ROOT/'scripts/native/zram-maintenance.nim').read_text()
        controller=(ROOT/'scripts/native/zram-controller.nim').read_text()
        self.assertIn('ZRAM_CPU_PSI_SOME_AVG10_THRESHOLD_UNITS',policy)
        self.assertIn('ZRAM_CPU_PSI_SOME_AVG10_THRESHOLD_UNITS',controller)
        self.assertIn('runtimeGuard(cfg)',policy)
        self.assertIn('zram_native_working_set',controller)

    def test_runtime_backing_path_has_no_wipefs(self):
        owner=(ROOT/'scripts/native/zram-setup-owner.nim').read_text()
        provision=owner.split('proc setupProvision(',1)[1].split('proc setupMemoryMib(',1)[0]
        self.assertIn('"--no-act","--noheadings","--output","TYPE","--",raw.path',provision)
        self.assertIn('setupProbeBlank(probe.status,probe.output,probe.errors)',provision)
        self.assertLess(provision.index('setupProbeBlank('),provision.index('setupPublish('))
        self.assertIn('setupIdentity(ctx,after)==before',provision)
        self.assertNotIn('--mapper-open',provision)
        self.assertNotIn('wipefs',owner.split('proc setupStart(',1)[1])
        self.assertEqual(owner.count('/sbin/wipefs'),1)

    def test_provisioned_identity_is_the_same_at_first_boot(self):
        owner=(ROOT/'scripts/native/zram-setup-owner.nim').read_text()
        storage=(ROOT/'scripts/native/zram-storage.nim').read_text()
        self.assertIn('proveOwner(cfg,raw,ctx.hash)',owner)
        self.assertIn('verifyOwnerFields(cfg, marker, hash, sectors, attributes)',storage)
        for value in ('installer-partman-dedicated','ownership_generation','raw_partuuid',
                      'mapper_source','policy_hash','device_size_bytes'):
            self.assertIn(value,storage)
        self.assertIn('requireUnused(cfg, raw)',storage)

    def test_first_boot_opens_mapper_before_measuring_capacity(self):
        owner=(ROOT/'scripts/native/zram-setup-owner.nim').read_text()
        fresh=owner.split('var opened=false',1)[1].split('proc setupStatus(',1)[0]
        self.assertLess(fresh.index('setupWorker(ctx,"--mapper-open")'),fresh.index('setupSizes(ctx,withBacking)'))
        self.assertLess(fresh.index('discard proveMapper(cfg,raw)'),fresh.index('setupSizes(ctx,withBacking)'))
        self.assertIn('setupVerifyAttached(ctx)',fresh)
        self.assertIn('except SetupUncertain:',fresh)
        self.assertIn('setupClose(ctx,zram)',fresh)

    def test_systemd_order_keeps_late_storage_after_generic_swap(self):
        units = ROOT / "hooks/target/etc/systemd/common/system"
        for name in ("swap-fallback", "zram-setup", "zram-controller"):
            text = (units / (name + ".service.tmpl")).read_text()
            for line in text.splitlines():
                if line.startswith("Before="):
                    self.assertNotIn("swap.target", line.split("=", 1)[1].split())
        for name in ("swap-fallback", "zram-setup"):
            text = (units / (name + ".service.tmpl")).read_text()
            self.assertTrue(any("swap.target" in line.split("=", 1)[1].split()
                                for line in text.splitlines() if line.startswith("After=")))

    def test_failed_setup_does_not_close_a_still_bound_mapper(self):
        owner=(ROOT/'scripts/native/zram-setup-owner.nim').read_text()
        abort=owner.split('except SetupUncertain:',1)[1].split('proc setupStatus(',1)[0]
        self.assertLess(abort.index('raise'),abort.index('except CatchableError'))
        self.assertLess(abort.index('require(not activeSwap'),abort.index('setupReset(ctx,zram)'))
        self.assertLess(abort.index('setupReset(ctx,zram)'),abort.index('setupClose(ctx,zram)'))
        close=owner.split('proc setupClose(',1)[1].split('proc setupStart(',1)[0]
        self.assertLess(close.index('requireReset(cfg,zram)'),close.index('--mapper-close'))
        self.assertIn('mapper close readback unconfirmed',close)

    def test_shutdown_shares_one_monotonic_budget(self):
        owner=(ROOT/'scripts/native/zram-setup-owner.nim').read_text()
        self.assertIn('deadline:setupNow()+(if action=="stop":50000 else:110000)',owner)
        self.assertIn('ctx.deadline-setupNow()-2000',owner)
        stop=owner.split('of "stop","reset":',1)[1].split('of "wait-backing":',1)[0]
        self.assertLess(stop.index('setupReset(ctx,zram)'),stop.index('setupClose(ctx,zram)'))
        self.assertIn('CLOCK_MONOTONIC',owner)
        self.assertIn('WNOWAIT',owner)
        self.assertIn('inotify_init1',owner)
        self.assertIn('signalfd(',owner)
        self.assertIn('sigprocmask(',owner)
        self.assertIn('zs_wait_interruptible',owner)
        self.assertNotIn('nanosleep(',owner)

    def test_all_zram_domains_are_native_without_interpreter_dependency(self):
        policy=(ROOT/'hooks/target/etc/apparmor.d/common/system-wrappers.tmpl').read_text()
        for name in ('zram-device-setup','zram-writeback','zram-controller'):
            with self.subTest(profile=name):
                body=policy.split('profile '+name+' ',1)[1].split('\n}',1)[0]
                self.assertIn('<abstractions/wrapper-base>',body)
                self.assertNotIn('PERL5_SITE_PERL',body)
                self.assertNotIn('/bin/perl',body)
                if name!='zram-device-setup':
                    self.assertNotIn('cryptsetup',body)
                    self.assertNotIn('wipefs',body)
                if name=='zram-writeback':
                    self.assertNotIn('capability ',body)

    def test_controller_mapper_inspection_needs_no_privileged_command(self):
        core=(ROOT/'scripts/native/zram-native.nim').read_text()
        verify=core.split('proc zram_native_verify_attachment(',1)[1].split('\nproc ',1)[0]
        for field in ('CRYPT-PLAIN-', 'slaves', 'holders', 'S_ISBLK', 'st_rdev', 'backing_dev'):
            self.assertIn(field,verify)
        for field in ('setupWorker', 'execve(', 'cryptsetup'):
            self.assertNotIn(field,verify)

    def test_foundation_defers_signature_probe_to_locked_target_provision(self):
        foundation = (ROOT / "scripts/common/system-foundation.sh").read_text()
        self.assertNotIn("$(wipefs", foundation)
        self.assertNotIn("blkid -p", foundation)
        self.assertIn('ZRAM_BACKING_RAW_PARTUUID=${ZRAM_BACKING_RAW_DEVICE##*/}', foundation)
        self.assertIn('SWAP_FALLBACK_RAW_PARTUUID=${SWAP_FALLBACK_RAW_DEVICE##*/}', foundation)
        self.assertIn('[ "$ZRAM_BACKING_RAW_DEVICE" != "$SWAP_FALLBACK_RAW_DEVICE" ]', foundation)
        self.assertIn('scripts/common/system-foundation.sh', foundation)
        self.assertIn('provision --confirm=I_UNDERSTAND_ZRAM_DESTRUCTIVE_INIT', foundation)

    def test_kernel_without_writeback_keeps_primary_swap_and_skips_batch_tuning(self):
        owner = (ROOT / 'scripts/native/zram-controller-owner.nim').read_text()
        validate = owner.split('proc ownerValidate(', 1)[1].split('when not defined(zramClient):', 1)[0]
        self.assertIn('osLastError()==OSErrorCode(ENOENT)', validate)
        self.assertIn('ownerRequire(runtimeBackingAttached(cfg)', validate)
        self.assertIn('let backingAvailable=ownerValidate(cfg)', owner)
        self.assertIn('if backingAvailable and io.batch>0:', owner)
        self.assertIn('if not backingAvailable or', owner)

    def test_setup_lock_and_generation_survive_service_transition(self):
        units = ROOT / 'hooks/target/etc/systemd/common/system'
        setup = (units / 'zram-setup.service.tmpl').read_text()
        controller = (units / 'zram-controller.service.tmpl').read_text()
        self.assertIn('RuntimeDirectoryPreserve=yes', setup)
        self.assertNotIn('EnvironmentFile=', controller)
        self.assertIn('--config __INSTALLER_FILE_ZRAM_CONFIG__ daemon', controller)
        self.assertIn('--config __INSTALLER_FILE_ZRAM_CONFIG__ validate-runtime', controller)
        owner = (ROOT / 'scripts/native/zram-setup-owner.nim').read_text()
        reset = owner.split('proc setupReset(', 1)[1].split('proc setupClose(', 1)[0]
        self.assertLess(reset.index('requireReset(cfg,zram)'), reset.index('runtime/"controller.state"'))
        for leaf in ('controller.state', 'native-compaction.state', 'compact.state', 'nvme-health.state'):
            self.assertIn(leaf, reset)
        for leaf in ('wear-ledger.state', 'backing.identity', 'zram-writeback.lock'):
            self.assertNotIn(leaf, reset)
        self.assertIn('PR_SET_PDEATHSIG,SIGKILL', owner)
        self.assertIn('getppid()!=parent', owner)
        self.assertIn('if action!="stop" or not setupPresent', owner)

    def test_swap_priority_and_attachment_are_proved_before_lifecycle_mutation(self):
        storage = (ROOT / 'scripts/native/zram-storage.nim').read_text()
        off = storage.split('of "--swap-off":', 1)[1].split('of "--swap-on":', 1)[0]
        self.assertLess(off.index('proveSwapAttachment(cfg, hash)'), off.index('swapOff('))
        on = storage.split('of "--swap-on":', 1)[1].split('of "--mapper-open"', 1)[0]
        self.assertIn('swapPriorityMatches(priority,before.priority)', on)
        self.assertIn('swapPriorityMatches(priority,after.priority)', on)
        setup = (ROOT / 'scripts/native/zram-setup-owner.nim').read_text()
        reset = setup.split('proc setupReset(', 1)[1].split('proc setupClose(', 1)[0]
        self.assertLess(reset.index('setupVerifyAttached(ctx)'), reset.index('setupWorker(ctx,"--swap-off")'))
        self.assertIn('proveSwapAttachment(cfg,ctx.hash)', reset)
        controller = (ROOT / 'scripts/native/zram-controller-owner.nim').read_text()
        self.assertIn('policy.swapPriorityMatches', controller)

    def test_fallback_swap_checks_mapper_before_swapoff_and_verifies_priority(self):
        fallback = (ROOT / 'hooks/target/usr/local/libexec/common/swap-fallback-setup.tmpl').read_text()
        proof = fallback.split('ensure_mapper_matches_raw_device() {', 1)[1].split('validate_config()', 1)[0]
        self.assertIn('mapper_status=$(LC_ALL=C cryptsetup status', proof)
        self.assertIn('[ "$mapper_type" = PLAIN ]', proof)
        stop = fallback.split('stop_swap_fallback() {', 1)[1].split('status_swap_fallback()', 1)[0]
        self.assertLess(stop.index('ensure_mapper_matches_raw_device'), stop.index('swapoff "$SWAP_FALLBACK_MAPPER"'))
        start = fallback.split('start_swap_fallback() {', 1)[1].split('stop_swap_fallback()', 1)[0]
        self.assertEqual(start.count('[ "$active_priority" -eq "$SWAP_FALLBACK_PRIORITY" ]'), 2)
        self.assertIn('fatal "cannot inspect swap inventory"', fallback)

    def test_boolean_lifecycle_results_become_posix_exit_statuses(self):
        owner=(ROOT/'scripts/native/zram-setup-owner.nim').read_text().split('proc setupMain()',1)[1]
        self.assertIn('if lock<0:return 75',owner)
        self.assertIn('except SetupUncertain',owner)
        self.assertIn('return 125',owner)
        self.assertIn('return 65',owner)
        self.assertIn('return 0',owner)

    def test_profiles_are_canonical_and_suite_class_pairs_exist(self):
        policy = json.loads((ROOT / "hosts/profiles/zram-policy.json").read_text())
        selection = json.loads((ROOT / "catalog/selection.json").read_text())
        selected = {profile["id"] for profile in selection["profiles"]}
        self.assertTrue(all(profile in policy["profiles"] or profile in policy["aliases"] for profile in selected))
        for profile in selected:
            family = "server" if "-srv-" in profile else "desktop"
            source = (ROOT / f"hosts/profiles/{family}/{profile}.env").read_text()
            self.assertNotRegex(source, r"^ZRAM_[A-Z0-9_]+=", profile)
        required = {
            "f2fs-de-x360g2", "f2fs-srv-x360g2", "f2fs-de-x360g3", "f2fs-srv-x360g3",
            "f2fs-de-hp14g7", "f2fs-srv-hp14g7", "f2fs-de-300e", "f2fs-srv-300e",
            "btrfs-de-hp8570", "btrfs-srv-hp8570", "f2fs-de-hp8570", "f2fs-srv-hp8570",
        }
        self.assertTrue(required <= set(policy["profiles"]))
        for suite in ("forky", "trixie"):
            for role in ("desktop", "server"):
                class_root = ROOT.parent / suite / "classes/class-profile" / role
                for profile in required:
                    if ("-de-" in profile) != (role == "desktop"):
                        continue
                    self.assertTrue((class_root / f"{profile}.cfg").is_file())


if __name__ == "__main__":
    unittest.main()
