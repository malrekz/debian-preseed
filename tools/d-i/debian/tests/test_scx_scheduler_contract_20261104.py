"""Static SCX loader and menu-only scheduler contract.

These tests inspect source and profile data only. They do not import managed
target modules, contact D-Bus or systemd, or execute a scheduler.
"""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3]
SEED = ROOT / "d-i/debian"
PROFILES = sorted(
    path for path in (SEED / "hosts/profiles").glob("*/*.env")
    if path.name not in {"shared-de.env", "shared-srv.env"}
)


class ScxSchedulerContractTests(unittest.TestCase):
    def test_every_profile_uses_loader_on_demand_mode(self):
        self.assertGreaterEqual(len(PROFILES), 10)
        for profile in PROFILES:
            text = profile.read_text(encoding="utf-8")
            self.assertIn('HARDWARE_CPU_SCHEDULER_SCX_ENABLE="true"', text)
            self.assertIn('HARDWARE_CPU_SCHEDULER_SCX_MODE="on-demand"', text)
            self.assertNotIn('HARDWARE_CPU_SCHEDULER_SCX_MODE="direct"', text)

    def test_loader_defaults_to_long_running_scheduler(self):
        config = (SEED / "hooks/target/etc/scx_loader/config.toml.tmpl").read_text(encoding="utf-8")
        self.assertIn('default_sched = "__INSTALLER_HARDWARE_CPU_SCHEDULER_SCX_WORKER_NORMAL__"', config)
        self.assertIn('default_mode = "Auto"', config)

    def test_on_demand_stages_loader_as_the_only_boot_backend(self):
        source = (SEED / "scripts/common/scx-scheds.sh").read_text(encoding="utf-8")
        self.assertIn("unstage_target_systemd_unit_enabled scx.service system", source)
        self.assertIn("stage_target_systemd_unit_enabled scx_loader.service system", source)
        self.assertIn("stage_target_systemd_unit_enabled scx.service system", source)
        self.assertIn("profile_scx_scheduler_names=", source)
        self.assertIn("profile_scx_worker_normal", source)
        self.assertIn("profile_scx_worker_performance", source)

    def test_devops_shell_does_not_select_a_scheduler(self):
        source = (SEED / "hooks/target/etc/skel-desktop/.profile.d/71-devops-de.sh").read_text(encoding="utf-8")
        self.assertNotIn("devops_de_select_scx_scheduler", source)
        self.assertNotIn("devops_de_scx_ctl", source)
        self.assertNotIn("scxctl", source)
        self.assertNotIn("DEVOPS_DE_SCX_WORKER_PERFORMANCE", source)

    def test_scx_package_stage_uses_shared_inventory(self):
        source = (SEED / "scripts/late/software.sh.tmpl").read_text(encoding="utf-8")
        self.assertIn('scripts/common/scx-scheds.sh', source)
        self.assertIn('profile_validate_scx_scheduler_policy', source)
        self.assertIn('"$target_arch"', source)
        self.assertNotIn('for scx_scheduler in beerland bpfland', source)

    def test_menu_scheduler_transitions_are_serialized(self):
        source = (SEED / "hooks/target/usr/local/libexec/desktop/labwc-system-menu-action").read_text(encoding="utf-8")
        self.assertIn("def scx_transition_lock", source)
        self.assertIn("labwc-scx-transition.lock", source)
        self.assertIn("fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)", source)
        self.assertIn("os.O_NOFOLLOW", source)
        self.assertIn("stat.S_IMODE(info.st_mode) != 0o600", source)
        self.assertNotIn("lock_path.open(", source)
        self.assertIn("with scx_transition_lock(env):", source)
        self.assertIn("ADMIN_ACTION, 'scheduler-' + scheduler", source)
        self.assertNotIn("def scxctl(", source)
        root = (SEED / "hooks/target/usr/local/libexec/desktop/labwc-admin-action-root").read_text(encoding="utf-8")
        self.assertIn("flock -n 9", root)
        self.assertIn("--timeout=10s", root)
        self.assertIn("CurrentScheduler", root)
        self.assertIn('su "$desired" 0', root)
        self.assertIn("method=StartScheduler", root)
        self.assertIn("method=SwitchScheduler", root)
        policy = (SEED / "hooks/target/etc/polkit-1/rules.d/03-labwc-power.rules").read_text(encoding="utf-8")
        self.assertIn("org.scx.loader.manage-schedulers", policy)
        self.assertIn("isRoot(subject) ? polkit.Result.YES : polkit.Result.NO", policy)


if __name__ == "__main__":
    unittest.main()
