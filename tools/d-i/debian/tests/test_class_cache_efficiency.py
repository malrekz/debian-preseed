#!/usr/bin/env python3
"""Regression coverage for inherited class metadata and literal TSV values."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from isolation import require_test_isolation
require_test_isolation()

import os
import subprocess
import tempfile
import unittest

MODULES = Path(__file__).resolve().parents[1] / "scripts/common/modules"


class ClassCacheEfficiencyTests(unittest.TestCase):
    def test_context_checks_build_registry_once_and_preserve_data(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            fields = [
                "group", "role", "required", "single", "10",
                "__EMPTY__", "class-select", "literal $(false); 'quoted'",
            ]
            (root / "registry.tsv").write_text("\t".join(fields) + "\n")
            script = r'''
. "$MODULES/class-plan.sh"
. "$MODULES/class-metadata.sh"
. "$MODULES/context-target.sh"
INSTALLER_CLASSES_CONF_PATH_CACHE="$WORK/registry.conf"
installer_classes_plan_path() { printf '%s\n' "$WORK/registry.tsv"; }
installer_generate_class_plan() { printf 'build\n' >>"$WORK/builds"; }
installer_group_selected_class_value() {
  [ "$1" = role ] && printf '%s\n' desktop/base
}
INSTALLER_SELECTED_GROUPS=role
for name in INSTALLER_SELECTED_CLASSES INSTALLER_SELECTED_CLASS_REFS \
    INSTALLER_ROLE_IDS INSTALLER_HOST_VARIANT INSTALLER_HOST_PROFILE \
    INSTALLER_HOST_FAMILY INSTALLER_HOOK_FAMILY INSTALLER_HOST_PROFILE_ENV_DIR \
    INSTALLER_HOST_PROFILE_ENV_NAME INSTALLER_STORAGE_HOST_PROFILE_PREFIX \
    INSTALLER_INSTALL_DISK_CANDIDATES_DEFAULT INSTALLER_DEFAULT_INSTALL_DISK
do
    eval "$name=fixture"
done
installer_context_has_selected_class_state
installer_context_has_selected_class_state
[ "$(installer_group_required_status role)" = required ]
[ "$(installer_ini_get "$INSTALLER_CLASSES_CONF_PATH_CACHE" group.role description)" = "literal \$(false); 'quoted'" ]
if installer_ini_get "$INSTALLER_CLASSES_CONF_PATH_CACHE" group.role purpose; then exit 9; fi
'''
            result = subprocess.run(
                ["/bin/sh", "-eu", "-c", script],
                env={**os.environ, "WORK": work, "MODULES": str(MODULES)},
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            self.assertEqual((root / "builds").read_text(), "build\n")


if __name__ == "__main__":
    unittest.main()
