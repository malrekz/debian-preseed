#!/usr/bin/env python3
"""Operator-only source helper contracts; no production tools or scripts run."""

import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
M = runpy.run_path(str(SCRIPTS / "preseed.py"))
C = runpy.run_path(str(SCRIPTS / "source_check.py"))


class OwnerMap(unittest.TestCase):
    def test_group_names_match_mappings(self):
        for domain, rules in M["OWNERS"].items():
            mapping = M["LEAF_PATHS"].get(domain) or M["PARENT_PATHS"][domain]
            self.assertEqual(set(mapping), {name for name, _ in rules})

    def test_parent_group_is_not_whole_parent_domain(self):
        owner = "d-i/debian/hooks/target/etc/labwc/managed-network/"
        self.assertEqual(M["owner_paths"]("network", ["config"]), [owner])
        self.assertEqual(M["narrow_anchors"]([owner], owner + "profiles.lua"),
                         [owner + "profiles.lua"])
        self.assertEqual(M["narrow_anchors"]([owner], "tools"), [])

    def test_paths_intersect_in_both_directions(self):
        anchors = M["owner_paths"]("calendar", ["owner"])
        source = "d-i/debian/scripts/native/calendar/"
        self.assertIn(source, M["narrow_anchors"](anchors, "d-i/debian/scripts/native"))
        self.assertEqual(M["narrow_anchors"](anchors, source + "popup_main.nim"),
                         [source + "popup_main.nim"])
        self.assertEqual(M["narrow_anchors"](anchors, "d-i/debian/scripts/native/hardware"), [])
        self.assertTrue(M["within_anchors"](source + "popup_main.nim", anchors))

    def test_combined_anchors_do_not_repeat_nested_paths(self):
        anchors = M["owner_paths"]("network")
        for a in anchors:
            for b in anchors:
                self.assertFalse(a != b and a.endswith("/") and b.startswith(a))

    def test_changed_paths_qualifies_git_delegates(self):
        git = M["G"]
        with patch.object(git, "guard_delegates", side_effect=git.Error("unsafe delegate")), \
                patch.object(git, "nul_records") as records:
            with self.assertRaises(git.Error):
                git.changed_paths(Path("."))
            records.assert_not_called()

    def test_empty_source_scope_does_not_invoke_inventory(self):
        visible = C["visible"]
        with patch.dict(visible.__globals__, {"policy_helper": lambda: object()}):
            self.assertEqual(visible([]), set())

    def test_template_placeholder_and_waybar_guards(self):
        check_tmpl = C["_check_template_placeholders"]
        check_css = C["_check_waybar_css_hover"]
        check_bat = C["_check_waybar_battery_module"]
        bad_tmpl = b"#!/bin/sh\ngrep -qE '__THEME_|__INSTALLER_' /tmp/x\n"
        errs = check_tmpl("d-i/debian/scripts/firstboot/04-validation.sh.tmpl", bad_tmpl)
        self.assertTrue(any("malformed placeholder fragment at line 2" in e for e in errs))
        ok_tmpl = b"#!/bin/sh\ngrep -qE '[_][_]THEME_|[_][_]INSTALLER_' __INSTALLER_PATH_DIR_ETC__/x\n"
        self.assertEqual(check_tmpl("d-i/debian/scripts/firstboot/04-validation.sh.tmpl", ok_tmpl), ())
        css_path = "d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/menu.css.tmpl"
        bad_css = b"eventbox:hover > #custom-launcher, #custom-launcher:hover {\n  color: #fff;\n}\n"
        css_errs = check_css(css_path, bad_css)
        self.assertTrue(any("box:hover > #custom-launcher" in e for e in css_errs))
        ok_css = b"box:hover > #custom-launcher, widget:hover > #custom-launcher, eventbox:hover > #custom-launcher, #custom-launcher:hover {\n  color: #fff;\n}\n"
        self.assertEqual(check_css(css_path, ok_css), ())
        not_hover_css = b"#custom-notifications.error:not(:hover) {\n  color: #f00;\n}\n"
        self.assertEqual(check_css(css_path, not_hover_css), ())
        bat_path = "d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/battery.tmpl"
        self.assertTrue(check_bat(bat_path, b'{"custom/battery": {"tooltip": true}}'))
        self.assertEqual(check_bat(bat_path, b'{"custom/battery": {"tooltip": true, "cursor": true}}'), ())


class DirectoryOwnership(unittest.TestCase):
    def test_prepared_tool_and_child_environment(self):
        helper = C["policy_helper"]()
        scratch = Path(os.environ["TMPDIR"]).resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="skill-tool-env-", dir=scratch) as root:
            directory = Path(root)
            for leaf in ("bin", "tmp"):
                with helper.validation_directory(directory, leaf, create=True):
                    pass
            tool = directory / ".build/validation/bin/ruff"
            tool.write_text("fixture, never executed")
            tool.chmod(0o700)
            lookup = C["prepared_tool"]
            environment = C["tool_environment"]
            lookup.cache_clear()
            self.addCleanup(lookup.cache_clear)
            with patch.dict(lookup.__wrapped__.__globals__,
                            {"ROOT": directory, "validation_policy": lambda: helper}):
                self.assertEqual(lookup("ruff"), str(tool))
                expected = str(directory / ".build/validation/tmp")
                env = environment()
                self.assertEqual([env[k] for k in ("TMPDIR", "TEMP", "TMP")],
                                 [expected, expected, expected])
                tool.unlink()
                tool.symlink_to(directory)
                lookup.cache_clear()
                with self.assertRaises(ValueError):
                    lookup("ruff")
                (directory / ".build/validation/tmp").chmod(0o755)
                with self.assertRaises(ValueError):
                    environment()

    def test_external_check_rejects_unignored_validation_storage(self):
        helper = C["policy_helper"]()
        policy = C["validation_policy"]
        policy.cache_clear()
        self.addCleanup(policy.cache_clear)
        with patch.object(helper, "require_ignored_validation",
                          side_effect=helper.Error("validation directory must be ignored")):
            with self.assertRaisesRegex(ValueError, "must be ignored"):
                C["tool_environment"]()

    def test_authored_directory_and_validation_parent_no_follow(self):
        scratch = Path(os.environ["TMPDIR"]).resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="skill-helpers-", dir=scratch) as root:
            directory = Path(root)
            private = directory / "private"
            private.mkdir(mode=0o700)
            linked = directory / "linked"
            linked.symlink_to(private, target_is_directory=True)
            opener = C["open_directory"]
            with patch.dict(opener.__globals__, {"ROOT": directory}):
                with opener(("private",)) as fd:
                    self.assertEqual(os.fstat(fd).st_ino, private.stat().st_ino)
                with self.assertRaises(OSError):
                    with opener(("linked",)):
                        self.fail("followed directory symlink")
            helper = C["policy_helper"]()
            (directory / ".build").symlink_to(private, target_is_directory=True)
            with self.assertRaises(OSError):
                with helper.validation_directory(directory, helper.VALIDATION_TMP, create=True):
                    self.fail("followed validation parent symlink")


class SkillResources(unittest.TestCase):
    def inspect_bundle(self, name, metadata, seen, template=None):
        import yaml
        lint = runpy.run_path(str(SCRIPTS / "skill_check.py"))
        inspect = lint["inspect"]
        base = f".agents/skills/{name}"
        files = {
            f"{base}/SKILL.md": f"---\nname: {name}\ndescription: Inspect {name} resource fixtures.\n---\n\nUse the selected source.\n",
            f"{base}/agents/metadata.yaml": metadata,
        }
        if template is not None:
            files[f"{base}/assets/templates/example.md"] = template

        class Report:
            def __init__(self):
                self.messages = []

            def issue(self, label, path, message):
                self.messages.append(message)

        report = Report()
        with patch.dict(inspect.__globals__, {"read": files.__getitem__}):
            failures, _ = inspect(yaml, name, set(files), report, [], seen)
        return failures, report.messages

    def test_portable_metadata_schema_and_distinct_labels(self):
        metadata = (
            'interface:\n  display_name: "Source helper"\n'
            '  short_description: "Inspect scoped source and resource contracts"\n'
        )
        seen = {}
        self.assertEqual(self.inspect_bundle("first", metadata, seen)[0], 0)
        failures, messages = self.inspect_bundle("second", metadata, seen)
        self.assertEqual(failures, 1)
        self.assertTrue(any("duplicates metadata" in message for message in messages))
        failures, messages = self.inspect_bundle(
            "third", metadata + '  client_override: "forbidden"\n', {})
        self.assertEqual(failures, 1)
        self.assertTrue(any("interface requires" in message for message in messages))

    def test_template_rejects_reserved_renderer_token(self):
        metadata = (
            'interface:\n  display_name: "Template fixture"\n'
            '  short_description: "Check inert source resource template grammar"\n'
        )
        failures, messages = self.inspect_bundle(
            "template", metadata, {}, "# Example\n\n__INSTALLER_EXAMPLE__\n")
        self.assertEqual(failures, 1)
        self.assertTrue(any("inert ordinary placeholders" in message for message in messages))
        self.assertEqual(self.inspect_bundle(
            "template", metadata, {}, "# Example\n\nUse an existing field.\n")[0], 0)


    def test_bundled_policy_json_and_drift_check(self):
        import json
        import yaml
        lint = runpy.run_path(str(SCRIPTS / "skill_check.py"))
        inspect = lint["inspect"]
        policy = {
            "remote": "origin", "base": "main", "development": "work",
            "author": {"name": "Example", "email": "example@example.invalid"},
            "protected": {"paths": [], "prefixes": [".build"], "basenames": []},
        }
        other = dict(policy, development="develop")
        policy_seen = {}

        def run(name, raw_policy=None, display="Skill Fixture", short="Validate bundled policy JSON and drift rules"):
            base = f".agents/skills/{name}"
            files = {
                f"{base}/SKILL.md": f"---\nname: {name}\ndescription: Check {name}.\n---\n\nUse local files.\n",
                f"{base}/agents/metadata.yaml": f'interface:\n  display_name: "{display}"\n  short_description: "{short}"\n',
            }
            if raw_policy is not None:
                files[f"{base}/git-work-task.json"] = raw_policy

            class Report:
                def __init__(self):
                    self.messages = []

                def issue(self, label, path, message):
                    self.messages.append(message)

            report = Report()
            with patch.dict(inspect.__globals__, {"read": files.__getitem__}):
                failures, _ = inspect(yaml, name, set(files), report, [], {}, policy_seen)
            return failures, report.messages

        self.assertEqual(run("git-work-task", json.dumps(policy) + "\n")[0], 0)
        failures, msgs = run("preseed-tools", json.dumps(other) + "\n",
                             display="Tools Fixture", short="Verify policy mismatch fails skill lint check")
        self.assertEqual(failures, 1)
        self.assertTrue(any("differs from git-work-task" in m for m in msgs))

    def test_cross_skill_link_rejected(self):
        import yaml
        lint = runpy.run_path(str(SCRIPTS / "skill_check.py"))
        inspect = lint["inspect"]
        base = ".agents/skills/sample-skill"
        files = {
            f"{base}/SKILL.md": "---\nname: sample-skill\ndescription: Sample.\n---\n\nSee [other](../other/SKILL.md).\n",
            f"{base}/agents/metadata.yaml": 'interface:\n  display_name: "Sample Skill"\n  short_description: "Check cross-skill link rejection in lint"\n',
        }

        class Report:
            def __init__(self):
                self.messages = []

            def issue(self, label, path, message):
                self.messages.append(message)

        report = Report()
        with patch.dict(inspect.__globals__, {"read": files.__getitem__}):
            failures, _ = inspect(yaml, "sample-skill", set(files), report, [], {})
        self.assertEqual(failures, 1)
        self.assertTrue(any("cross-skill" in m or "missing local resource" in m for m in report.messages))


if __name__ == "__main__":
    unittest.main()
