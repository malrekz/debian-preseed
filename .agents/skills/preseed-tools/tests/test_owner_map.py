#!/usr/bin/env python3
"""Operator-only source-map fixtures; no production execution."""
import re
import runpy
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
M = runpy.run_path(str(SCRIPTS / "preseed.py"))
G = M["G"]
ROOT = SCRIPTS.parents[3]

class OwnerMap(unittest.TestCase):
    def test_leaf_anchors_and_overlap(self):
        for domain, groups in M["LEAF_PATHS"].items():
            self.assertIn("owner", groups)
            self.assertIn("publication", groups)
            self.assertIn("fixtures", groups)
            self.assertEqual(M["owner_paths"](domain), sorted(set(M["owner_paths"](domain))))
        path = "d-i/debian/scripts/native/labwc-output-engine.nim"
        for domain in ("desktop", "labwc", "crystal-dock"):
            self.assertTrue(any(path in values for values in M["inventory"]([path], domain).values()))

    def test_configured_anchors_resolve_to_authored_source(self):
        G.configure(ROOT, required=True)
        visible = set(G.visible_paths(ROOT, tracked=True))
        for mapping in (M["LEAF_PATHS"], M["PARENT_PATHS"]):
            for domain, groups in mapping.items():
                for group, anchors in groups.items():
                    for anchor in anchors:
                        with self.subTest(domain=domain, group=group, anchor=anchor):
                            path = ROOT / anchor
                            self.assertFalse(path.is_symlink())
                            self.assertFalse(G.protected_path(anchor.rstrip("/")))
                            if anchor.endswith("/"):
                                self.assertTrue(path.is_dir())
                                self.assertTrue(any(p.startswith(anchor) for p in visible))
                            else:
                                self.assertTrue(path.is_file())
                                self.assertIn(anchor, visible)

    def test_parent_group_candidate_roots_cover_matching_sources(self):
        G.configure(ROOT, required=True)
        visible = G.visible_paths(ROOT, tracked=True)
        for domain, groups in M["PARENT_PATHS"].items():
            rules = dict(M["OWNERS"][domain])
            for group, anchors in groups.items():
                rule = re.compile(rules[group], re.I)
                missing = [
                    path for path in visible
                    if Path(path).name not in M["INSTRUCTION"]
                    and not G.protected_path(path)
                    and rule.search(path)
                    and not M["within_anchors"](path, anchors)
                ]
                with self.subTest(domain=domain, group=group):
                    self.assertFalse(missing, f"source outside candidate roots: {missing[:10]}")

    def test_protected_and_instruction_paths_are_not_candidates(self):
        G.configure(ROOT, required=True)
        for domain in M["OWNERS"]:
            groups = M["inventory"](["d-i/debian/scripts/native/AGENTS.md",
                                     "d-i/forky/preseed.cfg", ".build/session"], domain)
            self.assertFalse(any(groups.values()))

    def test_narrow_scope_and_multi_membership(self):
        path = "d-i/debian/scripts/common/modules/target-publication.sh"
        self.assertIn(path, M["owner_paths"]("waybar", ["publication"]))
        self.assertEqual(M["selected"]([path], "d-i/debian/scripts/native"), [])
        config = "d-i/debian/hooks/target/etc/labwc/managed-network/profiles.lua"
        groups = M["inventory"]([config], "network")
        self.assertIn(config, groups["config"])
        self.assertIn(config, groups["target"])

if __name__ == "__main__":
    unittest.main()
