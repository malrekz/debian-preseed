#!/usr/bin/env python3
"""Dispatch this skill's scoped development commands to the shared implementation."""

from pathlib import Path
import runpy
import sys

skill = Path(__file__).resolve().parents[1]
domain_script = skill.parent / "preseed-tools/scripts/domain.py"
if not domain_script.is_file():
    print("ERROR: preseed-tools skill must be present alongside this skill to run work.py", file=sys.stderr)
    raise SystemExit(2)
sys.argv.insert(1, skill.name.removeprefix("preseed-"))
runpy.run_path(str(domain_script), run_name="__main__")
