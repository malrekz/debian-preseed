#!/usr/bin/env python3
"""Development entry point for the shared authenticated installer implementation."""
from pathlib import Path
import runpy

_source = Path(__file__).resolve().parents[1] / "d-i/debian/scripts/common/offline_apt_replay.py"
if __name__ == "__main__":
    runpy.run_path(str(_source), run_name="__main__")
else:
    # Preserve the existing import interface for tools and isolated fixtures.
    import importlib.util
    import sys
    _spec = importlib.util.spec_from_file_location(__name__, _source)
    if _spec is None or _spec.loader is None:
        raise ImportError("installer offline implementation unavailable")
    _module = importlib.util.module_from_spec(_spec)
    sys.modules[__name__] = _module
    _spec.loader.exec_module(_module)
