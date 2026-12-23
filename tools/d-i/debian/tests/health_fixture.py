"""Load the production health relay for isolated, injected-I/O fixtures."""
import os
from pathlib import Path
import types
from contextlib import contextmanager, ExitStack
from fixture_render import render_scalar_fixture
from theme_fixture import render_theme_bytes

TARGET = Path(__file__).resolve().parents[1] / "hooks/target"


def load_health(root, fields=None):
    module = types.ModuleType("health_fixture")
    path = TARGET / "usr/local/libexec/desktop/labwc-health-notify.tmpl"
    source = render_theme_bytes(render_scalar_fixture(path, root, fields))
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module


@contextmanager
def fixture_states(module, health, paths):
    # Fixtures may live under a shared temporary parent; exercise pinned
    # state operations on explicitly created private leaf descriptors.
    with ExitStack() as stack:
        for kind, path in paths.items():
            path.mkdir(mode=0o700, exist_ok=True)
            fd = os.open(path, module.DIRECTORY_FLAGS)
            stack.callback(os.close, fd)
            health.states[kind] = module.State(fd, os.getuid())
        yield
