"""Exercise the production wrapper; replace only its executable/host boundaries."""

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from pathlib import Path
import re
import sys
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock
from payload_fixture import read_text
from theme_fixture import render_theme_defaults

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / 'hooks/target'

def geometry_environment(profile='btrfs-de.env'):
    text = (FORKY / 'hosts/profiles' / profile).read_text()
    values = dict(re.findall(r'^(FUZZEL_[A-Z_]+)="([0-9]+)"$', text, re.M))
    assert len(values) == 33, 'fixture must use the complete production geometry'
    prefixes = re.search(r'^LABWC_OUTPUT_INTERNAL_PREFIXES="([^"]+)"$', text, re.M)
    values['LABWC_OUTPUT_INTERNAL_PREFIXES'] = prefixes[1]
    return values

def wrapper_script(root, executable):
    root = Path(root)
    source = render_theme_defaults(read_text(TARGET / 'usr/local/bin/labwc-fuzzel'))
    source = source.replace('/etc/labwc/desktop.conf', str(root/'missing-defaults'))
    logging_source = read_text(TARGET / 'usr/local/lib/python3/dist-packages/labwc_fuzzel_logging.py')
    logger = root / 'fixture-fuzzel-logging.py'
    logger.write_text(re.sub(r"(?m)^LOG_SOCKET = .*$", 'LOG_SOCKET = ' + repr(str(root/'missing-logger')), logging_source))
    # Python -I ignores user import paths. Load the reviewed fixture copy
    # directly, with no installed logging socket or host module lookup.
    source = source.replace('from labwc_fuzzel_logging import log_event',
                            "from runpy import run_path\nlog_event = run_path(" + repr(str(logger)) + ")['log_event']")
    source = source.replace('/usr/local/libexec/labwc-output-watch', str(root/'menu-output-query'))
    source = source.replace('/usr/bin/fuzzel', str(executable))
    wrapper = root / 'labwc-fuzzel'
    wrapper.write_text(source)
    wrapper.chmod(0o700)
    return wrapper


@contextmanager
def mock_menu_logging():
    """Keep pure menu routing fixtures off the installed logging socket."""
    with mock.patch.dict(sys.modules, {'labwc_fuzzel_logging': SimpleNamespace(log_event=mock.Mock())}):
        yield
