"""Shared test-only public Help argument contract; never staged on target."""

USAGE = 'Usage: labwc-help [--topic CATEGORY.TOPIC]'
VERSION = 'Help 1.0'
VALID_MODES = ('auto', 'launch', 'intel', 'nvidia')
INVALID_MODES = ('temporary', 'pure-privacy', 'unexpected')

# Local options stop at the public launcher or native GUI CLI; they are not
# requests for the managed service dispatcher.
LOCAL_CASES = (
    (['--help'], USAGE),
    (['--version'], VERSION),
)

LAUNCH_CASES = (
    ([], True),
    (['--topic', 'desktop.labwc'], True),
    (['--topic', 'a.b-c.d9.e'], True),
    (['--topic', 'a.' + 'x' * 98], True),
    (['--topic', 'a.' + 'x' * 99], False),
    (['--topic', ''], False),
    (['--topic', 'one'], False),
    (['--topic', 'a..b'], False),
    (['--topic', '.a.b'], False),
    (['--topic', 'a.b.'], False),
    (['--topic', 'a.B'], False),
    (['--topic', 'a.7b'], False),
    (['--topic', 'a.b.c.d.e'], False),
    (['--topic', 'a.b\n'], False),
    (['--topic', 'a.b/c'], False),
    (['--topic', 'a.\u00e4'], False),
    (['--topic', 'a.b;c'], False),
    (['--topic', '../a'], False),
    (['--topic', 'a.b', 'extra'], False),
    (['--topic'], False),
    (['--topic=a.b'], False),
    (['--unknown'], False),
    (['--verify-installed-library=1'], False),
    (['--verify-installed-library', '/fixture'], False),
)
