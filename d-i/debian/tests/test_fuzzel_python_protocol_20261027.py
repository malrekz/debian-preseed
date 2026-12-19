"""Unexecuted Python Fuzzel, Wi-Fi and Wayscriber regression fixtures.

Selected Python functions use local mocks. Filesystem metadata, clocks, locking,
processes and session state for the changed contracts are mocked completely.
No host manager, desktop or installed management helper is used. Permanent
repository policy keeps this file unexecuted.
"""
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import ast
import json
import os
import select
import socket
import signal
import time
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / 'hooks/target'
FUZZEL = TARGET / 'usr/local/bin/desktop/labwc-fuzzel.tmpl'
WIFI = TARGET / 'usr/local/libexec/common/network-wifi-configure'
WAYSCRIBER = TARGET / 'usr/local/bin/desktop/labwc-wayscriber-toggle'


def selected_functions(path, names, namespace):
    tree = ast.parse(path.read_bytes(), filename=str(path))
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    if {node.name for node in nodes} != set(names):
        raise ValueError('fixture function set is incomplete')
    # This selected AST is never executed as part of source inspection.
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), namespace)
    return SimpleNamespace(**namespace)


def protocol():
    tree = ast.parse(FUZZEL.read_bytes(), filename=str(FUZZEL))
    tables = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id.startswith('ICON_EXACT_')):
            tables[node.targets[0].id] = ast.literal_eval(node.value)
    return selected_functions(FUZZEL, {
        'input_rows', 'back_choice', 'managed_rows', 'icon_for', 'picker_status', 'selected_row',
    }, {'re': re, 'Error': ValueError, 'Options': object, **tables,
        'MAX_INPUT': 1048576, 'MAX_ROWS': 1024, 'MAX_ROW': 4096,
        'MENU_FAILURE_STATUS': 2, 'MENU_DISMISSED_STATUS': 3})


def option_parser():
    tree = ast.parse(FUZZEL.read_bytes(), filename=str(FUZZEL))
    namespace = {'re': re, 'Error': ValueError}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {'VALUE_OPTIONS', 'FLAG_OPTIONS', 'PROFILE_OPTIONS'}:
                # These sets contain literal option words only; no call from
                # the production AST is executed to obtain them.
                namespace[name] = frozenset(ast.literal_eval(node.value.args[0].func.value).split())
    options = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Options')
    fields = [node.target.id for node in options.body if isinstance(node, ast.AnnAssign)]
    namespace['Options'] = lambda *values: SimpleNamespace(**dict(zip(fields, values, strict=True)))
    return selected_functions(FUZZEL, {'parse_options', 'output_name'}, namespace)


class FuzzelProtocolFixtures(unittest.TestCase):
    def test_native_exec_failure_restores_lock_and_reuses_prepared_input(self):
        with tempfile.TemporaryDirectory(prefix='fuzzel-handoff-') as name:
            parent = Path(name)
            root = parent / '1234'
            root.mkdir(mode=0o700)
            binary = mock.Mock()
            binary.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o755,
                                                        st_uid=0, st_gid=0, st_nlink=1)
            reader = mock.Mock(return_value=b'raw\n')
            rows = mock.Mock(return_value=[b'raw'])
            mapping = {b'visible': b'raw'}
            decorate = mock.Mock(return_value=(b'visible\n', mapping))
            os_mock = mock.Mock()
            os_mock.getuid.return_value = 1234
            signal_mock = mock.Mock(wraps=signal)
            signal_mock.pthread_sigmask = mock.Mock(return_value=set())

            def exec_failure(_binary, argv):
                stage = root / argv[3]
                self.assertEqual((stage / 'input').read_bytes(), b'visible\n')
                state = json.loads((stage / 'state.json').read_bytes())
                self.assertEqual(state['mapping'], {'visible': 'raw'})
                self.assertEqual(state['argv'], ['--dmenu'])
                self.assertTrue(state['managed'])
                raise OSError('fixture: exec unavailable')

            os_mock.execv.side_effect = exec_failure
            helper = selected_functions(FUZZEL, {'native_handoff'}, {
                'Options': object, 'Path': lambda value: parent
                if value == '__INSTALLER_PATH_DIR_RUN_USER__' else Path(value),
                'os': os_mock, 'stat': stat, 'sys': SimpleNamespace(stdin=SimpleNamespace(fileno=lambda: 0)),
                'signal': signal_mock, 'tempfile': tempfile, 'json': json, 'Error': ValueError,
                'MAX_INPUT': 1048576, 'NATIVE_SUPERVISOR': binary,
                'read_picker_input': reader, 'input_rows': rows, 'managed_rows': decorate,
            })
            options = SimpleNamespace(picker=True, managed_icons=True, nul_delimited=False,
                                      mode='menu', scope='desktop')
            self.assertEqual(helper.native_handoff(options, ['--dmenu'], root, 7),
                             (b'visible\n', mapping))
            reader.assert_called_once_with(0)
            os_mock.execv.assert_called_once()
            self.assertEqual(os_mock.set_inheritable.call_args_list,
                             [mock.call(7, True), mock.call(7, False)])
            self.assertEqual(signal_mock.pthread_sigmask.call_args_list[-1],
                             mock.call(signal.SIG_SETMASK, set()))
            self.assertEqual(list(root.iterdir()), [])
            binary.lstat.side_effect = FileNotFoundError()
            self.assertIsNone(helper.native_handoff(options, ['--dmenu'], root, 7))
            reader.assert_called_once_with(0)

    def test_input_deadline_rejects_stalled_producer_and_restores_flags(self):
        helper = selected_functions(FUZZEL, {'read_picker_input'}, {
            'os': os, 'select': select, 'time': time, 'Error': ValueError,
            'INPUT_TIMEOUT': 0.05, 'MAX_INPUT': 32,
        })
        reader, writer = os.pipe()
        try:
            os.write(writer, b'partial')
            with self.assertRaisesRegex(ValueError, 'time budget'):
                helper.read_picker_input(reader)
            self.assertTrue(os.get_blocking(reader))
        finally:
            os.close(reader)
            os.close(writer)

    def test_input_byte_limit_and_complete_producer(self):
        helper = selected_functions(FUZZEL, {'read_picker_input'}, {
            'os': os, 'select': select, 'time': time, 'Error': ValueError,
            'INPUT_TIMEOUT': 1.0, 'MAX_INPUT': 8,
        })
        for payload in (b'One\nTwo', b'x' * 9):
            reader, writer = os.pipe()
            try:
                os.write(writer, payload)
                os.close(writer)
                if len(payload) > 8:
                    with self.assertRaisesRegex(ValueError, 'byte budget'):
                        helper.read_picker_input(reader)
                else:
                    self.assertEqual(helper.read_picker_input(reader), payload)
            finally:
                os.close(reader)

    def test_log_collector_failure_is_advisory_and_nonblocking(self):
        transport = mock.MagicMock()
        transport.__enter__.return_value = transport
        transport.sendto.side_effect = BlockingIOError
        sockets = SimpleNamespace(AF_UNIX=socket.AF_UNIX, SOCK_DGRAM=socket.SOCK_DGRAM,
                                  SOCK_NONBLOCK=socket.SOCK_NONBLOCK, SOCK_CLOEXEC=socket.SOCK_CLOEXEC,
                                  socket=mock.Mock(return_value=transport))
        helper = selected_functions(TARGET / 'usr/local/lib/desktop/python3/dist-packages/labwc_fuzzel_logging.py.tmpl', {'log_event'}, {
            're': re, 'os': os, 'time': time, 'socket': sockets, 'LOG_SOCKET': '/fixture/absent',
        })
        helper.log_event('menu', 'selected', 'desktop', 'kind=custom-input', 'selection=redacted')
        sockets.socket.assert_called_once_with(socket.AF_UNIX, socket.SOCK_DGRAM |
                                               socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)
        packet, path = transport.sendto.call_args.args
        self.assertIn(b'event=selected source=desktop kind=custom-input selection=redacted', packet)
        self.assertEqual(path, '/fixture/absent')

    def test_output_cache_hits_skip_the_live_query_and_misses_use_existing_budget(self):
        key = ['display', 'topology']
        live = mock.Mock(return_value=(0, b'eDP-1\n', b''))
        publish = mock.Mock()
        namespace = {
            'Path': Path, 'Error': ValueError, 'OUTPUT_CACHE_NAME': 'output.json',
            'OUTPUT_RESOLVER': '/fixture/output-resolver',
            'output_cache_key': mock.Mock(return_value=key),
            'read_output_cache': mock.Mock(side_effect=['DP-1', '']),
            'write_output_cache': publish, 'capture': live,
            'os': SimpleNamespace(access=lambda *_: True, X_OK=1),
            'time': SimpleNamespace(monotonic_ns=lambda: 100, monotonic=lambda: 10),
            'subprocess': SimpleNamespace(DEVNULL=-3), 're': re,
        }
        helper = selected_functions(FUZZEL, {'resolve_menu_output', 'output_name'}, namespace)
        self.assertEqual(helper.resolve_menu_output(Path('/fixture'), {}, ['eDP']), 'DP-1')
        live.assert_not_called()
        self.assertEqual(helper.resolve_menu_output(Path('/fixture'), {}, ['eDP']), 'eDP-1')
        live.assert_called_once_with(['/fixture/output-resolver', '--menu-output'], -3,
                                     output_limit=129, deadline=15)
        publish.assert_called_once_with(Path('/fixture/output.json'), key, 100, 'eDP-1')

    def test_output_cache_rejects_stale_wrong_context_and_unsafe_output(self):
        metadata = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1000,
                                   st_nlink=1, st_size=200)
        stream = mock.MagicMock()
        stream.__enter__.return_value = stream
        namespace = {
            'Path': Path, 'Error': ValueError, 're': re, 'json': json, 'stat': stat,
            'OUTPUT_CACHE_MAX_BYTES': 4096, 'OUTPUT_CACHE_TTL_NS': 2_000_000_000,
            'os': SimpleNamespace(open=mock.Mock(return_value=9), fdopen=lambda *_: stream,
                                  fstat=lambda _: metadata, getuid=lambda: 1000,
                                  O_RDONLY=0, O_NOFOLLOW=1, O_NONBLOCK=2, O_CLOEXEC=4),
        }
        helper = selected_functions(FUZZEL, {'read_output_cache', 'output_name'}, namespace)
        path, key = Path('/fixture/cache'), ['display', 'topology']
        record = {'version': 1, 'key': key, 'observed': 100, 'output': 'DP-1'}
        stream.read.return_value = json.dumps(record).encode()
        self.assertEqual(helper.read_output_cache(path, key, 100), 'DP-1')
        self.assertEqual(helper.read_output_cache(path, ['new-topology'], 100), '')
        self.assertEqual(helper.read_output_cache(path, key, 99), '')
        self.assertEqual(helper.read_output_cache(path, key, 2_000_000_100), '')
        stream.read.return_value = json.dumps(dict(record, output='../bad')).encode()
        self.assertEqual(helper.read_output_cache(path, key, 100), '')
        metadata.st_mode = stat.S_IFREG | 0o644
        stream.read.return_value = json.dumps(record).encode()
        self.assertEqual(helper.read_output_cache(path, key, 100), '')

    def test_modes_and_prompt_palette_output_options_keep_argument_boundaries(self):
        helper = option_parser()
        for mode in ('launcher', 'action', 'menu'):
            result = helper.parse_options([mode, '--prompt', 'Words with spaces', '-oDP-1'], {
                'LABWC_FUZZEL_PALETTE': 'computer-management',
                'LABWC_FUZZEL_LOG_SCOPE': 'android-debug-bridge',
            })
            self.assertEqual(result.mode, mode)
            self.assertEqual(result.prompt, 'Words with spaces')
            self.assertEqual(result.output, 'DP-1')
            self.assertEqual(result.palette, 'computer-management')
            self.assertEqual(result.scope, 'android-debug-bridge')
            self.assertEqual('--dmenu' in result.argv, mode != 'launcher')
        for arguments in (['menu', '--output', 'DP-1', '-oeDP-1'], ['menu', '--font', 'Other'],
                          ['menu', '--prompt'], ['menu', '--output=../bad']):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                helper.parse_options(arguments, {})

    def test_configuration_check_is_not_a_managed_runtime_option(self):
        helper = option_parser()
        for mode in ('launcher', 'menu', 'action', 'computer-management', 'power-confirm'):
            for option in ('--check-config', '--check-config=yes', '--check', '--ch'):
                with self.subTest(mode=mode, option=option), self.assertRaises(ValueError):
                    helper.parse_options([mode, option], {})
        result = helper.parse_options(['menu', '--prompt=--check-config'], {})
        self.assertIn('--prompt=--check-config', result.argv)

    def test_decorated_and_duplicate_rows_keep_every_raw_choice(self):
        helper = protocol()
        raw = [b'Show Status', '⮞ Show Status'.encode(), b'Show Status', b'Cancel']
        display, mapping = helper.managed_rows(raw, SimpleNamespace(root_menu=False, prompt='System'))
        rows = display.split(b'\n')[:-1]
        self.assertEqual([row.split(b'\0')[0] for row in rows],
                         [b'Show Status', b'Show Status [2:1]', b'Show Status [3:1]', b'Back'])
        self.assertEqual(list(mapping.values()), raw)
        self.assertTrue(all(b'\0icon\x1f' in row for row in rows))

    def test_appended_back_is_unique_and_recovers_an_empty_raw_choice(self):
        helper = protocol()
        display, mapping = helper.managed_rows(['★ Back'.encode()],
                                               SimpleNamespace(root_menu=False, prompt='Menu'))
        self.assertEqual(list(mapping), [b'Back', b'Back [2:1]'])
        self.assertEqual(mapping[b'Back [2:1]'], b'')
        self.assertEqual(len(display.splitlines()), 2)
        # The production invoke path turns this empty raw mapping into public
        # status 1 rather than a successful empty selection.
        self.assertEqual(helper.back_choice('Back [2:1]'), False)

    def test_native_back_close_and_failures_have_distinct_results(self):
        helper = protocol()
        for native, expected in ((0, 0), (1, 3), (2, 3), (10, 1), (130, 3), (-2, 3), (143, 143)):
            self.assertEqual(helper.picker_status(native, b''), expected)
        self.assertEqual(helper.picker_status(1, b'warn: optional warning\n'), 3)
        self.assertEqual(helper.picker_status(1, b'err: backend failure\n'), 2)
        self.assertEqual(helper.picker_status(0, b'unclassified diagnostic\n'), 2)

    def test_managed_protocol_and_aggregate_limits_reject_before_launch(self):
        helper = protocol()
        for data in (b'x\0icon\x1ffolder\n', b'x\x1f\n', b'x\r\n', b'x' * 4097,
                     b'x\n' * 1025, (b'x' * 4096 + b'\n') * 256):
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                helper.input_rows(data, managed=True, nul_delimited=False)
        native = b'Alpha\0icon\x1ffolder\n'
        self.assertEqual(helper.input_rows(native, managed=False, nul_delimited=False), [native[:-1]])
        self.assertEqual(helper.input_rows(b'One\0Two\0', managed=False, nul_delimited=True), [b'One', b'Two'])
        self.assertEqual(len(helper.input_rows(b'x\n' * 4097, managed=False,
                                               nul_delimited=False)), 4097)
        with self.assertRaises(ValueError):
            helper.input_rows(b'x\n' * 4098, managed=False, nul_delimited=False)
        with self.assertRaises(ValueError):
            helper.input_rows(b'x\0' * 1025, managed=False, nul_delimited=True)

    def test_multiple_native_results_are_never_truncated_into_a_selection(self):
        helper = protocol()
        for data, nul in ((b'One\nTwo\n', False), (b'One\0Two\0', True), (b'One\r\n', False)):
            with self.subTest(data=data), self.assertRaises(ValueError):
                helper.selected_row(data, nul_delimited=nul)
        self.assertEqual(helper.selected_row(b'One\n', nul_delimited=False), b'One')
        self.assertEqual(helper.selected_row(b'One\0', nul_delimited=True), b'One')

    def test_managed_selection_accepts_one_nul_us_icon_metadata_record(self):
        helper = protocol()
        self.assertEqual(
            helper.selected_row(b'Show Status\0icon\x1fsystem-search\n',
                                nul_delimited=False, managed=True),
            b'Show Status')
        with self.assertRaises(ValueError):
            helper.selected_row(b'Show Status\0icon-without-us\n',
                                nul_delimited=False, managed=True)

    def test_cleanup_escalates_with_a_separate_bounded_wait(self):
        helper = selected_functions(FUZZEL, {'stop_process'}, {'subprocess': subprocess, 'Error': ValueError})
        process = mock.Mock()
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired('fixture', 2), 0]
        helper.stop_process(process)
        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()
        self.assertEqual(process.wait.call_args_list, [mock.call(timeout=2), mock.call(timeout=2)])
        process.wait.side_effect = [subprocess.TimeoutExpired('fixture', 2),
                                    subprocess.TimeoutExpired('fixture', 2)]
        with self.assertRaisesRegex(ValueError, 'outcome-unknown'):
            helper.stop_process(process)

    def test_pid_cleanup_skips_an_identity_replacement(self):
        tree = ast.parse(FUZZEL.read_bytes(), filename=str(FUZZEL))
        node = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'PidFile')
        namespace = {'Path': Path, 'os': mock.Mock(), 'stat': mock.Mock(), 'Error': ValueError}
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(FUZZEL), 'exec'), namespace)
        pidfile = namespace['PidFile'].__new__(namespace['PidFile'])
        pidfile.path = mock.Mock()
        pidfile.identity = (1, 2)
        pidfile.stopped = False
        pidfile.path.lstat.return_value = SimpleNamespace(st_dev=1, st_ino=2)
        pidfile.remove()
        pidfile.path.unlink.assert_not_called()
        pidfile.stopped = True
        pidfile.path.lstat.return_value = SimpleNamespace(st_dev=1, st_ino=3)
        pidfile.remove()
        pidfile.path.unlink.assert_not_called()
        pidfile.path.lstat.return_value = SimpleNamespace(st_dev=1, st_ino=2)
        pidfile.remove()
        pidfile.path.unlink.assert_called_once_with()


class WifiSuppressionFixtures(unittest.TestCase):
    def helper(self, *, autoconnect='yes', marker=False, active=True):
        events = []
        state = mock.Mock()
        state.parent.mkdir.side_effect = lambda **_: events.append('mkdir')
        def read(_):
            if not marker:
                raise FileNotFoundError
            return 'yes\n'
        namespace = {
            'read_owned': read, 'ETHERNET_SUPPRESSION_STATE': state,
            'connection_autoconnect': lambda: autoconnect,
            'connection_active': lambda: active,
            'PROFILE_UUID': 'fixture-uuid',
            'publish': mock.Mock(side_effect=lambda *_: events.append('publish-marker')),
            'run': mock.Mock(side_effect=lambda argv, **_: events.append(argv[4]) or 0),
        }
        helper = selected_functions(WIFI, {'suppress_wifi_for_ethernet'}, namespace)
        return helper, events

    def test_marker_is_retained_before_disabling_reconnect(self):
        helper, events = self.helper()
        helper.suppress_wifi_for_ethernet()
        self.assertEqual(events, ['mkdir', 'publish-marker', 'modify', 'down'])

    def test_marker_write_failure_never_changes_nm(self):
        helper, _ = self.helper()
        helper.publish.side_effect = OSError('fixture write failure')
        with self.assertRaises(OSError):
            helper.suppress_wifi_for_ethernet()
        helper.run.assert_not_called()

    def test_periodic_reconciliation_retries_disconnect_and_preserves_manual_wifi(self):
        helper, events = self.helper(autoconnect='no', marker=True)
        helper.suppress_wifi_for_ethernet()
        self.assertEqual(events, ['down'])
        manual, events = self.helper(autoconnect='no', marker=False)
        manual.suppress_wifi_for_ethernet()
        self.assertEqual(events, [])

    def test_networkmanager_mac_case_is_canonical_but_identity_stays_strict(self):
        helper = selected_functions(WIFI, {'normalize_mac'}, {'re': re, 'ConfigurationError': ValueError})
        self.assertEqual(helper.normalize_mac('0C:9A:3C:B1:CD:DA'), '0c:9a:3c:b1:cd:da')
        for value in (None, '', '0c:9a:3c:b1:cd', '0c:9a:3c:b1:cd:zz'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                helper.normalize_mac(value)


class WayscriberDispatchFixtures(unittest.TestCase):
    """Mock every helper; never contact a real user manager or native daemon."""

    def helper(self, *, active=True, start=0, ready=True, toggle=0):
        namespace = {
            'Path': Path, 'RUNTIME_BASE': Path('/run/user'),
            'os': SimpleNamespace(environ={
                'LABWC_SESSION_OWNER': 'desktop', 'XDG_SESSION_TYPE': 'wayland',
                'XDG_RUNTIME_DIR': '/run/user/1001', 'WAYLAND_DISPLAY': 'wayland-fixture',
            }, getuid=lambda: 1001, geteuid=lambda: 1001, access=mock.Mock(return_value=True), X_OK=1),
            'WAYLAND_NAME': re.compile(r'^[A-Za-z0-9_.-]+$'),
            'runtime_identity': mock.Mock(return_value=True),
            'socket_identity': mock.Mock(return_value=True),
            'SYSTEMCTL': '/usr/bin/systemctl', 'SERVICE': 'wayscriber.service',
            'WAYSCRIBER': '/usr/bin/wayscriber', 'START_TIMEOUT': 5.0, 'REQUEST_TIMEOUT': 8.0,
            'run_bounded': mock.Mock(side_effect=[0, toggle] if active else
                                     [3, start, 0 if ready else 3, toggle]),
            'notify': mock.Mock(), 'fail': mock.Mock(return_value=1), 'sys': SimpleNamespace(stderr=None),
        }
        return selected_functions(WAYSCRIBER, {'main', 'service_active'}, namespace)

    def test_real_directory_link_counts_are_accepted_without_weakening_identity(self):
        helper = selected_functions(WAYSCRIBER, {'runtime_identity'}, {
            'Path': Path, 'RUNTIME_BASE': Path('/run/user'), 'stat': stat,
        })
        runtime = Path('/run/user/1001')
        for links in (2, 8, 32):
            metadata = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=1001, st_nlink=links)
            with self.subTest(links=links), mock.patch.object(Path, 'is_symlink', return_value=False), \
                    mock.patch.object(Path, 'stat', return_value=metadata):
                self.assertTrue(helper.runtime_identity(1001, runtime))
        for mode, owner in ((stat.S_IFDIR | 0o755, 1001), (stat.S_IFDIR | 0o700, 0),
                            (stat.S_IFREG | 0o700, 1001), (stat.S_IFLNK | 0o700, 1001)):
            metadata = SimpleNamespace(st_mode=mode, st_uid=owner, st_nlink=1)
            with self.subTest(mode=mode, owner=owner), mock.patch.object(Path, 'is_symlink', return_value=False), \
                    mock.patch.object(Path, 'stat', return_value=metadata):
                self.assertFalse(helper.runtime_identity(1001, runtime))
        with mock.patch.object(Path, 'is_symlink', return_value=True), mock.patch.object(Path, 'stat') as metadata:
            self.assertFalse(helper.runtime_identity(1001, runtime))
            metadata.assert_not_called()
        with mock.patch.object(Path, 'is_symlink') as symlink:
            self.assertFalse(helper.runtime_identity(1001, Path('/run/user/1002')))
            symlink.assert_not_called()

    def test_socket_aliases_and_wrong_ownership_remain_rejected(self):
        helper = selected_functions(WAYSCRIBER, {'socket_identity'}, {'Path': Path, 'stat': stat})
        path = mock.Mock()
        for mode, owner, links, accepted in (
                (stat.S_IFSOCK | 0o755, 1001, 1, True),
                (stat.S_IFSOCK | 0o600, 0, 1, False),
                (stat.S_IFSOCK | 0o600, 1001, 2, False),
                (stat.S_IFLNK | 0o777, 1001, 1, False)):
            path.lstat.return_value = SimpleNamespace(st_mode=mode, st_uid=owner, st_nlink=links)
            self.assertEqual(helper.socket_identity(path, 1001), accepted)

    def test_start_and_service_state_failures_never_dispatch(self):
        for values in ({'start': 1}, {'ready': False}):
            with self.subTest(values=values):
                helper = self.helper(active=False, **values)
                self.assertEqual(helper.main([]), 1)
                expected = [
                    mock.call(['/usr/bin/systemctl', '--user', '--quiet', 'is-active', 'wayscriber.service'], 5.0),
                    mock.call(['/usr/bin/systemctl', '--user', 'start', 'wayscriber.service'], 5.0)]
                if values.get('start', 0) == 0:
                    expected.append(mock.call(
                        ['/usr/bin/systemctl', '--user', '--quiet', 'is-active',
                         'wayscriber.service'], 5.0))
                self.assertEqual(helper.run_bounded.call_args_list, expected)

    def test_reply_failure_or_timeout_never_retries_a_toggle(self):
        for status in (1, 124, 137):
            with self.subTest(status=status):
                helper = self.helper(toggle=status)
                with mock.patch('builtins.print') as diagnostic:
                    self.assertEqual(helper.main([]), 75)
                self.assertIn('outcome-unknown', diagnostic.call_args.args[0])
                self.assertEqual(helper.run_bounded.call_args_list, [
                    mock.call(['/usr/bin/systemctl', '--user', '--quiet', 'is-active',
                               'wayscriber.service'], 5.0),
                    mock.call(['/usr/bin/wayscriber', '--daemon-toggle'], 8.0),
                ])
                helper.notify.assert_not_called()

    def test_cold_start_checks_active_state_before_the_single_toggle(self):
        helper = self.helper(active=False)
        self.assertEqual(helper.main([]), 0)
        self.assertEqual(helper.run_bounded.call_args_list, [
            mock.call(['/usr/bin/systemctl', '--user', '--quiet', 'is-active', 'wayscriber.service'], 5.0),
            mock.call(['/usr/bin/systemctl', '--user', 'start', 'wayscriber.service'], 5.0),
            mock.call(['/usr/bin/systemctl', '--user', '--quiet', 'is-active', 'wayscriber.service'], 5.0),
            mock.call(['/usr/bin/wayscriber', '--daemon-toggle'], 8.0),
        ])

    def test_timeout_keeps_group_identity_until_kill_and_reserves_reap_budget(self):
        child = mock.Mock(pid=1234)
        operating = SimpleNamespace(P_PID=1, WEXITED=4, WNOHANG=1, WNOWAIT=8,
                                    waitid=mock.Mock(return_value=None), killpg=mock.Mock())
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=[0.0, 1.5, 1.5]), sleep=mock.Mock())
        helper = selected_functions(WAYSCRIBER, {'terminate_process'}, {
            'os': operating, 'signal': signal, 'subprocess': subprocess,
            'time': clock, 'CLEANUP_TIMEOUT': 2.0,
        })
        helper.terminate_process(child)
        self.assertEqual(operating.killpg.call_args_list,
                         [mock.call(1234, signal.SIGTERM), mock.call(1234, signal.SIGKILL)])
        child.poll.assert_not_called()
        child.wait.assert_called_once_with(timeout=0.5)
        self.assertEqual(operating.waitid.call_args.args, (1, 1234, 13))
        operating.waitid.side_effect = ChildProcessError()
        operating.killpg.reset_mock()
        with self.assertRaisesRegex(OSError, 'outcome unknown'):
            clock.monotonic.side_effect = None
            clock.monotonic.return_value = 0.0
            helper.terminate_process(child)
        operating.killpg.assert_not_called()

    def test_success_uses_finite_phase_and_cleanup_budgets(self):
        helper = self.helper()
        self.assertEqual(helper.main([]), 0)
        self.assertEqual(helper.run_bounded.call_args_list, [
            mock.call(['/usr/bin/systemctl', '--user', '--quiet', 'is-active',
                       'wayscriber.service'], 5.0),
            mock.call(['/usr/bin/wayscriber', '--daemon-toggle'], 8.0),
        ])
        helper.notify.assert_called_once_with()
        process = mock.Mock(returncode=0)
        process.wait.side_effect = subprocess.TimeoutExpired('fixture', 8)
        runner = selected_functions(WAYSCRIBER, {'run_bounded'}, {
            'subprocess': subprocess, 'terminate_process': mock.Mock(),
        })
        with mock.patch.object(subprocess, 'Popen', return_value=process) as spawn:
            self.assertEqual(runner.run_bounded(['/usr/bin/wayscriber', '--daemon-toggle'], 8.0), 124)
        spawn.assert_called_once_with(['/usr/bin/wayscriber', '--daemon-toggle'],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        runner.terminate_process.assert_called_once_with(process)
        process.wait.assert_called_once_with(timeout=8.0)


class WifiLockFixtures(unittest.TestCase):
    """Mock locking and monotonic time; never open the production lock."""

    def helper(self, results, instants):
        locks = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=mock.Mock(side_effect=results))
        clock = SimpleNamespace(monotonic=mock.Mock(side_effect=instants), sleep=mock.Mock())
        return selected_functions(WIFI, {'acquire_lock'}, {
            'fcntl': locks, 'time': clock, 'LOCK_WAIT_TIMEOUT': 45.0,
        })

    def test_boot_waits_for_the_current_writer_then_acquires_the_same_lock(self):
        helper = self.helper([BlockingIOError(), BlockingIOError(), None], [0.0, 0.0, 0.1])
        lock = object()
        helper.acquire_lock(lock, wait=True)
        self.assertEqual(helper.fcntl.flock.call_args_list, [mock.call(lock, 6)] * 3)
        self.assertEqual(helper.time.sleep.call_args_list, [mock.call(0.1)] * 2)

    def test_busy_boot_is_bounded_and_link_hooks_never_wait(self):
        helper = self.helper([BlockingIOError(), BlockingIOError()], [0.0, 44.95, 45.0])
        with self.assertRaises(BlockingIOError):
            helper.acquire_lock(object(), wait=True)
        self.assertAlmostEqual(helper.time.sleep.call_args.args[0], 0.05)
        helper = self.helper([BlockingIOError()], [0.0, 0.0])
        with self.assertRaises(BlockingIOError):
            helper.acquire_lock(object(), wait=False)
        helper.time.sleep.assert_not_called()

    def test_permission_failure_is_not_retried_as_contention(self):
        helper = self.helper([PermissionError()], [0.0])
        with self.assertRaises(PermissionError):
            helper.acquire_lock(object(), wait=True)
        helper.time.sleep.assert_not_called()
        helper.fcntl.flock.assert_called_once()

    def entrypoint(self, arguments, *, busy=False):
        lock = mock.Mock()
        lock.fileno.return_value = 42
        stream = mock.MagicMock()
        stream.__enter__.return_value = lock
        operating = SimpleNamespace(
            geteuid=lambda: 0, umask=mock.Mock(), open=mock.Mock(return_value=42),
            fdopen=mock.Mock(return_value=stream),
            fstat=mock.Mock(return_value=SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1)),
            O_RDWR=1, O_CREAT=2, O_NOFOLLOW=4, O_CLOEXEC=8,
        )
        return selected_functions(WIFI, {'main'}, {
            'os': operating, 'stat': stat, 're': re,
            'sys': SimpleNamespace(argv=['fixture', *arguments], stdin=SimpleNamespace(isatty=lambda: True)),
            'ConfigurationError': ValueError,
            'acquire_lock': mock.Mock(side_effect=BlockingIOError() if busy else None),
            'firstboot': mock.Mock(), 'dispatcher_event': mock.Mock(), 'carrier_event': mock.Mock(),
        }), stream

    def test_only_firstboot_waits_and_success_reaches_reconciliation_under_the_lock(self):
        helper, stream = self.entrypoint(['--firstboot'])
        helper.main()
        helper.acquire_lock.assert_called_once_with(stream.__enter__.return_value, wait=True)
        helper.firstboot.assert_called_once_with()
        stream.__exit__.assert_called_once()
        for arguments in (['--dispatcher', 'eth0', 'up'], ['--carrier', 'eth0'], ['--nmtui']):
            helper, stream = self.entrypoint(arguments, busy=True)
            if arguments[0] == '--nmtui':
                with self.assertRaisesRegex(ValueError, 'already in progress'):
                    helper.main()
            else:
                helper.main()
            helper.acquire_lock.assert_called_once_with(stream.__enter__.return_value, wait=False)
            helper.firstboot.assert_not_called()
            helper.dispatcher_event.assert_not_called()
            helper.carrier_event.assert_not_called()
            stream.__exit__.assert_called_once()

    def test_boot_lock_deadline_is_reported_as_contention_and_never_mutates(self):
        helper, stream = self.entrypoint(['--firstboot'], busy=True)
        with self.assertRaisesRegex(ValueError, 'lock remained busy for 45 seconds'):
            helper.main()
        helper.firstboot.assert_not_called()
        stream.__exit__.assert_called_once()


if __name__ == '__main__':
    unittest.main()
