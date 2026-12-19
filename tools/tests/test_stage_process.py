"""Mock-only regression coverage for shared validation-stage ownership."""
import itertools
from pathlib import Path
import signal
import sys
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from isolation import require_test_isolation
require_test_isolation()

import stage_process


class StageProcessContract(unittest.TestCase):
    def setUp(self):
        self.handlers = dict.fromkeys((signal.SIGHUP, signal.SIGINT, signal.SIGTERM),
                                      signal.SIG_DFL)
        self.child = Mock(pid=1234)
        self.child.wait.return_value = 0

    def install(self, number, handler):
        previous = self.handlers[number]
        self.handlers[number] = handler
        return previous

    def run_fixture(self):
        return stage_process.run_stage(['/fixture/child'], cwd='/fixture',
                                       env={'PATH': '/fixture'}, timeout=10)

    def test_interrupt_during_spawn_is_owned_and_reaped(self):
        def spawn(*args, **kwargs):
            self.assertTrue(kwargs['start_new_session'])
            self.assertTrue(kwargs['close_fds'])
            self.assertTrue(all(callable(handler) for handler in self.handlers.values()))
            self.handlers[signal.SIGINT](signal.SIGINT, None)
            return self.child

        with patch.object(stage_process.signal, 'getsignal', return_value=signal.SIG_DFL), \
                patch.object(stage_process.signal, 'signal', side_effect=self.install), \
                patch.object(stage_process.subprocess, 'Popen', side_effect=spawn), \
                patch.object(stage_process.os, 'waitid', return_value=None), \
                patch.object(stage_process.os, 'killpg') as kill, \
                patch.object(stage_process.time, 'monotonic', side_effect=itertools.count()), \
                patch.object(stage_process.time, 'sleep'):
            result = self.run_fixture()
        self.assertEqual(result, stage_process.StageResult(128 + signal.SIGINT, False, signal.SIGINT))
        self.assertEqual(kill.call_args_list, [call(1234, signal.SIGTERM), call(1234, signal.SIGKILL)])
        self.child.wait.assert_called_once_with(timeout=2)
        self.assertTrue(all(handler == signal.SIG_DFL for handler in self.handlers.values()))

    def test_cancel_before_dispatch_does_not_spawn(self):
        def install(number, handler):
            previous = self.install(number, handler)
            if number == signal.SIGTERM and callable(handler):
                handler(number, None)
            return previous

        with patch.object(stage_process.signal, 'getsignal', return_value=signal.SIG_DFL), \
                patch.object(stage_process.signal, 'signal', side_effect=install), \
                patch.object(stage_process.subprocess, 'Popen') as spawn:
            result = self.run_fixture()
        self.assertEqual(result.cancelled, signal.SIGTERM)
        self.assertEqual(result.returncode, 128 + signal.SIGTERM)
        spawn.assert_not_called()
        self.assertTrue(all(handler == signal.SIG_DFL for handler in self.handlers.values()))

    def test_nonexclusive_wait_owner_rejected_before_spawn(self):
        with patch.object(stage_process.signal, 'getsignal', return_value=signal.SIG_IGN), \
                patch.object(stage_process.subprocess, 'Popen') as spawn:
            with self.assertRaisesRegex(ValueError, 'wait ownership'):
                self.run_fixture()
        spawn.assert_not_called()

    def test_failed_group_signal_preserves_unknown_outcome(self):
        with patch.object(stage_process.signal, 'getsignal', return_value=signal.SIG_DFL), \
                patch.object(stage_process.signal, 'signal', side_effect=self.install), \
                patch.object(stage_process.subprocess, 'Popen', return_value=self.child), \
                patch.object(stage_process.os, 'waitid', return_value=object()), \
                patch.object(stage_process.os, 'killpg', side_effect=PermissionError('fixture')) as kill:
            with self.assertRaisesRegex(stage_process.CleanupUnknown, 'group signal failed'):
                self.run_fixture()
        kill.assert_called_once_with(1234, signal.SIGTERM)
        self.child.wait.assert_not_called()
        self.assertTrue(all(handler == signal.SIG_DFL for handler in self.handlers.values()))

    def test_lost_wait_identity_never_signals_a_group(self):
        with patch.object(stage_process.signal, 'getsignal', return_value=signal.SIG_DFL), \
                patch.object(stage_process.signal, 'signal', side_effect=self.install), \
                patch.object(stage_process.subprocess, 'Popen', return_value=self.child), \
                patch.object(stage_process.os, 'waitid', side_effect=ChildProcessError('fixture')), \
                patch.object(stage_process.os, 'killpg') as kill:
            with self.assertRaisesRegex(stage_process.CleanupUnknown, 'identity was lost'):
                self.run_fixture()
        kill.assert_not_called()
        self.child.wait.assert_not_called()
        self.assertTrue(all(handler == signal.SIG_DFL for handler in self.handlers.values()))


if __name__ == '__main__':
    unittest.main()
