"""Real local IPC/children for optional helpers, activation and final outcomes."""
from __future__ import annotations

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import io
import importlib.util
import shutil
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from payload_fixture import python_library
ROOT = Path(__file__).resolve().parents[3]
TARGET = Path(__file__).resolve().parents[1]/'hooks/target'
sys.path.insert(0,str(python_library(TARGET/'usr/local/lib/python3/dist-packages', historical_managed_apps=True)))
from labwc_managed_app import compat_instance as instance, compat_protocol as protocol
from labwc_managed_app import wayland_compat, cli

@unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                     'native toolchain required in the isolated guest')
class RuntimeLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fixture_render import rendered_path_text
        native = TARGET.parent.parent / 'scripts/native'
        spec = importlib.util.spec_from_file_location('runtime_owner_compiler', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        scratch = tempfile.TemporaryDirectory(prefix='native-read-bounds-')
        cls.addClassCleanup(scratch.cleanup)
        cls.root = Path(scratch.name)
        modules = {
            'core/process.nim': 'native_process.nim',
            'application/private_display.nim': 'native_private_display.nim',
            'core/sandbox_process.nim': 'native_sandbox_process.nim',
            'core/child_process.nim': 'native_child_process.nim',
            'core/deadlines.nim': 'native_deadlines.nim',
        }
        for source, target in modules.items():
            (cls.root / target).write_text(rendered_path_text((native / source).read_text()), encoding='utf-8')
        cls.env = compiler.environment(cls.root)
        (cls.root / 'source.nim').write_text(
            'import std/[os,strutils]\n'
            'import native_sandbox_process\n'
            'let args=commandLineParams()\n'
            'if args.len!=2 or args[0]!="read-bounds":quit(1)\n'
            'let fd=cint(parseInt(args[1]))\n'
            'var scratch:array[2,char]\n'
            'var payload="prefix:"\n'
            'doAssert readInto(fd,scratch)==2\n'
            'doAssert scratch==[\'a\',\'b\']\n'
            'doAssert appendChunk(fd,payload,4)==4\n'
            'doAssert payload=="prefix:cdef"\n'
            'doAssert appendChunk(fd,payload,1)==0\n'
            'doAssert payload=="prefix:cdef"\n'
            'var rejected=false\n'
            'try:discard appendChunk(-1,payload,1)\n'
            'except IOError:rejected=true\n'
            'doAssert rejected and payload=="prefix:cdef"\n'
            'rejected=false\n'
            'try:discard appendChunk(fd,payload,65537)\n'
            'except ValueError:rejected=true\n'
            'doAssert rejected and payload=="prefix:cdef"\n'
            'quit(0)\n', encoding='utf-8')
        cls.probe = compiler.build(cls.root, 'private-xwayland')

    def probe_process(self, mode, channels, *args):
        return subprocess.Popen([str(self.probe), mode, *(str(s.fileno()) for s in channels), *args],
            pass_fds=tuple(s.fileno() for s in channels), cwd=self.root, env=self.env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def test_owned_read_buffers_preserve_prefix_and_eof(self):
        front, back = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with front, back:
            front.sendall(b'abcdef')
            front.shutdown(socket.SHUT_WR)
            process = self.probe_process('read-bounds', [back])
            try:
                output, error = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, error)
                self.assertFalse(output)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=2)



RUNTIME_CLIENT='''import json,socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);s.connect(sys.argv[1])
s.recv(16384);s.send(json.dumps({'type':'runtime','run_id':'a'*32}).encode());s.recv(16384)
s.send(b'{"type":"running"}')
while True:
 data=s.recv(16384)
 if not data:break
 packet=json.loads(data)
 if packet['type']=='activate':
  print(json.dumps(packet['args']),flush=True)
  s.send(json.dumps({'type':'activation','id':packet['id'],'accepted':True}).encode())
'''


class InstanceIPCTests(unittest.TestCase):
    def test_native_helper_command_requires_exact_role_and_identity(self):
        for role, compositor in ((b'--supervise-runtime', False), (b'--supervise-cage', True)):
            command = [instance.CAGE_OWNER.encode(), role, b'discord', b'intel', b'--',
                       b'/opt/discord/Discord', b'']
            self.assertTrue(instance.helper_command_valid(command, 'discord', 'intel', compositor=compositor))
            for index in range(5):
                altered = list(command)
                altered[index] = b'/usr/bin/python3'
                self.assertFalse(instance.helper_command_valid(altered, 'discord', 'intel', compositor=compositor))
            self.assertFalse(instance.helper_command_valid(command, 'zoom', 'intel', compositor=compositor))

    def test_real_lifetime_lock_and_approved_uri_reuse_one_instance(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            directory=Path(td); directory.chmod(0o700)
            unit='labwc-compat-discord-'+'a'*32+'.service'
            status=mock.Mock(returncode=0,stdout=f'MainPID={os.getpid()}\nInvocationID={"b"*32}\nActiveState=active\n'.encode())
            with mock.patch.dict(os.environ,{'INVOCATION_ID':'b'*32}), \
                 mock.patch.object(instance,'instance_directory',return_value=directory), \
                 mock.patch.object(instance,'process_unit',return_value=unit), \
                 mock.patch.object(instance,'read_helper_command',return_value=[
                     instance.CAGE_OWNER.encode(), b'--supervise-runtime', b'discord', b'intel', b'--']), \
                 mock.patch.object(instance,'protect_supervisor'), \
                 mock.patch.object(instance,'require_root_owned_executable',return_value='/usr/bin/systemctl'), \
                 mock.patch.object(instance,'current_user_runtime_dir',return_value='/run/user/1000'), \
                 mock.patch.object(instance.subprocess,'run',return_value=status):
                with instance.CompatibilityInstance('discord','intel') as coordinator:
                    process=subprocess.Popen([sys.executable,'-B','-c',RUNTIME_CLIENT,str(directory/'instance.sock'),instance.RUNTIME_HELPER],
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
                    try:
                        deadline=time.monotonic()+3
                        while not coordinator.running and time.monotonic()<deadline:
                            coordinator.service(); time.sleep(.005)
                        self.assertTrue(coordinator.running)
                        for args in ([],['discord://-/handoff?key=TEST_SECRET']):
                            results=[]
                            def activate():
                                try: results.append(instance.request_activation('discord','intel',args,deadline=time.monotonic()+2))
                                except Exception as exc: results.append(exc)
                            thread=threading.Thread(target=activate); thread.start()
                            deadline=time.monotonic()+3
                            while thread.is_alive() and time.monotonic()<deadline:
                                coordinator.service(); time.sleep(.005)
                            thread.join(.1); self.assertFalse(thread.is_alive())
                            self.assertEqual(results,[True])
                        self.assertEqual(json.loads(process.stdout.readline()),['discord://-/handoff?key=TEST_SECRET'])
                        self.assertIsNone(process.poll())
                        # A second service owner cannot acquire the lifetime lock.
                        with self.assertRaises(BlockingIOError):
                            with instance.CompatibilityInstance('discord','intel'): pass
                    finally:
                        protocol.stop_processes([process],time.monotonic()+.5,groups=True)
                        process.stdout.close(); process.stderr.close()
                self.assertFalse((directory/'instance.sock').exists())
                self.assertFalse(instance.request_activation('discord','intel',[],deadline=time.monotonic()+1))

    def test_replaced_lifetime_lock_or_endpoint_is_rejected_and_not_unlinked(self):
        for replace in ('instance.lock','instance.sock'):
            with tempfile.TemporaryDirectory(dir=ROOT) as td:
                directory=Path(td); directory.chmod(0o700)
                unit='labwc-compat-zoom-'+'a'*32+'.service'
                with mock.patch.dict(os.environ,{'INVOCATION_ID':'b'*32}), \
                     mock.patch.object(instance,'instance_directory',return_value=directory), \
                     mock.patch.object(instance,'process_unit',return_value=unit), \
                     mock.patch.object(instance,'protect_supervisor'):
                    with instance.CompatibilityInstance('zoom','intel') as coordinator:
                        path=directory/replace; path.unlink(); path.write_text('replacement'); path.chmod(0o600)
                        with self.assertRaises(protocol.ProtocolError): coordinator.service()
                    self.assertEqual(path.read_text(),'replacement')

    def test_owner_refuses_to_unlink_live_endpoint_without_lifetime_lock(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            directory = Path(td)
            directory.chmod(0o700)
            endpoint = directory/'instance.sock'
            unit = 'labwc-compat-zoom-'+'a'*32+'.service'
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
                server.bind(str(endpoint)); endpoint.chmod(0o600); server.listen(1)
                before = endpoint.stat()
                with mock.patch.dict(os.environ, {'INVOCATION_ID':'b'*32}), \
                     mock.patch.object(instance, 'instance_directory', return_value=directory), \
                     mock.patch.object(instance, 'process_unit', return_value=unit), \
                     mock.patch.object(instance, 'protect_supervisor'):
                    with self.assertRaises(protocol.ProtocolError):
                        with instance.CompatibilityInstance('zoom','intel'):
                            self.fail('unexpected ownership')
                self.assertEqual(endpoint.stat().st_ino, before.st_ino)

    def test_pending_request_is_retired_with_client_and_late_ack_is_ignored(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            directory = Path(td)
            directory.chmod(0o700)
            unit = 'labwc-compat-discord-'+'a'*32+'.service'
            with mock.patch.dict(os.environ, {'INVOCATION_ID':'b'*32}), \
                 mock.patch.object(instance, 'instance_directory', return_value=directory), \
                 mock.patch.object(instance, 'process_unit', return_value=unit), \
                 mock.patch.object(instance, 'protect_supervisor'):
                with instance.CompatibilityInstance('discord','intel') as coordinator:
                    runtime, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                    coordinator.runtime = runtime
                    coordinator.running = True
                    runtime.setblocking(False)
                    peer.settimeout(1)
                    try:
                        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                            client.settimeout(1)
                            client.connect(str(directory/'instance.sock'))
                            coordinator.service()
                            self.assertEqual(protocol.receive_packet(client)['type'], 'instance')
                            request = {'type':'activate','args':['discord://-/invite/fixture']}
                            protocol.send_packet(client, request)
                            coordinator.service()
                            forwarded = protocol.receive_packet(peer)
                            self.assertEqual(len(coordinator.requests), 1)
                            protocol.send_packet(client, request)
                            coordinator.service()
                            self.assertFalse(coordinator.requests)
                            self.assertFalse(coordinator.clients)
                        protocol.send_packet(peer, {'type':'activation','id':forwarded['id'],'accepted':True})
                        coordinator.service()
                        self.assertIs(coordinator.runtime, runtime)
                        self.assertFalse(coordinator.requests)
                    finally:
                        peer.close()

    def test_live_endpoint_without_lifetime_owner_fails_closed(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            directory=Path(td); directory.chmod(0o700)
            server=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
            server.bind(str(directory/'instance.sock')); (directory/'instance.sock').chmod(0o600); server.listen(1)
            try:
                with mock.patch.object(instance,'instance_directory',return_value=directory):
                    with self.assertRaises(protocol.ProtocolError):
                        instance.request_activation('zoom','intel',[],deadline=time.monotonic()+1)
            finally: server.close()


class FinalOutcomeTests(unittest.TestCase):
    def exercise(self, shutdown, observed=None):
        obj=mock.Mock(run_id='a'*32,stop_signal=15,outcome=observed,running=True,cleanup_failed=False)
        obj.__enter__=mock.Mock(return_value=obj); obj.__exit__=mock.Mock(return_value=False)
        with mock.patch.object(instance,'CompatibilityInstance',return_value=obj), \
             mock.patch.object(cli,'resolved_executable',return_value='/usr/bin/true'), \
             mock.patch.object(cli,'validate_required_runtime_files'), \
             mock.patch.object(cli,'current_user_home',return_value='/home/user'), \
             mock.patch.object(cli,'ensure_managed_runtime_state'), \
             mock.patch.object(cli,'ensure_discord_managed_settings'), \
             mock.patch.object(cli,'current_user_runtime_dir',return_value='/run/user/1000'), \
             mock.patch.object(cli.os.path,'lexists',return_value=shutdown), \
             mock.patch.object(wayland_compat,'run_wayland_compat_sandbox',side_effect=InterruptedError), \
             mock.patch.object(cli,'emit') as emit:
            result=cli._run_compatibility('discord','intel',['discord://-/handoff?key=TEST_SECRET'])
        records=[call for call in emit.call_args_list if call.args[0]=='compat-outcome']
        self.assertEqual(len(records),1); self.assertNotIn('TEST_SECRET',repr(records))
        return result, records[0].kwargs

    def test_term_and_session_stop_have_separate_signal_outcomes(self):
        for shutdown,primary in ((False,'user-stopped'),(True,'shutdown-stopped')):
            result,record=self.exercise(shutdown)
            self.assertEqual(result,143); self.assertEqual(record['signal'],15); self.assertEqual(record['primary'],primary)

    def test_stop_during_cleanup_preserves_first_causal_application_failure(self):
        result,record=self.exercise(True,protocol.Outcome('application-failed',139,11))
        self.assertEqual(result,139); self.assertEqual(record['primary'],'application-failed'); self.assertEqual(record['signal'],11)


if __name__=='__main__': unittest.main()
