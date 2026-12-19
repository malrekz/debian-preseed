"""Private-display policy and real inert-child lifecycle regressions."""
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
import selectors
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from payload_fixture import minimal_bwrap_root, python_library, read_text

SEED = Path(__file__).resolve().parents[1]
TARGET = SEED / 'hooks/target'
LIB = python_library(TARGET / 'usr/local/lib/python3/dist-packages', historical_managed_apps=True)
sys.path.insert(0, str(LIB))
from labwc_managed_app import compat_protocol as protocol
from labwc_managed_app import compat_instance as instance
from labwc_managed_app import compat_gpu as gpu
from labwc_managed_app import compat_portal as portal
from labwc_managed_app import wayland_compat
from labwc_managed_app import commands, profiles, recovery, session, network_namespace, dbus_proxy, sandbox


def child(code, **kwargs):
    return subprocess.Popen([sys.executable, '-B', '-c',
        'import resource; resource.setrlimit(resource.RLIMIT_CORE,(0,0));' + code], **kwargs)


class OutcomeAndPipeTests(unittest.TestCase):
    def test_legacy_cage_cli_route_is_closed(self):
        native = SEED / 'scripts/native'
        self.assertFalse((native / 'entrypoints/compat_cage_owner.nim').exists())
        for owner in ('cage_owner', 'clipboard_owner', 'runtime_owner'):
            self.assertFalse((native / 'compatibility' / (owner + '.nim')).exists())
        self.assertTrue((native / 'entrypoints/private_xwayland.nim').is_file())
        self.assertFalse((LIB/'labwc_managed_app/wayland_compat_runtime.py').exists())
        self.assertFalse((TARGET/'usr/local/libexec/desktop/labwc-zoom-discord-compat-runtime').exists())
        self.assertEqual(wayland_compat.CAGE_SUPERVISOR_MODE, '--supervise-cage')
        self.assertEqual(wayland_compat.CAGE_OWNER, '/usr/local/libexec/labwc-compat-cage-owner')

    def test_exit_7_is_application_failure(self):
        process = child('raise SystemExit(7)')
        self.assertEqual(protocol.Outcome.observed('discord', process.wait()), protocol.Outcome('application-failed', 7))

    def test_sigsegv_preserves_signal_and_nonzero_result(self):
        process = child('import os,signal; os.kill(os.getpid(),signal.SIGSEGV)')
        self.assertEqual(protocol.Outcome.observed('discord', process.wait()), protocol.Outcome('application-failed', 139, 11))

    def test_vendor_consumed_descendant_status_is_unknown(self):
        process = child('import subprocess,sys; subprocess.run([sys.executable,"-c","raise SystemExit(7)"]); raise SystemExit(0)')
        self.assertEqual(protocol.Outcome.observed('zoom', process.wait()), protocol.Outcome('outcome-unknown', 70))

    def test_normal_direct_child_is_success(self):
        process = child('raise SystemExit(0)')
        self.assertEqual(protocol.Outcome.observed('discord', process.wait()), protocol.Outcome('normal-exit', 0))

    def test_unknown_cannot_claim_success_and_cleanup_preserves_first_failure(self):
        with self.assertRaises(protocol.ProtocolError):
            protocol.Outcome('outcome-unknown', 0)
        failed = protocol.Outcome('application-failed', 139, 11).cleanup_failed()
        self.assertEqual((failed.primary, failed.result, failed.signal, failed.cleanup), ('application-failed', 139, 11, 'failed'))
        self.assertEqual(protocol.Outcome('normal-exit', 0).cleanup_failed().primary, 'cleanup-failed')

    def test_overall_cleanup_escalates_uncooperative_owned_child(self):
        process = child('import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); print("ready",flush=True); time.sleep(30)',
                        stdout=subprocess.PIPE, start_new_session=True)
        self.assertEqual(process.stdout.readline(), b'ready\n')
        start = time.monotonic()
        self.assertTrue(protocol.stop_processes([process], start + .7, groups=True))
        self.assertLess(time.monotonic() - start, .9)
        self.assertEqual(process.returncode, -signal.SIGKILL)
        process.stdout.close()

    def test_required_proxy_failure_is_detected_at_runtime(self):
        p = child('raise SystemExit(3)'); p.wait()
        operations = dbus_proxy.ProxyRuntime(fail=lambda s: (_ for _ in ()).throw(protocol.ProtocolError(s)),
            require_root_owned_executable=lambda *args: args[-1], managed_subprocess_environment=lambda: {}, validate_session_bus_address=lambda x: x)
        with self.assertRaises(protocol.ProtocolError):
            dbus_proxy.require_running_dbus_proxy(p, '/absent', runtime=operations)

    def test_required_helpers_preserve_directly_observed_signal(self):
        payload = child('import time; time.sleep(10)', start_new_session=True)
        helper = child('import os,signal; os.kill(os.getpid(),signal.SIGSEGV)')
        helper.wait()
        try:
            with self.assertRaises(protocol.RequiredComponentError) as failed:
                raise protocol.RequiredComponentError(helper.returncode)
            self.assertEqual((failed.exception.result, failed.exception.signal), (139, 11))
        finally:
            protocol.stop_processes([payload], time.monotonic() + .5, groups=True)

    def test_critical_helper_clean_exit_is_not_success(self):
        failure = protocol.RequiredComponentError(0)
        self.assertEqual((failure.result, failure.signal), (protocol.INFRASTRUCTURE_RESULT, 0))


class EnvironmentAndDisplayTests(unittest.TestCase):
    def test_discord_profile_has_one_trusted_x11_selector_in_every_mode(self):
        for mode in ('launch','intel','nvidia'):
            argv = commands.build_argv('discord', mode, [])
            self.assertEqual([a for a in argv if a.startswith('--ozone-platform=')], ['--ozone-platform=x11'])
            self.assertNotIn('--enable-wayland-ime', argv)
            self.assertNotIn('--no-sandbox', argv)

    def test_caller_backend_gpu_qt_and_sandbox_overrides_are_rejected(self):
        for app in ('discord','zoom'):
            for value in ('--ozone-platform=x11','--ozone-platform=wayland','-platform','--no-sandbox=false',
                          '-disable-gpu-sandbox','--use-gl=angle','--enable-features=Vulkan','--disable-gpu','--url=/bin/sh'):
                with self.subTest(app=app, value=value), self.assertRaises(SystemExit):
                    commands.build_argv(app, 'intel', [value])

    def test_unrelated_applications_keep_wayland_and_cannot_select_compatibility(self):
        self.assertIn('--ozone-platform=wayland', commands.build_argv('bitwarden','intel',[]))
        with self.assertRaises(SystemExit):
            commands.validate_managed_arguments('intel',['--ozone-platform=x11'], app_name='bitwarden')
        with self.assertRaises(protocol.ProtocolError):
            protocol.activation_arguments('bitwarden', [])

    def test_separate_outer_namespace_contains_local_x11_socket_only(self):
        text = read_text(TARGET / 'usr/local/lib/python3/dist-packages/labwc_managed_app/sandbox.py')
        self.assertIn('"--unshare-all"', text)
        self.assertIn('PRIVATE_X11_SOCKET_DIRECTORY', text)
        self.assertNotIn('"--bind", "/tmp/.X11-unix"', text)
        self.assertFalse(profiles.PERSISTENT_SANDBOX_CONFIG['discord']['share_net'])
        network_config = json.loads((TARGET / 'etc/app-veth.json.tmpl').read_text(encoding='utf-8').replace(
            '__INSTALLER_ACCOUNT_USERNAME__', 'desktop').replace('__INSTALLER_LABWC_QBITTORRENT_PORT__', '50309'))
        self.assertTrue(network_config['apps']['discord']['network'])

    def test_private_server_wrapper_preserves_arguments_and_has_no_fallback(self):
        native = SEED / 'scripts/native'
        source = (native/'entrypoints/private_xwayland.nim').read_text()
        self.assertIn('privateServer = "__INSTALLER_PATH_DIR_OPT__/xwayland/usr/bin/Xwayland"', source)
        self.assertIn('execExplicit(argv,environment)', source)
        self.assertNotIn('/usr/bin/Xwayland', source.replace('/xwayland/usr/bin/Xwayland',''))
        self.assertFalse((TARGET/'usr/local/libexec/desktop/labwc-private-xwayland').exists())
        policy = read_text(TARGET/'etc/apparmor.d/zoom-discord-compat')
        self.assertIn('/usr/local/libexec/labwc-private-xwayland mrix,', policy)
        self.assertIn('profile labwc-private-xwayland-direct-deny', policy)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in isolated guest')
    def test_private_server_native_argv_and_environment_contract(self):
        from fixture_render import rendered_path_text
        native = SEED / 'scripts/native'
        spec = importlib.util.spec_from_file_location('private_xwayland_compiler',
            native/'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory(prefix='private-xwayland-contract-') as name:
            root = Path(name)
            for source, target in [('entrypoints/private_xwayland.nim','source.nim'),
                                   ('core/process.nim','native_process.nim'),
                                   ('application/private_display.nim','native_private_display.nim'),
                                   ('core/sandbox_process.nim','native_sandbox_process.nim'),
                                   ('core/child_process.nim','native_child_process.nim'),
                                   ('core/deadlines.nim','native_deadlines.nim')]:
                (root/target).write_text(rendered_path_text((native/source).read_text()), encoding='utf-8')
            release = compiler.build(root, 'private-xwayland')
            compiler.executable_admission_smoke(release, root, 'private-xwayland')
            compiler.appearance_smoke(release, root, 'private-xwayland')


class ActivationAndPolicyTests(unittest.TestCase):
    def test_compositor_status_does_not_overwrite_an_observed_application_failure(self):
        coordinator = object.__new__(instance.CompatibilityInstance)
        coordinator.run_id='a'*32; coordinator.running=True; coordinator.cleanup_deadline=None; coordinator.cleanup_failed=False
        record={'type':'compositor-outcome','run_id':'a'*32,'result':139,'signal':11,'cleanup':'ok'}
        coordinator.outcome=protocol.Outcome('application-failed',7)
        coordinator._compositor_outcome(record)
        self.assertEqual(coordinator.outcome,protocol.Outcome('application-failed',7))
        coordinator.outcome=None
        coordinator._compositor_outcome(record)
        self.assertEqual(coordinator.outcome,protocol.Outcome('infrastructure-failed',139,11))
        coordinator.outcome=protocol.Outcome('normal-exit',0)
        record.update(result=0,signal=0,cleanup='failed')
        coordinator._compositor_outcome(record)
        self.assertEqual(coordinator.outcome.primary,'cleanup-failed')
    def test_approved_https_uri_is_data_and_secret_text_is_not_logged(self):
        url = 'https://discord.com/handoff?rpc=6463&key=TEST_SECRET'
        self.assertEqual(protocol.validate_uri(url, {'https'}), url)
        with mock.patch.object(portal.os,'geteuid',return_value=1000), \
                mock.patch.object(portal,'filtered_bus_address',return_value='unix:path=/test'), \
                mock.patch.object(portal,'open_uri',return_value=0) as open_uri:
            self.assertEqual(portal.main([url]), 0)
            open_uri.assert_called_once_with(url,'unix:path=/test','')
        with mock.patch.object(portal.os,'geteuid',return_value=1000), mock.patch.object(portal.sys,'stderr',io.StringIO()) as output:
            self.assertEqual(portal.main(['file:///TEST_SECRET']), 2)
            self.assertNotIn('TEST_SECRET', output.getvalue())

    def test_unsafe_uris_and_multiple_inputs_are_rejected(self):
        values = ['file:///etc/passwd','javascript:alert(1)','data:text/html,hi','http://example.com/',
                  '/usr/bin/chromium','https:///missing','https://user:password@example.com/',
                  'https://example.com/$(id)','https://example.com/`id`','https://example.com/%00',
                  'https://example.com/\n','https://example.com/%GG','https://example.com/'+'x'*8192]
        for uri in values:
            with self.subTest(uri=uri[:40]), self.assertRaises((protocol.ProtocolError, ValueError)):
                protocol.validate_uri(uri, {'https'})
        with self.assertRaises(protocol.ProtocolError):
            protocol.activation_arguments('discord',['discord://a','discord://b'])
        with self.assertRaises(protocol.ProtocolError):
            protocol.activation_arguments('zoom',[None])

    def test_application_protocols_canonicalize_to_managed_argv(self):
        self.assertEqual(protocol.activation_arguments('zoom',['zoommtg://zoom.us/join?pwd=SECRET']), ['--url=zoommtg://zoom.us/join?pwd=SECRET'])
        self.assertEqual(protocol.activation_arguments('discord',['discord://-/handoff?key=SECRET']), ['discord://-/handoff?key=SECRET'])
        with self.assertRaises(protocol.ProtocolError):
            protocol.activation_arguments('discord',['zoommtg://zoom.us/join'])

    def test_launchers_have_no_session_restart_descriptor(self):
        self.assertFalse(hasattr(recovery, 'restart_token'))
        self.assertNotIn('LABWC_SESSION_RESTORE', Path(session.__file__).read_text())

    def test_real_seqpacket_transport_bounds_input_and_preserves_signal(self):
        a,b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            expected = protocol.Outcome('application-failed',139,11)
            protocol.send_packet(a,expected.packet())
            self.assertEqual(protocol.Outcome.from_packet(protocol.receive_packet(b)), expected)
            a.send(b'x'*(protocol.MAX_PACKET_BYTES+1))
            with self.assertRaises(protocol.ProtocolError):
                protocol.receive_packet(b)
            with self.assertRaises(protocol.ProtocolError):
                protocol.Outcome.from_packet({'type':'outcome','primary':'normal-exit','result':0,'signal':0,'cleanup':'ok','secret':'unexpected'})
        finally:
            a.close(); b.close()

    def test_seqpacket_rejects_ambiguous_or_excessive_json(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            for packet in (b'{"type":"running","type":"outcome"}',
                           b'{"value":NaN}', b'{"value":1.0}',
                           b'{"x":'+b'['*1000+b'0'+b']'*1000+b'}',
                           b'{"x":['+b'0,'*128+b'0]}'):
                a.send(packet)
                with self.assertRaises(protocol.ProtocolError):
                    protocol.receive_packet(b)
        finally:
            a.close(); b.close()

    def test_lock_rejects_symlink_hardlink_and_wrong_modes(self):
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            original = directory/'other'; original.write_text(''); original.chmod(0o600)
            (directory/'instance.lock').symlink_to(original)
            with self.assertRaises(OSError): instance.open_lock(directory,'instance.lock')
            (directory/'instance.lock').unlink(); os.link(original,directory/'instance.lock')
            with self.assertRaises(protocol.ProtocolError): instance.open_lock(directory,'instance.lock')
            (directory/'instance.lock').unlink(); original.chmod(0o666)
            with self.assertRaises(protocol.ProtocolError): instance.open_lock(directory,'other')

    def test_real_lock_serializes_and_has_a_monotonic_timeout(self):
        import fcntl
        with tempfile.TemporaryDirectory() as td:
            a = instance.open_lock(Path(td),'instance.lock'); b = instance.open_lock(Path(td),'instance.lock')
            try:
                instance.acquire_lock(a,time.monotonic()+1)
                with self.assertRaises(protocol.ProtocolError): instance.acquire_lock(b,time.monotonic()+.08)
                fcntl.flock(a,fcntl.LOCK_UN)
                instance.acquire_lock(b,time.monotonic()+1)
            finally: os.close(a); os.close(b)

    def test_forged_and_stale_service_identity_is_rejected(self):
        a,b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            hello = {'type':'instance','app':'discord','mode':'intel','run_id':'a'*32,
                     'unit':'labwc-compat-discord-'+'a'*32+'.service','invocation':'b'*32}
            with mock.patch.object(instance,'process_unit',return_value=hello['unit']), \
                    mock.patch.object(instance,'require_root_owned_executable',return_value='/usr/bin/systemctl'), \
                    mock.patch.object(instance,'current_user_runtime_dir',return_value='/run/user/1000'), \
                    mock.patch.object(instance.subprocess,'run',return_value=mock.Mock(returncode=0,stdout=b'ActiveState=active\nMainPID=1\nInvocationID=forged\n')):
                with self.assertRaises(protocol.ProtocolError): instance._verify_service(a,hello,'discord')
            hello['unit'] = 'unrelated.service'
            with self.assertRaises(protocol.ProtocolError): instance._verify_service(a,hello,'discord')
        finally: a.close(); b.close()

    def test_filtered_portal_policy_excludes_service_manager_ownership_and_wildcard_talk(self):
        operations = dbus_proxy.ProxyRuntime(fail=lambda s: (_ for _ in ()).throw(protocol.ProtocolError(s)),
            require_root_owned_executable=lambda *args: args[-1], managed_subprocess_environment=lambda: {}, validate_session_bus_address=lambda x: x)
        with mock.patch.dict(os.environ,{'DBUS_SESSION_BUS_ADDRESS':'unix:path=/test'}), \
                mock.patch.object(dbus_proxy,'start_filtered_dbus_proxy',return_value=(None,None,None)) as start:
            dbus_proxy.start_session_bus_proxy('/private',compatibility=True,required=True,runtime=operations)
            rules = start.call_args.args[3]
        self.assertTrue(any('OpenURI.OpenURI@' in rule for rule in rules))
        self.assertTrue(any('Request.Response@' in rule for rule in rules))
        self.assertNotIn('--talk=org.freedesktop.portal.*', rules)
        self.assertFalse(any('systemd' in rule or rule.startswith('--own=') for rule in rules))
        self.assertEqual(profiles.ZOOM_SESSION_DBUS_OWN_NAMES, ())

    def test_effective_policy_denies_browser_daemon_and_direct_private_tools(self):
        policy = read_text(TARGET/'etc/apparmor.d/zoom-discord-compat')
        self.assertIn('deny /usr/bin/chromium rxm,', policy)
        self.assertIn('deny /usr/libexec/xdg-desktop-portal rxm,', policy)
        self.assertIn('/usr/local/libexec/labwc-private-xwayland mrix,', policy)
        self.assertIn('/usr/local/libexec/labwc-compat-open-uri rix,', policy)
        self.assertNotIn('signal (send) peer=unconfined,', policy)
        self.assertNotIn('owner @{PROC}/[0-9]*/mem r,', policy)
        prep = read_text(TARGET/'etc/apparmor.d/abstractions/bwrap-compat-preparation')
        # Construction reads namespace descriptors and configures loopback;
        # the application exec must drop all of those kernel capabilities.
        self.assertIn('capability sys_ptrace,', prep)
        self.assertIn('capability net_admin,', prep)
        # The production native mask constructor is checked by the compiled
        # RuntimeLifecycleTests fixture.
        self.assertIn('profile labwc-xwayland-direct-exec-deny', policy)
        self.assertIn('profile labwc-private-xwayland-direct-deny', policy)
        self.assertIn('zoom-discord-compat', read_text(TARGET/'etc/apparmor/modes.conf'))

    def test_all_compatibility_desktop_actions_and_protocols_use_wrappers(self):
        import runpy
        wrapper = runpy.run_path(str(TARGET/'usr/local/libexec/labwc-wrap-desktop-files'))
        for binary, name in (('/usr/bin/zoom','zoom'),('/opt/discord/Discord','discord')):
            source = '[Desktop Entry]\nType=Application\nDBusActivatable=true\nExec='+binary+' %U\nActions=Open;\n[Desktop Action Open]\nExec='+binary+' %U\n'
            result = wrapper['rewrite_desktop'](source,'/usr/local/bin/labwc-wayland-app intel')
            self.assertNotIn('Exec='+binary+' ', result)
            self.assertIn('Exec=/usr/local/bin/'+name+(' %u' if name == 'zoom' else ' %U'), result)
            self.assertIn('DBusActivatable=false',result)
        discord = read_text(TARGET/'usr/local/share/applications/discord.desktop')
        self.assertIn('Exec=/usr/local/bin/discord %U', discord)
        self.assertIn('x-scheme-handler/discord', discord)

    def test_environment_prefixed_terminal_and_legacy_vendor_routes_stay_managed(self):
        import runpy
        rewrite = runpy.run_path(str(TARGET/'usr/local/libexec/labwc-wrap-desktop-files'))['rewrite_desktop']
        for command in ('env LD_PRELOAD="/tmp/with space" /usr/bin/zoom --url=%U',
                        '/opt/zoom/ZoomLauncher --url=%U',
                        '/usr/local/bin/labwc-wayland-app intel -- /opt/zoom/zoom --url=%U'):
            text = '[Desktop Entry]\nType=Application\nTerminal=true\nExec='+command+'\n'
            result = rewrite(text,'/usr/local/bin/labwc-wayland-app intel')
            self.assertIn('Exec=/usr/local/bin/zoom %u',result)
            self.assertIn('Terminal=false',result)
            self.assertNotIn('LD_PRELOAD',result)


class NamespaceDisplayTests(unittest.TestCase):
    def test_two_concurrent_displays_are_local_and_cannot_reach_other_or_host_sockets(self):
        bwrap = '/usr/bin/bwrap'
        if not Path(bwrap).is_file(): self.skipTest('Bubblewrap is unavailable')
        probe = subprocess.run([bwrap,'--unshare-all',*minimal_bwrap_root(),'--','/bin/true'],
                               capture_output=True,timeout=5)
        if probe.returncode:
            reason = probe.stderr.decode('utf-8','replace').strip()[:300]
            self.skipTest('Kernel/private namespaces unavailable: '+reason)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            servers=[]; threads=[]; children=[]
            host_wayland = socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            host_wayland.bind(str(root/'wayland-0')); host_wayland.listen(1)
            servers.append(host_wayland)
            def serve(server, name):
                server.settimeout(5)
                connection,_=server.accept(); connection.sendall(name.encode()); connection.close()
            code = '''import os,socket,sys
assert os.environ['DISPLAY']==':0'
assert 'WAYLAND_DISPLAY' not in os.environ and 'XAUTHORITY' not in os.environ
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.connect('/tmp/.X11-unix/X0')
assert s.recv(32).decode()==sys.argv[1];s.close()
for path in sys.argv[2:]:
 s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
 try:s.connect(path)
 except OSError:pass
 else:raise SystemExit('foreign display visible')
 finally:s.close()
'''
            try:
                for app in ('zoom','discord'):
                    path=root/(app+'.sock')
                    server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);server.bind(str(path));server.listen(1)
                    servers.append(server)
                    thread=threading.Thread(target=serve,args=(server,app));thread.start();threads.append(thread)
                for app in ('zoom','discord'):
                    other='zoom' if app=='discord' else 'discord'
                    argv=[bwrap,'--unshare-all',*minimal_bwrap_root(),'--tmpfs','/tmp',
                          '--dir','/tmp/.X11-unix','--ro-bind',str(root/(app+'.sock')),'/tmp/.X11-unix/X0',
                          '--setenv','DISPLAY',':0','--unsetenv','WAYLAND_DISPLAY','--unsetenv','XAUTHORITY',
                          '--',sys.executable,'-B','-c',code,app,str(root/(other+'.sock')),str(root/'wayland-0')]
                    children.append(subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                for process in children:
                    stdout,stderr=process.communicate(timeout=5)
                    self.assertEqual(process.returncode,0,(stdout+stderr).decode('utf-8','replace'))
            finally:
                protocol.stop_processes(children,time.monotonic()+1)
                for server in servers: server.close()
                for thread in threads: thread.join(5)


if __name__ == '__main__':
    unittest.main()
