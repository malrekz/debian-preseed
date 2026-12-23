"""Direct Wayland transport admission; never contacts a compositor or device."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'tools'))
from isolation import require_test_isolation
require_test_isolation()

import importlib.util
import shutil
import subprocess
import tempfile
import unittest

SEED=Path(__file__).resolve().parents[1]

@unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                     'packaged native compiler required in the isolated guest')
class NativeOutputTransport(unittest.TestCase):
    def test_generation_and_complete_plan_admission(self):
        compiler=SEED/'scripts/native/build-waybar-run.py'
        spec=importlib.util.spec_from_file_location('output_transport_fixture',compiler)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix='output-transport-') as name:
            work=Path(name)
            (work/'source.nim').write_bytes((SEED/'scripts/native/output-wayland.nim').read_bytes())
            release=module.build(work,'output-transport')
            arch={'x86_64':'amd64','aarch64':'arm64'}[module.platform.machine()]
            module.verify_elf(release,arch,'output-transport')
            for args,status in ((['--installer-self-test'],0),(['--invalid'],64),([],64)):
                completed=subprocess.run([str(release),*args],cwd=work,env=module.environment(work),
                    capture_output=True,timeout=5)
                self.assertEqual(completed.returncode,status,completed.stderr)
                self.assertFalse(completed.stdout)

    def test_native_transaction_planning_idle_roundtrip_and_missing_head(self):
        compiler=SEED/'scripts/native/build-waybar-run.py'
        spec=importlib.util.spec_from_file_location('output_transaction_fixture',compiler)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix='output-transaction-') as name:
            work=Path(name)
            native=SEED/'scripts/native'
            for source, destination in (('output-transaction.nim','source.nim'),
                ('output-wayland.nim','output_wayland.nim'),('output-topology.nim','output_topology.nim')):
                (work/destination).write_bytes((native/source).read_bytes())
            release=module.build(work,'output-transaction')
            result=subprocess.run([str(release),'--installer-self-test'],cwd=work,
                env=module.environment(work),capture_output=True,timeout=5)
            self.assertEqual(result.returncode,0,result.stderr)

    def test_native_state_lock_and_atomic_private_state(self):
        compiler=SEED/'scripts/native/build-waybar-run.py'
        spec=importlib.util.spec_from_file_location('output_state_fixture',compiler)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        import fcntl
        with tempfile.TemporaryDirectory(prefix='output-state-') as name:
            work=Path(name)
            runtime=work/'runtime'
            runtime.mkdir(mode=0o700)
            (work/'source.nim').write_bytes((SEED/'scripts/native/output-state.nim').read_bytes())
            release=module.build(work,'output-state')
            args=[str(release),'--fixture-state',str(runtime)]
            env=module.environment(work)
            def run():
                return subprocess.run(args,cwd=work,env=env,capture_output=True,timeout=5)
            self.assertEqual(run().returncode,0)
            state=runtime/'labwc'
            self.assertEqual(sorted(p.name for p in state.iterdir()),['output-refresh.lock'])
            with (state/'output-refresh.lock').open('rb') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                self.assertNotEqual(run().returncode,0)
            target=work/'protected'
            target.write_bytes(b'unchanged')
            (state/'output-idle-topology.state').symlink_to(target)
            self.assertNotEqual(run().returncode,0)
            self.assertEqual(target.read_bytes(),b'unchanged')
            (state/'output-idle-topology.state').unlink()
            (runtime/'labwc-session-closing').touch()
            self.assertNotEqual(run().returncode,0)

    def test_native_workspace_edit_preserves_unrelated_xml_and_recovery(self):
        compiler=SEED/'scripts/native/build-waybar-run.py'
        spec=importlib.util.spec_from_file_location('output_workspace_fixture',compiler)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix='output-workspace-') as name:
            work=Path(name)
            directory=work/'home'/'.config'/'labwc'
            directory.mkdir(parents=True,mode=0o700)
            source=b'<?xml version="1.0"?>\n<labwc_config><!--keep--><theme><name>original</name></theme><desktops><number>2</number><names><name>1</name><name>2</name></names></desktops></labwc_config>\n'
            rc=directory/'rc.xml'
            rc.write_bytes(source)
            (work/'source.nim').write_bytes((SEED/'scripts/native/output-workspace.nim').read_bytes())
            release=module.build(work,'output-workspace')
            args=[str(release),'--fixture-workspace',str(work/'home')]
            def run():
                return subprocess.run(args,cwd=work,env=module.environment(work),capture_output=True,timeout=5)
            self.assertEqual(run().returncode,0)
            changed=rc.read_bytes()
            self.assertIn(b'<!--keep--><theme><name>original</name></theme>',changed)
            self.assertIn(b'<number>4</number>',changed)
            self.assertIn(b'<name>4</name>',changed)
            self.assertFalse((directory/'.workspace-policy.previous.xml').exists())
            rc.write_bytes(source.replace(b'<name>2</name>',b'<name>Custom</name>'))
            self.assertNotEqual(run().returncode,0)
            rc.write_bytes(source)
            (directory/'.workspace-policy.previous.xml').write_bytes(b'retained')
            self.assertNotEqual(run().returncode,0)
            self.assertEqual(rc.read_bytes(),source)

    def test_composed_native_engine_cli_and_read_only_menu_admission(self):
        compiler=SEED/'scripts/native/build-waybar-run.py'
        spec=importlib.util.spec_from_file_location('output_engine_fixture',compiler)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix='output-engine-') as name:
            work=Path(name)
            native=SEED/'scripts/native'
            for source, destination in (
                ('labwc-output-engine.nim','source.nim'),
                ('output-wayland.nim','output_wayland.nim'),
                ('output-transaction.nim','output_transaction.nim'),
                ('output-topology.nim','output_topology.nim'),
                ('output-state.nim','output_state.nim'),
                ('output-workspace.nim','output_workspace.nim'),
                ('desktop-picker-runtime.nim','desktop_picker_runtime.nim'),
                ('labwc-output-monitor.nim','labwc_output_monitor.nim')):
                (work/destination).write_bytes((native/source).read_bytes())
            release=module.build(work,'output-engine')
            arch={'x86_64':'amd64','aarch64':'arm64'}[module.platform.machine()]
            module.verify_elf(release,arch,'output-engine')
            for args,status in ((['--installer-self-test'],0),(['--invalid'],64),
                                (['--help'],0),(['--refresh','--dpms-off'],64)):
                result=subprocess.run([str(release),*args],cwd=work,env=module.environment(work),
                    capture_output=True,timeout=5)
                self.assertEqual(result.returncode,status,result.stderr)
                self.assertFalse(result.stdout)


class NativeOutputPublication(unittest.TestCase):
    def test_native_output_has_one_publication_owner_and_exact_confinement(self):
        compiler=(SEED/'scripts/native/build-waybar-run.py').read_text()
        publication=(SEED/'scripts/common/modules/target-publication.sh').read_text()
        assets=(SEED/'scripts/desktop/components/target-assets.sh').read_text()
        firstboot=(SEED/'scripts/firstboot/04-validation.sh.tmpl').read_text()
        policy=(SEED/'hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        self.assertIn('native_source=scripts/native/labwc-output-engine.nim',publication)
        self.assertIn('native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-output-watch"',publication)
        for source,module in (
            ('desktop-picker-runtime','desktop_picker_runtime'),
            ('output-wayland','output_wayland'),('output-transaction','output_transaction'),
            ('output-topology','output_topology'),('output-state','output_state'),
            ('output-workspace','output_workspace'),('labwc-output-monitor','labwc_output_monitor')):
            self.assertIn('scripts/native/'+source+'.nim',publication)
            self.assertIn('"$native_stage/'+module+'.nim"',publication)
            self.assertIn("'"+module+".nim'",compiler)
        self.assertIn('installer_compile_native_helper output-engine || return $?',assets)
        self.assertNotIn('desktop_stage_role_asset hooks/target/usr/local/libexec/desktop/labwc-output-watch ',assets)
        self.assertNotIn('installer_compile_native_helper output-topology ',assets)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-output-watch',firstboot)
        self.assertNotIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-output-topology.so',firstboot)
        body=policy.split('profile labwc-output-watch ',1)[1].split('\n}',1)[0]
        self.assertIn('labwc-output-watch mrix,',body)
        dock=(SEED/'hooks/target/etc/skel-desktop/.config/systemd/user/crystal-dock.service').read_text()
        self.assertIn('PrivateUsers=yes',dock)
        self.assertIn('ExecCondition=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-output-watch --wait-for-current-output',dock)
        self.assertNotIn('ExecCondition=+',dock)
        engine_source=(SEED/'scripts/native/labwc-output-engine.nim').read_text()
        engine=engine_source.split('proc main():int =',1)[1]
        self.assertLess(engine.index('if action in [waitCurrent,waitOutput]: return (if e.waitReady():0 else:1)'),
                        engine.index('e.policy=policySettings(e.useEnvOverrides)'))
        readiness=engine_source.split('proc waitReady(',1)[1].split('proc inventoryChanged(',1)[0]
        self.assertNotIn('reconcile(',readiness)
        watcher=engine_source.split('proc watcher(',1)[1].split('proc usage(',1)[0]
        self.assertIn('if initial in [deferred,uncertain]: retry=now()+3000',watcher)
        self.assertIn('if inventoryChanged(inventory,currentInventory):',watcher)
        self.assertNotIn('lastOutcome!=settled',watcher)
        self.assertEqual(watcher.count('e.reconcile(refresh,automatic=true)'),2)
        reconciliation=engine_source.split('proc reconcile(e:var Engine;',1)[1].split('proc menuHead(',1)[0]
        self.assertIn('if automatic and action==refresh and saved.isNone and request.isNone',reconciliation)
        self.assertLess(reconciliation.index('e.lastSettled=none(SettledObservation)'),
                        reconciliation.index('if not e.sessionActive()'))
        self.assertIn('e.lastSettled=previous',reconciliation)
        self.assertLess(reconciliation.index('e.store.acquire(dpSignalFd())'),
                        reconciliation.index('duplicateObservation(previous'))
        self.assertIn('e.store.read(StateFile.topology)==some(inventory)',reconciliation)
        self.assertIn('let outcome=e.reconcile(action)',engine)
        foot=(SEED/'hooks/target/etc/systemd/desktop/user/foot-server.service.d/10-labwc-session.conf').read_text()
        self.assertIn('labwc-output-watch --wait-for-current-output',foot)
        self.assertIn('output-refresh.lock rwk,',body)
        self.assertIn('output-idle-topology.state rw,',body)
        self.assertIn('output-idle-topology.restore rw,',body)
        for retired in ('wrapper-perl','labwc-output-topology.so','/bin/wayland-info','wlr-randr','wlopm','/bin/udevadm'):
            self.assertNotIn(retired,body)
