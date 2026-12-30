#!/usr/bin/env python3
"""Data-only v6 handoff fixtures; never import or execute a target launcher."""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEED = ROOT / 'd-i/debian'
PACKAGE = SEED / 'hooks/target/usr/local/lib/desktop/python3/dist-packages/labwc_managed_app'
REFERENCE = SEED / 'tests/fixtures/managed-app-reference/labwc_managed_app'


def main():
    tree = ast.parse((REFERENCE / 'network_namespace.py').read_text())
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                    and n.name == 'named_supervisor_packet')
    namespace = {}
    exec(compile(ast.Module(body=[function], type_ignores=[]), '<handoff fixture>', 'exec'), namespace)
    packet = namespace['named_supervisor_packet']
    payload = ['/usr/bin/chromium', '--', 'literal; $HOME', '']
    options = dict(named_plan=('chromium', 'launch', 'persistent'),
                   environment={'HOME': '/home/fixture', 'LITERAL': '--talk=example.invalid'},
                   chdir='/home/fixture')
    expected = ['named-supervisor-v6', 'chromium', 'launch', 'persistent',
                '/home/fixture', '2'] + ['HOME', '/home/fixture',
                'LITERAL', '--talk=example.invalid'] + payload
    assert packet(payload, **options) == expected
    privacy = options | {'named_plan': ('chromium', 'pure-privacy', 'privacy'), 'chdir': '/home/user'}
    assert packet(payload, **privacy)[:6] == [
        'named-supervisor-v6', 'chromium', 'pure-privacy', 'privacy', '/home/user', '2']
    assert packet(payload, **(options | {'named_plan': ('chatgpt', 'intel', 'persistent')}))[1:4] == ['chatgpt', 'intel', 'persistent']
    for key in ('DBUS_SESSION_BUS_ADDRESS', 'DBUS_SYSTEM_BUS_ADDRESS'):
        try:
            packet(payload, **(options | {'environment': {key: 'unix:path=/unexpected'}}))
        except ValueError:
            pass
        else:
            raise AssertionError('unauthorized handoff accepted')
    assert {arg.arg for arg in function.args.kwonlyargs} == {'named_plan', 'environment', 'chdir'}
    sandbox = ast.parse((REFERENCE / 'sandbox.py').read_text())
    for name in ('_run_pure_privacy', '_run_persistent_sandbox'):
        route = next(n for n in sandbox.body if isinstance(n, ast.FunctionDef) and n.name == name)
        calls = {node.func.id for node in ast.walk(route) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name)}
        assert not calls.intersection({'plan_session_bus_proxy', 'plan_system_bus_proxy',
                                      'plan_filtered_dbus_proxy', 'start_session_bus_proxy',
                                      'prepare_document_portal', 'prepare_browser_proxy_mounts'})
        assert {'run_native_named_sandbox'}.issubset(calls)
    profile = (REFERENCE / 'profiles.py.tmpl').read_text()
    for key in ('dbus_names', 'dbus_own_names', 'system_dbus_names', 'require_session_bus',
                'require_system_bus', 'system_dbus_policy_arguments', 'privacy_dbus'):
        assert f'"{key}":' not in profile
    native = (SEED / 'scripts/native/application/supervisor.nim').read_text()
    assert 'packet[0] != "named-supervisor-v7"' in native
    assert 'var policy=namedProxyPolicy(profile,plan.backend,plan.mode)' in native
    assert 'rejectCallerBusMounts(plan,paths)' in native
    assert native.index('prepareNamedProxies(owner.plan') < native.index('owner.startProxies(uid)')
    assert native.index('stopOwnedProxies(owner.proxies') < native.index('closeProxyDirectory(proxyDirectory')
    assert 'torPrivate.sessionRules.len!=0' in native
    assert 'codeBus.systemRules' in native
    assert 'result.hostNetwork = result.app=="chatgpt"' not in native
    network_flag = native.split('proc networkFlag(', 1)[1].split('proc sandboxArguments', 1)[0]
    assert 'if plan.brokerOwned:' in network_flag and 'torrentLauncher' not in network_flag
    command = (SEED / 'scripts/native/application/sandbox_command.nim').read_text()
    assert 'dedicatedBroker != (argv[i+5] == "dedicated-torrent")' in command
    named_owner = native.split('proc superviseSandbox(',1)[1].split('proc supervisorSelfTest',1)[0]
    assert 'proc resolveNamedNetwork(' not in native
    assert 'proc projectNamedProxy(' not in native
    assert 'prepareBrowserResources(browser,profile,account,plan.backend,ownerAnchor,systemOwner)' in named_owner
    assert 'expandNamedLayout(profile,account,plan.backend,plan.mode,owner.plan.environment,' in native
    assert 'prepareProjectInstallationId(profile,account,owner.plan.chdir)' in native
    resources = (SEED / 'scripts/native/application/persistent_resources.nim').read_text()
    assert 'proc persistentMountLayout*' in resources
    assert 'proc privacyMountLayout*' in resources
    assert '--managed-privacy-layout' not in (REFERENCE / 'sandbox.py').read_text()
    assert [a.arg for a in function.args.args] == ['payload']
    assert 'let mountCount' not in native
    assert native.index('prepareDocumentPortal(owner,profile') < native.index('preparePersistentResources(profile,account')
    assert native.index('prepareBrowserResources(browser,profile') < native.index('verifyBrowserResources(browser,uid)')
    assert native.index('stopOwnedProxies(owner.proxies') < native.index('closeBrowserResources(browser')
    assert 'validDocumentResponse' in native and 'obsoleteRejected' in native
    portal = (SEED / 'scripts/native/application/document_portal.nim').read_text()
    entry = (SEED / 'scripts/native/entrypoints/sandbox_supervisor.nim').read_text()
    gate = (SEED / 'scripts/native/entrypoints/payload_gate.nim').read_text()
    named = (SEED / 'scripts/native/application/named_prepare.nim').read_text()
    assert 'let supervisorMode = if localOffline: "--local-offline" else: "--broker-launch"' in named
    assert 'execExplicit(@[supervisor, supervisorMode, $fd]' in named
    assert 'execExplicit(@[supervisor,"--session",$fd]' not in named
    assert 'requireNamedDispatchConfinement(plan.app)' in entry and 'requireManagedSession(plan.app)' in entry
    assert 'if not brokerOwned and not brokerLaunch and not localOffline:' in entry
    assert 'if brokerLaunch:quit(superviseNativeClient(plan.app,fd))' in entry
    client = native.split('proc superviseNativeClient*(', 1)[1].split('proc superviseBrokerNamed*(', 1)[0]
    assert 'connectWorkload(deadline,@[signalFd])' in client
    assert 'operation:woQuery,identity:identity' in client and 'operation:woLaunch,identity:identity' in client
    assert client.index('sendWorkloadUntil(channel,WorkloadFrame(operation:woLaunch') < client.index('closeOwned(planFd)')
    assert 'if state == -2:continue' in client
    assert 'rights.count!=0 or reply.operation!=woExit' in client
    assert 'finally:' in client and 'closeOwned(channel)' in client
    assert 'superviseNamed(' not in entry and 'proc superviseNamed*' not in native
    assert 'if plan.brokerOwned:' in native and 'parentFd<3 or not verifiedWorkloadChannel(parentFd)' in native
    assert 'elif plan.online or plan.hostNetwork:' in native
    assert 'launcherConfinementLabel()' in entry
    assert 'activateDocumentPortal' in portal and 'activateDocumentPortal(account,false' in native
    assert 'requireBrokerTorrentSession()' in gate and 'torArgumentSelfTest()' in gate
    assert 'for field in fixedPrivateEnvironment()' in named
    assert 'not validTorUri(payload[boundary+1])' in (SEED / 'scripts/native/adapters/family_arguments.nim').read_text()
    assert 'appendChatgptIpc(result,account,preferences)' in resources
    assert 'proc supplementalMounts(' not in resources
    assert 'proc prepareBrowserResources*' in resources
    assert 'O_EXCL|O_NOFOLLOW' in resources
    assert 'browserRemove(entry.parent' in resources
    assert 'not stage.uncertain' in resources
    assert 'projectBrowserPolicy' in resources and 'mergeMullvadPolicy' in resources
    assert 'vivaldiVersions' in resources
    assert 'prepare_browser_proxy_mounts' not in (REFERENCE / 'sandbox.py').read_text()
    assert 'vivaldi_media_directory' not in (REFERENCE / 'browsers.py').read_text()
    assert 'RENAME_NOREPLACE' in resources
    install = (SEED / 'scripts/desktop/components/apps.sh').read_text().split("cat <<'EOF'",1)[1].split('EOF',1)[0].split()
    manifest = ast.parse((PACKAGE / 'integrity.py').read_text())
    core = next(ast.literal_eval(n.value) for n in manifest.body if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id=='CORE_MODULES' for t in n.targets))
    assert tuple(install)==core
    assert not {'dbus_proxy.py','identity.py'}.intersection(core)
    assert 'from . import dbus_proxy' not in (REFERENCE / 'sandbox.py').read_text()
    assert 'from .dbus_proxy import' not in (REFERENCE / 'mounts.py').read_text()
    assert 'direct application execution requires the native launcher' in (REFERENCE / 'cli.py').read_text()
    assert 'record.len!=3' in resources
    assert all(not (PACKAGE / name).exists() for name in ('sandbox.py','browsers.py','profiles.py.tmpl','mounts.py','cli.py','dbus_proxy.py','identity.py'))
    assert not (PACKAGE / 'network_namespace.py').exists()
    assert 'proc superviseDedicatedTorrent*' in (SEED / 'scripts/native/application/torrent_session.nim').read_text()
    print('PASS: historical v6 data fixtures, native direct handoff, shared portal, URI admission, no caller mount or IPC authority, source ownership and teardown order')


if __name__ == '__main__':
    main()
