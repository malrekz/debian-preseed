#!/usr/bin/env python3
"""Source/data-only checks for native runtime cutovers; no target execution."""
import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'd-i/debian'
NATIVE = ROOT / 'scripts/native'
TARGET = ROOT / 'hooks/target'


def fail(message):
    raise ValueError(message)


def main():
    torrent = ast.parse((ROOT / 'tests/fixtures/legacy/labwc-qbittorrent').read_text())
    decoder = next(node for node in torrent.body if isinstance(node, ast.FunctionDef)
                   and node.name == 'decode_torrent_policy')
    ns = {'fail': fail, 're': re}
    exec(compile(ast.Module(body=[decoder], type_ignores=[]), '<data fixture>', 'exec'), ns)
    decode = ns['decode_torrent_policy']
    prefix = b'torrent-policy-v3\tintel\t'
    resolver = b'\tnameserver 10.0.0.1\noptions timeout:2 attempts:3\n'
    online = prefix + b'online\t10.0.0.1\t'
    assert decode(prefix + b'offline', 'intel') is None
    assert decode(online + b'51413' + resolver, 'intel') == {
        'network': True, 'dns_address': '10.0.0.1', 'peer_port': 51413,
        'resolver': resolver[1:].decode('ascii')}
    assert decode(online + b'51413\t51414' + resolver + b'search lan.example .\n', 'intel')['peer_port'] == {
        'ethernet': 51413, 'wifi': 51414}
    for value in [b'', b'x'*16385, b'torrent-policy-v2\tintel\toffline',
                  b'torrent-policy-v3\tnvidia\toffline', prefix+b'offline\t51413',
                  prefix+b'online\tbad\t51413'+resolver, prefix+b'online\t10.00.0.1\t51413'+resolver,
                  online+b'1023'+resolver, online+b'65536'+resolver,
                  online+b'051413'+resolver, online+b'51413\t51413'+resolver,
                  online+b'51413\n'+resolver, prefix+b'\xff', online+b'51413',
                  online+b'51413'+resolver.replace(b'10.0.0.1',b'8.8.8.8'),
                  online+b'51413'+resolver+b'nameserver 8.8.8.8\n',
                  online+b'51413'+resolver+b'search bad;command\n',
                  online+b'51413'+resolver+b'search '+b'a '*32+b'a\n']:
        try:
            decode(value, 'intel')
        except ValueError:
            pass
        else:
            raise AssertionError(f'accepted malformed snapshot: {value!r}')
    # Load pure protocol decoders only. No native binary, filesystem fixture,
    # application or installed helper is executed by this checker.
    launch_decoder = next(node for node in torrent.body if isinstance(node, ast.FunctionDef)
                          and node.name == 'decode_launch_handoff')
    launch_ns = {'fail': fail, 'LAUNCH_PROTOCOL': b'torrent-launch-v1\0',
                 'MAX_LAUNCH_BYTES': 65535, 'MAX_LAUNCH_ARGUMENT_BYTES': 8192}
    exec(compile(ast.Module(body=[launch_decoder], type_ignores=[]), '<launch fixture>', 'exec'), launch_ns)
    decode_launch = launch_ns['decode_launch_handoff']
    p = b'torrent-launch-v1\0'
    assert decode_launch(p+b'L\0', [9], 0, False) == ([], 9)
    assert decode_launch(p+b'L\0magnet:?xt=fixture\0', [9], 1, True) == (['magnet:?xt=fixture'], 9)
    assert decode_launch(p+b'F\0', [], 1, True) == ([], None)
    for packet, descriptors, count, online in [
        (p+b'F\0', [], 1, False), (p+b'F\0', [9], 1, True),
        (p+b'L\0', [], 0, True), (p+b'L\0', [8, 9], 0, True),
        (p+b'L\0x', [9], 1, True), (p+b'L\0x\0', [9], 2, True),
        (p+b'L\0\0', [9], 1, True), (p+b'L\0x|y\0', [9], 1, True),
        (p+b'L\0\xff\0', [9], 1, True), (b'bad', [9], 0, True),
        (p+b'L\0'+b'a'*8193+b'\0', [9], 1, True),
    ]:
        try: decode_launch(packet, descriptors, count, online)
        except ValueError: pass
        else: raise AssertionError('malformed torrent receipt admitted')
    codex_tree = ast.parse((TARGET / 'data/codex/lib/codex.tmpl').read_text())
    codex_decoder = next(node for node in codex_tree.body if isinstance(node, ast.FunctionDef)
                         and node.name == 'decode_codex_network_policy')
    codex_ns = {'codex_die': fail, 'json': json, 're': re}
    exec(compile(ast.Module(body=[codex_decoder], type_ignores=[]), '<Codex fixture>', 'exec'), codex_ns)
    decode_codex = codex_ns['decode_codex_network_policy']
    def policy(generation, policy_revision, topology='private', version='codex-network-v2'):
        return json.dumps({
            'version': version,
            'generation': generation,
            'policyRevision': policy_revision,
            'topology': topology,
        }).encode()
    gen = 'a' * 64
    rev = 'b' * 64
    assert decode_codex(policy(gen, rev, 'private')) == (gen, rev, 'private')
    assert decode_codex(policy(gen, rev, 'isolated')) == (gen, rev, 'isolated')
    assert decode_codex(policy(gen, rev, 'host')) == (gen, rev, 'host')
    for packet in [b'', b'{}', policy(gen, rev, 'private', 'codex-network-v1'),
                   policy('short', rev), policy(gen, 'Z' * 64),
                   policy(gen, rev, 'bogus'),
                   b'{"version":"codex-network-v2","generation":"' + gen.encode() + b'","generation":"' + gen.encode() + b'","policyRevision":"' + rev.encode() + b'","topology":"private"}']:
        try: decode_codex(packet)
        except ValueError: pass
        else: raise AssertionError('malformed Codex snapshot admitted')
    native_torrent = (NATIVE / 'labwc-qbittorrent-storage.nim').read_text()
    assert 'SCM_RIGHTS' in native_torrent and 'SO_PEERCRED' in native_torrent
    assert 'flock(fd,LOCK_EX|LOCK_NB)' in native_torrent
    assert 'currentRaw(base,root.cstring,runtime.cstring,lock)' in native_torrent
    assert 'qb_cancelled(cancel)' in native_torrent
    assert 'if(!online)goto done;' in native_torrent
    assert 'prepare-native' in native_torrent and 'exclusiveRaw(base,lock)' in native_torrent
    assert 'if args[0]=="prepare-launch":' not in native_torrent
    assert not (TARGET / 'usr/local/bin/desktop/labwc-qbittorrent').exists()
    launcher = (NATIVE / 'application/torrent_session.nim').read_text()
    for token in ('torrentStorageLock', 'torrentLockCurrent', 'pinInit(', 'woTorrentLaunch',
                  'woAttach', 'woReady', '"--prepare-torrent-sandbox"', '"prepare-native"'):
        assert token in launcher
    assert all(token not in launcher for token in ('owner.acquire(', 'consumeUpdates(', 'torrentPublish(',
                                                  'openGenerationTunnelSession(', 'owner.reacquirePinned('))
    assert 'installer_compile_native_helper torrent-launcher' in (ROOT / 'scripts/desktop/components/target-assets.sh').read_text()
    assert 'wait(timeout=0.25)' not in (TARGET / 'data/codex/lib/codex.tmpl').read_text()
    assert 'codexPolicySnapshot()' in (NATIVE / 'entrypoints/managed_lease.nim').read_text()
    assert 'woServiceQuery' in (NATIVE / 'entrypoints/managed_lease.nim').read_text()
    assert 'woServiceEnroll' in (NATIVE / 'entrypoints/managed_lease.nim').read_text()
    assert "'native_descriptors.nim', 'native_resolver.nim')" in (NATIVE / 'build-waybar-run.py').read_text()
    resources = (NATIVE / 'application/persistent_resources.nim').read_text()
    named = (NATIVE / 'application/named_prepare.nim').read_text()
    supervisor = (NATIVE / 'application/supervisor.nim').read_text()
    assert 'projectChatgptTools(account,resources.mounts,owner.plan.environment)' in supervisor
    assert 'chatgptWorkingDirectory(account,plan.chdir,resources.mounts)' in supervisor
    assert 'chatWorkAreaRaw(' in resources and 'hasWritableBind' in resources
    assert 'optional project identity unavailable' in supervisor
    assert 'launcherConfinementLabel()' in named
    assert 'labwc-app-prepare' not in (ROOT / 'scripts/desktop/components/target-assets.sh').read_text()
    discover = (NATIVE / 'entrypoints/session_discover.nim').read_text()
    assert 'prepareTorrentMode(arguments[1])' in discover and 'prepare-torrent-policy' not in discover
    assert 'owner.plan.online=receipt.topology!="isolated"' in launcher
    assert launcher.index('ready.operation!=woReady') < launcher.index('authorize(blocked[1])')
    assert '[planFd,0.cint,1.cint,2.cint,lock]' in launcher
    assert 'NativeLease.for_pid(CODEX_SANDBOX_PID, CODEX_SANDBOX_PIDFD, "codex")' in (TARGET / 'data/codex/lib/codex.tmpl').read_text()
    assert 'codexDomain() != 1' in (NATIVE / 'entrypoints/managed_lease.nim').read_text()
    unit = (TARGET / 'data/config/podman/templates/devops/podman-devops.service.tmpl').read_text()
    assert 'ExecStart=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/podman-devops-serve\n' in unit
    assert 'DelegateSubgroup=podman-api' in unit and 'ExecStartPre=' in unit
    podman = (NATIVE / 'podman-devops-serve.nim').read_text()
    assert 'CGROUP2_SUPER_MAGIC' in podman and 'return execv(path,argv);' in podman
    assert 'installer_compile_native_helper podman-serve' in (ROOT / 'scripts/late/podman.sh').read_text()
    print('PASS: torrent policy and 14 launch receipt fixtures, 13 Codex policy fixtures, ChatGPT resource cutover, native lease and Podman wiring')


if __name__ == '__main__':
    main()
