#!/usr/bin/python3 -I
"""Post-install acceptance probe. Read-only unless --exercise is explicitly used.

Run as the authorized desktop user, never root. Exercise pulls an explicitly
approved immutable image and creates/removes only uniquely named test objects.
It does not test reboot, installer boot, or the complete Incus VM lifecycle.
"""
from __future__ import annotations

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[1] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import argparse
import errno
import grp
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

PODMAN = '/usr/local/bin/podman'
DOCKER = '/usr/local/bin/docker'
RUNTIME = Path('/run/podman-devops')
SOCKET = RUNTIME / 'podman.sock'
POOL = Path('/pool/podman')
CONFIG = Path('/etc/podman-devops')
SERVER_CONFIG = CONFIG / 'server/containers'
LABEL = 'io.managed.podman.acceptance'
CGROUP_PARENT = '/system.slice/podman-devops.service'
CGROUP_ROOT = Path('/sys/fs/cgroup')
OCI_ADAPTER = Path('/usr/local/libexec/podman-devops-crun')


def run(argv: list[str], timeout: int = 120, *, input_data: str | None = None,
        environment: dict[str, str] | None = None) -> str:
    process = subprocess.Popen(argv, text=True, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True, env=environment,
                               stdin=subprocess.PIPE if input_data is not None else None)
    try:
        out, err = process.communicate(input=input_data, timeout=timeout)
    except BaseException:
        # A reaped leader does not mean that its descendants closed our pipes.
        for sig, grace in ((signal.SIGTERM, 3), (signal.SIGKILL, 2)):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                pass
            try:
                process.communicate(timeout=grace)
                break
            except subprocess.TimeoutExpired:
                continue
        else:
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
        raise
    if process.returncode:
        raise RuntimeError(f'{argv[0]} {argv[1:3]}: exit {process.returncode}: {err.strip()[-2000:]}')
    return out.strip()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)
    print('PASS: ' + message, flush=True)


def unit_state(unit: str) -> dict[str, str]:
    output = run([
        '/usr/bin/systemctl', 'show', '--property=ActiveState',
        '--property=SubState', '--property=Result', '--property=ExecMainStatus',
        '--property=ControlGroup', unit,
    ])
    return dict(line.split('=', 1) for line in output.splitlines() if '=' in line)


def readonly(require_incus: bool) -> None:
    require(os.geteuid() != 0, 'probe runs without root or sudo')
    user, group = pwd.getpwnam('devops'), grp.getgrnam('devops')
    require(0 < user.pw_uid < 1000 and user.pw_gid == group.gr_gid and
            user.pw_dir == '/nonexistent' and
            user.pw_shell == '/usr/sbin/nologin',
            'devops is a non-root system account with no home and nologin')
    require(set(os.getgrouplist('devops', user.pw_gid)) == {group.gr_gid},
            'devops has only its primary group and no supplementary groups')
    require(group.gr_gid in {*os.getgroups(), os.getegid()},
            'desktop session has the trusted devops operator group')
    for forbidden in (Path('/nonexistent'), Path('/data/accounts/devops')):
        require(not forbidden.exists() and not forbidden.is_symlink(),
                f'devops has no home-shaped filesystem state: {forbidden}')
    config_metadata = CONFIG.lstat()
    require(stat.S_ISDIR(config_metadata.st_mode) and config_metadata.st_uid == 0 and
            config_metadata.st_gid == group.gr_gid and
            stat.S_IMODE(config_metadata.st_mode) == 0o750,
            'service configuration root is root:devops mode 0750')
    for name in ('containers.conf', 'storage.conf', 'registries.conf'):
        path = SERVER_CONFIG / name
        metadata = path.lstat()
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0 and
                metadata.st_gid == group.gr_gid and stat.S_IMODE(metadata.st_mode) == 0o640,
                f'root-owned server configuration is immutable to devops: {name}')
    linger = Path('/var/lib/systemd/linger/devops')
    require(not linger.exists() and not linger.is_symlink(),
            'devops has no linger state')
    manager = subprocess.run(
        ['/usr/bin/systemctl', 'is-active', '--quiet', f'user@{user.pw_uid}.service'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=10,
    )
    require(manager.returncode != 0, 'devops has no systemd user manager')
    runtime_user = Path('/run/user') / str(user.pw_uid)
    for relative in ('bus', 'systemd'):
        forbidden = runtime_user / relative
        require(not forbidden.exists() and not forbidden.is_symlink(),
                f'devops has no runtime user-manager state: {relative}')
    bootstrap = unit_state('podman-devops-bootstrap.service')
    require(bootstrap.get('ActiveState') == 'active' and
            bootstrap.get('SubState') == 'exited' and
            bootstrap.get('Result') == 'success' and
            bootstrap.get('ExecMainStatus') == '0',
            'bootstrap completed the privileged service-account and engine checks')
    socket_state = unit_state('podman-devops.socket')
    require(socket_state.get('ActiveState') == 'active' and
            socket_state.get('SubState') == 'listening' and
            socket_state.get('Result') == 'success',
            'system-level Podman socket is active and listening')
    api = unit_state('podman-devops.service')
    require(api.get('ActiveState') == 'active' and
            api.get('SubState') == 'running' and api.get('Result') == 'success',
            'system-level Podman API runs as the service account')
    require(api.get('ControlGroup') == CGROUP_PARENT, 'API has the configured delegated parent')
    parent = Path('/sys/fs/cgroup') / CGROUP_PARENT.lstrip('/')
    require(parent.stat().st_uid == user.pw_uid and
            (parent / 'cgroup.type').read_text().strip() == 'domain' and
            not (parent / 'cgroup.procs').read_text().strip(),
            'delegated cgroup is a devops-owned domain with no direct processes')
    require({'cpu', 'memory', 'pids'} <= set((parent / 'cgroup.subtree_control').read_text().split()),
            'CPU, memory and PID controllers are enabled for child workloads')
    restart = unit_state('podman-devops-restart.service')
    require(restart.get('ActiveState') == 'active' and
            restart.get('SubState') == 'exited' and
            restart.get('Result') == 'success' and
            restart.get('ExecMainStatus') == '0',
            'persistent-container restart policy completed successfully')
    runtime_metadata = RUNTIME.lstat()
    require(stat.S_ISDIR(runtime_metadata.st_mode) and
            runtime_metadata.st_uid == user.pw_uid and
            runtime_metadata.st_gid == group.gr_gid and
            stat.S_IMODE(runtime_metadata.st_mode) == 0o710,
            'service runtime is devops:devops mode 0710 outside /run/user')
    metadata = SOCKET.lstat()
    require(stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == user.pw_uid and
            metadata.st_gid == group.gr_gid and stat.S_IMODE(metadata.st_mode) == 0o660,
            'live API socket has expected owner/group/mode')
    info = json.loads(run([PODMAN, 'info', '--format=json']))
    host, store = info['host'], info['store']
    require(host['security']['rootless'] is True, 'actual API engine is rootless')
    require(host['cgroupVersion'] == 'v2' and host['cgroupManager'] == 'cgroupfs',
            'actual engine uses delegated cgroupfs on cgroup v2')
    adapter = OCI_ADAPTER.lstat()
    require(stat.S_ISREG(adapter.st_mode) and adapter.st_uid == 0 and adapter.st_nlink == 1
            and stat.S_IMODE(adapter.st_mode) == 0o755,
            'managed crun adapter is a direct root-owned executable')
    require(host['ociRuntime']['name'] == 'crun' and host['ociRuntime']['path'] == str(OCI_ADAPTER),
            'live API selects the managed native crun adapter')
    require(store['graphRoot'] == '/pool/podman/storage' and
            store['volumePath'] == '/pool/podman/volumes' and
            store['runRoot'] == '/run/podman-devops/containers',
            'actual persistent storage and volatile runroot match managed paths')
    require(host['networkBackend'] == 'netavark', 'actual network backend is Netavark')
    pool_root = Path('/pool').lstat()
    require(stat.S_ISDIR(pool_root.st_mode) and pool_root.st_uid == 0 and
            pool_root.st_gid == group.gr_gid and stat.S_IMODE(pool_root.st_mode) == 0o3775,
            'shared pool root is root:devops mode 3775')
    for leaf in ('xdg-data', 'xdg-cache'):
        metadata = (POOL / leaf).lstat()
        require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == user.pw_uid and
                metadata.st_gid == group.gr_gid and stat.S_IMODE(metadata.st_mode) == 0o700,
                f'non-home Podman {leaf} state is private to devops')
    print('Docker version:\n' + run([DOCKER, 'version']))
    print('Compose version: ' + run([DOCKER, 'compose', 'version']))
    run([PODMAN, 'ps', '--all'])
    run([DOCKER, 'ps', '--all'])
    for unit in ('podman.service', 'podman.socket', 'docker.service', 'docker.socket'):
        path = Path('/etc/systemd/system') / unit
        require(path.is_symlink() and os.readlink(path) == '/dev/null',
                f'rootful {unit} is masked')
    if Path('/usr/bin/incus').is_file():
        require(grp.getgrnam('incus-admin').gr_gid not in {*os.getgroups(), os.getegid()},
                'desktop does not have the Incus administrator group')
        run(['/usr/bin/incus', 'info'])
        print('PASS: confined Incus client can query its local endpoint')
    elif require_incus:
        raise RuntimeError('Incus was required but is not installed')
    else:
        print('SKIP: Incus addon is not installed')


def exercise_network(image: str, name: str, token: str, created: list) -> None:
    """Optional real connectivity fixture; requires Python 3 in the approved image."""
    def start_fixture(suffix: str, options: list[str], entrypoint: str, args: list[str]) -> str:
        resource = name + "-" + suffix
        # Track the created object before starting it: failed runtime or
        # network setup must not leave an untracked stopped fixture.
        run([PODMAN, "create", "--name", resource, "--label", LABEL + "=" + token,
             *options, "--entrypoint", entrypoint, image, *args])
        created.append(("container", resource))
        run([PODMAN, "start", resource])
        return resource

    hardened = ["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                "--user=10000:10000"]
    idle = ["-B", "-c", "import time; time.sleep(3600)"]
    default = start_fixture("default", ["--network", "bridge", *hardened], "python3", idle)
    offline = start_fixture("offline", ["--network", "none", *hardened], "python3", idle)
    interface_probe = ["-B", "-c", "import json,socket; print(json.dumps(socket.if_nameindex()))"]
    default_links = json.loads(run([PODMAN, "exec", default, "python3", *interface_probe]))
    offline_links = json.loads(run([PODMAN, "exec", offline, "python3", *interface_probe]))
    require(any(interface != "lo" for _, interface in default_links),
            "hardened non-root container starts on the default bridge")
    require({interface for _, interface in offline_links} == {"lo"},
            "network-none container remains isolated")

    # A tiny TCP fixture uses the image's Python standard library only.
    # No public listener, host bind mount, or external test service is needed.
    server_code = (
        "import socketserver,sys\n"
        "class Handler(socketserver.BaseRequestHandler):\n"
        "    def handle(self): self.request.sendall(sys.argv[1].encode('ascii')+b'\\n')\n"
        "with socketserver.TCPServer(('0.0.0.0',18080),Handler) as server:\n"
        "    server.serve_forever()\n"
    )
    server = start_fixture("tcp", ["--network", name, "--publish", "127.0.0.1::18080/tcp",
                                   *hardened], "python3", ["-B", "-c", server_code, token])
    mapping = run([PODMAN, "port", server, "18080/tcp"])
    match = re.fullmatch(r"127\.0\.0\.1:([0-9]{1,5})", mapping)
    require(match is not None, "published TCP fixture is IPv4-loopback only")
    port = int(match.group(1))
    require(0 < port < 65536, "published TCP fixture has a valid assigned port")
    expected = token.encode("ascii") + b"\n"
    deadline = time.monotonic() + 15
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as channel:
                channel.settimeout(1)
                with channel.makefile("rb") as reader:
                    received = reader.readline(len(expected) + 1)
            break
        except OSError:
            if time.monotonic() >= deadline:
                raise RuntimeError("published TCP fixture did not become reachable")
            time.sleep(0.1)
    require(received == expected, "host loopback port reaches the correct container")

    # The existing named-bridge fixture is still running. Resolve the server
    # by its unique container name rather than bypassing Aardvark DNS by IP.
    client_code = (
        "import socket,sys\n"
        "with socket.create_connection((sys.argv[1],18080),timeout=5) as conn:\n"
        "    conn.settimeout(5)\n"
        "    with conn.makefile('rb') as reader: print(reader.readline(128).decode('ascii').strip())\n"
    )
    require(run([PODMAN, "exec", name, "python3", "-B", "-c", client_code, server], 20) == token,
            "concurrent named-bridge containers resolve names and exchange TCP traffic")
    run([PODMAN, "stop", "--time", "5", offline])
    require(json.loads(run([PODMAN, "exec", default, "python3", *interface_probe])) == default_links,
            "stopping an unrelated offline workload preserves the default bridge")
    require(run([PODMAN, "exec", name, "python3", "-B", "-c", client_code, server], 20) == token,
            "named-bridge connectivity survives another container stopping")


def inspect_container(container: str) -> dict:
    entries = json.loads(run([PODMAN, 'container', 'inspect', container]))
    require(isinstance(entries, list) and len(entries) == 1,
            'exact container has one inspection record')
    return entries[0]


def check_limits(values, memory_mib, pids, cpu_numerator, cpu_denominator):
    require(len(values) == 3 and values[0] == str(memory_mib * 1024 * 1024)
            and values[1] == str(pids), 'kernel memory and PID limits match the request')
    quota, period = values[2].split()
    require(quota.isdecimal() and period.isdecimal() and int(period) > 0
            and cpu_denominator * int(quota) == cpu_numerator * int(period),
            'kernel CPU quota matches the request')


def require_limits(container: str, *, memory_mib=128, pids=64,
                   cpu_numerator=1, cpu_denominator=2) -> None:
    # Read actual kernel control files from the private cgroup namespace,
    # not just the requested settings returned by the API.
    values = run([PODMAN, 'exec', container, '/bin/sh', '-c',
                  'cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max /sys/fs/cgroup/cpu.max']).splitlines()
    check_limits(values, memory_mib, pids, cpu_numerator, cpu_denominator)


def require_kernel_identity(container: str, tracked: set[Path], *, pod_member=False) -> Path:
    record = inspect_container(container)
    identity, state = record['Id'], record['State']
    require(re.fullmatch(r'[0-9a-f]{64}', identity) is not None
            and state['Running'] is True and type(state['Pid']) is int and state['Pid'] > 0,
            'container inspection proves a running native identity')
    actual = state['CgroupPath']
    require(isinstance(actual, str) and actual.startswith(CGROUP_PARENT + '/')
            and '..' not in Path(actual).parts, 'actual workload cgroup is inside the delegated service')
    relative = Path(actual).relative_to(CGROUP_PARENT)
    owned = 'libpod-' + identity
    require(owned in relative.parts and (pod_member or relative.parts[0] == owned),
            'kernel cgroup has an exact workload identity')
    leaf = CGROUP_ROOT / CGROUP_PARENT.lstrip('/') / Path(*relative.parts[:relative.parts.index(owned) + 1])
    tracked.add(leaf)
    process_leaf = CGROUP_ROOT / actual.lstrip('/')
    require(process_leaf.resolve(strict=True) == process_leaf and
            str(state['Pid']) in (process_leaf / 'cgroup.procs').read_text().split(),
            'container init PID is present in the reported kernel cgroup')
    return leaf


def require_placement(container: str, tracked: set[Path], *, memory_mib=128,
                      pids=64, cpu_numerator=1, cpu_denominator=2, pod_member=False) -> Path:
    leaf = require_kernel_identity(container, tracked, pod_member=pod_member)
    values = [(leaf / name).read_text().strip()
              for name in ('memory.max', 'pids.max', 'cpu.max')]
    check_limits(values, memory_mib, pids, cpu_numerator, cpu_denominator)
    require_limits(container, memory_mib=memory_mib, pids=pids,
                   cpu_numerator=cpu_numerator, cpu_denominator=cpu_denominator)
    return leaf


class UnixAPI(http.client.HTTPConnection):
    """Fixed local endpoint; no HTTP proxy, redirects, or inherited selectors."""
    def connect(self):
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            conn.settimeout(self.timeout)
            conn.connect(str(SOCKET))
        except BaseException:
            conn.close()
            raise
        self.sock = conn


def api_request(path, status, body=None):
    connection = UnixAPI('localhost', timeout=15)
    try:
        connection.request('POST', path, body=None if body is None else json.dumps(body),
                           headers={'Content-Type': 'application/json'})
        response = connection.getresponse()
        data = response.read(1024 * 1024 + 1)
        require(len(data) <= 1024 * 1024, 'direct API response is bounded')
        require(response.status == status, 'direct API returned expected HTTP ' + str(status))
        return json.loads(data) if data else None
    finally:
        connection.close()


def exercise_generic_lifecycle(podman, container, tracked, env):
    leaf = require_placement(container, tracked)
    run(podman + ['pause', container], environment=env)
    try:
        require(inspect_container(container)['State']['Paused'] is True,
                'generic workload supports native pause')
    finally:
        run(podman + ['unpause', container], environment=env)
    require(inspect_container(container)['State']['Paused'] is False,
            'generic workload supports native resume')
    output = run(podman + ['stats', '--no-stream', '--format=json', container],
                 environment=env)
    require(bool(json.loads(output)), 'native stats can read the workload cgroup')
    run(podman + ['update', '--memory', '160m', '--pids-limit', '80', '--cpus', '0.75',
                  container], environment=env)
    limits = dict(memory_mib=160, pids=80, cpu_numerator=3, cpu_denominator=4)
    require(require_placement(container, tracked, **limits) == leaf,
            'live resource update retains the same delegated leaf')
    run(podman + ['stop', '--time', '5', container], environment=env)
    require(inspect_container(container)['State']['Running'] is False,
            'generic workload can stop normally')
    run(podman + ['start', container], environment=env)
    require(require_placement(container, tracked, **limits) == leaf,
            'start after stop preserves updated limits')
    run(podman + ['restart', '--time', '5', container], environment=env)
    require(require_placement(container, tracked, **limits) == leaf,
            'native restart preserves updated limits and placement')


def wait_cgroup_cleanup(tracked: set[Path]):
    deadline = time.monotonic() + 15
    while True:
        remaining = []
        for path in tracked:
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            remaining.append(path)
        if not remaining:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError('owned workload cgroup cleanup incomplete: ' +
                               ', '.join(path.name for path in remaining))
        time.sleep(0.1)


def generic_environment() -> dict[str, str]:
    # The direct clients must succeed without relying on the managed wrapper's
    # environment or an alternate endpoint selected by the calling shell.
    selectors = {'PODMAN_SERVICE_CGROUP_PARENT', 'CONTAINER_HOST',
                 'CONTAINER_CONNECTION', 'CONTAINER_SSHKEY', 'DOCKER_HOST',
                 'DOCKER_CONTEXT', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY',
                 'CONTAINERS_CONF', 'CONTAINERS_CONF_OVERRIDE',
                 'CONTAINERS_STORAGE_CONF', 'CONTAINERS_CONF_MODULES'}
    return {key: value for key, value in os.environ.items() if key not in selectors}


def exercise_generic_clients(image: str, name: str, token: str,
                             created: list, base: Path, tracked: set[Path]) -> None:
    env = generic_environment()
    endpoint = 'unix://' + str(SOCKET)
    podman = ['/usr/bin/podman', '--remote', '--url=' + endpoint]
    docker = ['/usr/bin/docker', '--host=' + endpoint]
    generic_leaves = set()
    for client, suffix in ((podman, 'podman'), (docker, 'docker')):
        container = name + '-generic-' + suffix
        run(client + ['create', '--name', container, '--label', LABEL + '=' + token,
                      '--memory', '128m', '--pids-limit', '64', '--cpus', '0.5',
                      '--network', 'none', '--entrypoint', '/bin/sh', image,
                      '-c', 'while :; do sleep 60; done'], environment=env)
        created.append(('container', container))
        run(client + ['start', container], environment=env)
        leaf = require_placement(container, tracked)
        require(leaf not in generic_leaves, 'generic clients receive independent workload cgroups')
        generic_leaves.add(leaf)
        if suffix == 'podman':
            exercise_generic_lifecycle(podman, container, tracked, env)
        print('PASS: native ' + suffix + ' API client without explicit cgroup parent', flush=True)
    # Docker compatibility API without either native CLI or wrapper variables.
    raw_name = name + '-generic-http'
    created.append(('container', raw_name))  # also own an uncertain create outcome
    raw = api_request('/v1.41/containers/create?name=' + raw_name, 201,
                      {'Image': image, 'Entrypoint': ['/bin/sh'],
                       'Cmd': ['-c', 'while :; do sleep 60; done'], 'Labels': {LABEL: token},
                       'HostConfig': {'NetworkMode': 'none', 'Memory': 128 * 1024 * 1024,
                                      'PidsLimit': 64, 'CpuPeriod': 100000, 'CpuQuota': 50000}})
    identity = raw['Id']
    require(re.fullmatch(r'[0-9a-f]{64}', identity) is not None,
            'direct compatibility API created an exact container identity')
    api_request('/v1.41/containers/' + identity + '/start', 204)
    leaf = require_placement(raw_name, tracked)
    require(leaf not in generic_leaves, 'raw HTTP deployment has its own delegated cgroup')
    generic_leaves.add(leaf)
    # No cgroup_parent in the service definition: this is an engine acceptance
    # gate, not a demonstration of the documented explicit-parent workaround.
    document = {'services': {'probe': {'image': image, 'labels': {LABEL: token},
                'mem_limit': '128m', 'cpus': 0.5, 'pids_limit': 64,
                'network_mode': 'none', 'entrypoint': ['/bin/sh'],
                'command': ['-c', 'while :; do sleep 60; done']}}}
    filename = base / 'compose-generic.json'
    filename.write_text(json.dumps(document))
    compose = docker + ['compose', '--project-name', name + '-generic', '--file', str(filename)]
    try:
        run(compose + ['up', '--detach'], 180, environment=env)
        containers = run(compose + ['ps', '--quiet', 'probe'], environment=env).splitlines()
        require(len(containers) == 1 and re.fullmatch(r'[0-9a-f]{12,64}', containers[0]) is not None,
                'native Compose uses the selected managed API without a cgroup parent')
        leaf = require_placement(containers[0], tracked)
        require(leaf not in generic_leaves, 'Compose receives its own delegated cgroup')
    finally:
        run(compose + ['down', '--timeout', '5'], 90, environment=env)


def exercise_cgroup_modes_and_pod(image, name, token, created, tracked):
    env = generic_environment()
    podman = ['/usr/bin/podman', '--remote', '--url=unix://' + str(SOCKET)]
    limits = ['--memory', '128m', '--pids-limit', '64', '--cpus', '0.5']
    command = ['--entrypoint', '/bin/sh', image, '-c', 'while :; do sleep 60; done']
    no_conmon = name + '-no-conmon'
    created.append(('container', no_conmon))
    run(podman + ['create', '--name', no_conmon, '--label', LABEL + '=' + token,
                  '--network', 'none', '--cgroups=no-conmon', *limits, *command],
        environment=env)
    run(podman + ['start', no_conmon], environment=env)
    require_placement(no_conmon, tracked)

    # The infra image is the approved, locally built fixture; never pull an
    # unrelated pause image. The pod has no published ports or external network.
    pod, infra = name + '-pod', name + '-infra'
    created.append(('pod', pod))
    run(podman + ['pod', 'create', '--name', pod, '--label', LABEL + '=' + token,
                  '--network', 'none', '--infra-name', infra, '--infra-image', image,
                  '--infra-command', '/bin/sleep 900'], environment=env)
    members = [name + '-pod-one', name + '-pod-two']
    for member in members:
        # The pod owns its infra and members; the unique pod name is the only
        # cleanup authority. Do not separately remove unrelated containers.
        run(podman + ['create', '--name', member, '--label', LABEL + '=' + token,
                      '--pod', pod, *limits, *command], environment=env)
    run(podman + ['pod', 'start', pod], environment=env)
    require_kernel_identity(infra, tracked, pod_member=True)
    leaves = [require_placement(member, tracked, pod_member=True) for member in members]
    require(len(set(leaves)) == len(members), 'pod members retain independent workload cgroups')
    namespaces = [run(podman + ['exec', member, 'readlink', '/proc/self/ns/net'],
                      environment=env) for member in members]
    require(re.fullmatch(r'net:\[[0-9]+\]', namespaces[0]) is not None
            and namespaces[0] == namespaces[1], 'pod members share the intended network namespace')


def nonoperator_probe() -> None:
    group = grp.getgrnam('devops')
    require(os.geteuid() != 0 and group.gr_gid not in {*os.getgroups(), os.getegid()},
            'negative control is a non-root account outside devops')
    require(unit_state('podman-devops.socket').get('ActiveState') == 'active',
            'API socket unit is active during authorization test')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(3)
        try:
            conn.connect(str(SOCKET))
        except OSError as exc:
            require(exc.errno in (errno.EACCES, errno.EPERM),
                    'nonoperator API connection is denied, not merely unavailable')
        else:
            raise RuntimeError('nonoperator unexpectedly connected to the managed API')


def exercise(image: str, *, network_exercise: bool = False) -> None:
    token = uuid.uuid4().hex[:20]
    name, tag = 'x-smoke-' + token, 'localhost/x-smoke:' + token
    created = []
    tracked_cgroups = set()
    cleanup_errors = []
    compose = None
    scratch = tempfile.TemporaryDirectory(prefix='x-container-smoke-')
    base = Path(scratch.name)
    workspace = None
    try:
        run([PODMAN, 'pull', image], 900)
        run([PODMAN, 'volume', 'create', '--label', LABEL + '=' + token, name]); created.append(('volume', name))
        run([PODMAN, 'network', 'create', '--label', LABEL + '=' + token, name]); created.append(('network', name))
        run([PODMAN, 'create', '--name', name, '--label', LABEL + '=' + token,
             '--cgroup-parent', CGROUP_PARENT, '--memory', '128m', '--pids-limit', '64', '--cpus', '0.5',
             '--network', name, '--volume', name + ':/smoke-data', '--restart=unless-stopped', '--user', '0:0',
             '--entrypoint', '/bin/sh', image, '-c', 'while :; do sleep 60; done'])
        created.append(('container', name))
        run([PODMAN, 'start', name])
        require_limits(name)
        run([PODMAN, 'exec', name, '/bin/sh', '-c', 'printf acceptance > /smoke-data/probe'])
        require(run([DOCKER, 'exec', name, '/bin/sh', '-c', 'cat /smoke-data/probe']) == 'acceptance',
                'Podman and Docker operate on the same container and named volume')
        run([PODMAN, 'stop', '--time', '5', name]); run([DOCKER, 'start', name])
        if network_exercise:
            exercise_network(image, name, token, created)
        (base / 'Containerfile').write_text(
            'FROM ' + image + '\nUSER 0:0\nRUN printf built > /x-smoke && '
            'mkdir -p /smoke-state /smoke-input /smoke-secrets && touch /smoke-secrets/probe\n')
        run([PODMAN, 'build', '--label', LABEL + '=' + token, '--tag', tag, str(base)], 900)
        created.append(('image', tag))
        require(run([DOCKER, 'run', '--rm', tag, '/bin/sh', '-c', 'cat /x-smoke']) == 'built',
                'remote Podman build uploads a local context and Docker runs its result')
        # Reproduce the managed-service deployment shape, including a non-root
        # keep-id mapping, immutable root filesystem, API-uploaded test secret,
        # named writable state, and explicitly shared read-only host input.
        workspace = tempfile.TemporaryDirectory(prefix=name + '-', dir=POOL / 'workspace')
        shared = Path(workspace.name)
        os.chmod(shared, 0o2750)
        require(shared.stat().st_gid == grp.getgrnam('devops').gr_gid,
                'shared workspace inherits the managed operator group')
        source = shared / 'probe'
        source.write_text(token + '\n', encoding='ascii')
        source.chmod(0o640)
        secret, state, hardened = name + '-secret', name + '-state', name + '-hardened'
        run([PODMAN, 'secret', 'create', '--label', LABEL + '=' + token, secret, '-'],
            input_data=token)
        created.append(('secret', secret))
        run([PODMAN, 'volume', 'create', '--label', LABEL + '=' + token, state])
        created.append(('volume', state))
        run([PODMAN, 'create', '--name', hardened, '--label', LABEL + '=' + token,
             '--pull=never', '--userns=keep-id:uid=10001,gid=10001', '--user=10001:10001',
             '--memory', '128m', '--pids-limit', '64', '--cpus', '0.5',
             '--read-only', '--read-only-tmpfs=false', '--cap-drop=ALL', '--security-opt=no-new-privileges',
             '--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777',
             '--tmpfs=/run:rw,noexec,nosuid,nodev,size=16m,mode=0755',
             '--volume', state + ':/smoke-state:Z,U',
             '--mount', f'type=bind,src={shared},dst=/smoke-input,ro=true',
             '--secret', secret + ',type=mount,target=/smoke-secrets/probe,uid=10001,gid=10001,mode=0400',
             '--network', name, '--entrypoint', '/bin/sh', tag, '-c', 'while :; do sleep 60; done'])
        created.append(('container', hardened))
        run([PODMAN, 'start', hardened])
        require(run([PODMAN, 'exec', hardened, 'id', '-u']) == '10001' and
                run([PODMAN, 'exec', hardened, 'id', '-g']) == '10001',
                'service workload runs with the requested non-root UID and GID')
        require_placement(hardened, tracked_cgroups)
        require(run([PODMAN, 'exec', hardened, 'cat', '/smoke-secrets/probe']) == token,
                'API-uploaded file secret is readable by its designated non-root user')
        require(run([PODMAN, 'exec', hardened, 'cat', '/smoke-input/probe']) == token,
                'operator-owned group-readable workspace bind is visible to the engine')
        run([PODMAN, 'exec', hardened, '/bin/sh', '-c', 'printf state > /smoke-state/probe'])
        require(run([PODMAN, 'exec', hardened, 'cat', '/smoke-state/probe']) == 'state',
                'non-root workload writes to its own named volume')
        require(run([PODMAN, 'exec', hardened, '/bin/sh', '-c',
                     'if printf x > /smoke-input/probe 2>/dev/null; then exit 1; fi']) == '',
                'workspace input is read-only inside the workload')
        require(source.read_text(encoding='ascii') == token + '\n', 'host fixture remains unchanged')
        document = {'services': {'probe': {'image': tag, 'labels': {LABEL: token},
                    'cgroup_parent': CGROUP_PARENT, 'mem_limit': '128m', 'cpus': 0.5, 'pids_limit': 64,
                    'entrypoint': ['/bin/sh'], 'command': ['-c', 'while :; do sleep 60; done']}}}
        filename = base / 'compose.json'; filename.write_text(json.dumps(document))
        compose = [DOCKER, 'compose', '--project-name', name, '--file', str(filename)]
        run(compose + ['up', '--detach'], 180)
        containers = run(compose + ['ps', '--quiet', 'probe']).splitlines()
        require(len(containers) == 1 and re.fullmatch(r'[0-9a-f]{12,64}', containers[0]) is not None,
                'Docker Compose deploys to the shared rootless engine')
        require_limits(containers[0])
        exercise_generic_clients(tag, name, token, created, base, tracked_cgroups)
        exercise_cgroup_modes_and_pod(tag, name, token, created, tracked_cgroups)
    finally:
        if compose is not None:
            try:
                run(compose + ['down', '--timeout', '5'], 90)
            except Exception as exc:
                cleanup_errors.append(str(exc))
        for kind, resource in reversed(created):
            try:
                if kind == 'container':
                    run([PODMAN, 'rm', '--force', '--ignore', resource])
                elif kind == 'pod':
                    run([PODMAN, 'pod', 'rm', '--force', '--ignore', resource])
                else:
                    run([PODMAN, kind, 'rm', resource])
            except Exception as exc:
                cleanup_errors.append(str(exc))
        if workspace is not None:
            workspace.cleanup()
        scratch.cleanup()
        try:
            wait_cgroup_cleanup(tracked_cgroups)
        except Exception as exc:
            cleanup_errors.append(str(exc))
        if cleanup_errors:
            print('CLEANUP FAILURE; inspect only test prefix ' + name, file=sys.stderr)
            for error in cleanup_errors:
                print(error, file=sys.stderr)
            raise RuntimeError('acceptance cleanup was incomplete')
        print('PASS: temporary test objects and tracked workload cgroups removed; pulled base image intentionally retained')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require-incus', action='store_true')
    parser.add_argument('--expect-nonoperator', action='store_true',
                        help='negative API authorization test from an unrelated non-root account')
    parser.add_argument('--exercise', action='store_true')
    parser.add_argument('--network-exercise', action='store_true',
                        help='also test concurrent bridge, DNS, loopback TCP and network-none workloads; image must contain Python 3')
    parser.add_argument('--image', help='approved fully qualified image@sha256:digest, containing /bin/sh and basic tools')
    args = parser.parse_args()
    if args.exercise and (not args.image or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./:-]*/[A-Za-z0-9_./:-]+@sha256:[a-fA-F0-9]{64}', args.image)):
        parser.error('--exercise requires an approved fully qualified --image pinned by sha256 digest')
    if args.image and not args.exercise:
        parser.error('--image is only used with --exercise')
    if args.network_exercise and not args.exercise:
        parser.error('--network-exercise requires --exercise and an approved Python 3 image')
    if args.expect_nonoperator:
        if args.exercise or args.require_incus:
            parser.error('--expect-nonoperator is a separate negative control')
        nonoperator_probe()
        return 0
    readonly(args.require_incus)
    if args.exercise:
        exercise(args.image, network_exercise=args.network_exercise)
    return 0


if __name__ == '__main__':
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda sig, _frame: sys.exit(128 + sig))
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print('FAIL: ' + str(exc), file=sys.stderr)
        sys.exit(1)
