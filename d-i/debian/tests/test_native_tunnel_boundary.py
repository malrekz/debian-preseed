"""Native TUN namespace boundary in the approved disposable guest only.

This fixture creates no WAN veth, route or socket in the host namespace.
It deliberately exercises the real kernel descriptor and namespace contract;
the production SOCKS engine and broker handoff are separate acceptance gates.
"""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import array
import os
import pwd
import select
import shutil
import socket
import subprocess
import tempfile
import unittest

from fixture_render import rendered_path_text

SEED = Path(__file__).resolve().parents[1]
APP = r'''
import array, errno, os, socket
channel = socket.socket(fileno=int(__import__('sys').argv[1]))
fd = os.open('/proc/self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
try:
    channel.sendmsg([b'namespace'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                     array.array('i', [fd]))])
finally:
    os.close(fd)
if channel.recv(1) != b'S': raise SystemExit(2)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as packet:
    packet.sendto(b'isolated-tun', ('192.0.2.9', 3478))
channel.send(b'written')
if channel.recv(1) != b'C': raise SystemExit(3)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as packet:
    try:
        packet.sendto(b'no-fallback', ('192.0.2.9', 3478))
    except OSError as exc:
        if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH):
            raise
    else:
        raise SystemExit(4)
channel.send(b'closed')
'''
DRIVER = r'''
import std/[os, posix, strutils]
import tunnel_boundary

proc nativePoll(fd: cint; milliseconds: cint): cint
  {.importc: "tb_fixture_poll", nodecl.}
proc cannotEnter(fd: cint): cint
  {.importc: "tb_fixture_no_enter", nodecl.}

{.emit: """
#include <errno.h>
#include <poll.h>
#include <sched.h>
static int tb_fixture_poll(int fd, int milliseconds) {
    struct pollfd p = {fd, POLLIN, 0};
    int rc = poll(&p, 1, milliseconds);
    return rc == 1 && (p.revents & POLLIN) ? 1 : 0;
}
static int tb_fixture_no_enter(int fd) {
    return setns(fd, CLONE_NEWNET) < 0 && errno == EPERM;
}
""".}

let args = commandLineParams()
if args.len != 1: quit(2)
if args[0] == "invalid":
  let host = posix.open("/proc/self/ns/net", O_RDONLY or O_CLOEXEC)
  if host < 3: quit(3)
  var refused = false
  try: discard createEgressNamespace(host)
  except ValueError: refused = true
  discard posix.close(host)
  if not refused: quit(4)
  quit(0)

let app = cint(parseInt(args[0]))
let egress = createEgressNamespace(app)
let tun = attachApplicationTun(app, egress, "198.18.0.2", 1500)
dropTunnelCapabilities()
if cannotEnter(app) != 1: quit(5)
discard posix.close(app)
discard posix.close(egress)
stdout.writeLine("ready")
stdout.flushFile()
var packet: array[65536, byte]
if nativePoll(tun, 5000) != 1: quit(6)
# No external connection is made. Read the actual L3 UDP packet emitted by
# the application in the other namespace, and validate its dynamic address.
let n = posix.read(tun, addr packet[0], packet.len)
if n < 28 or packet[0] shr 4 != 4 or packet[9] != 17: quit(7)
let header = int(packet[0] and 15) * 4
if header < 20 or n != header + 8 + 12: quit(8)
if packet[16] != 192'u8 or packet[17] != 0'u8 or packet[18] != 2'u8 or packet[19] != 9'u8 or
    packet[header+2] != 13'u8 or packet[header+3] != 150'u8: quit(9)
for i, ch in "isolated-tun":
  if packet[header+8+i] != byte(ord(ch)): quit(10)
discard posix.close(tun)
stdout.writeLine("closed")
stdout.flushFile()
'''


class NativeTunnelBoundary(unittest.TestCase):
    def test_isolated_egress_and_tun_lifetime(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in
               ('nim', 'gcc', 'unshare', 'python3')):
            self.skipTest('requires packaged native compiler and namespace tools')
        if not Path('/dev/net/tun').is_char_device():
            self.skipTest('approved fixture lacks a private TUN device')
        identity = {}
        if os.getuid() == 0:
            account = pwd.getpwnam('nobody')
            identity = dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[])
        with tempfile.TemporaryDirectory(prefix='native-tun-boundary-') as name:
            work = Path(name)
            work.chmod(0o755)
            source = SEED / 'tests/fixtures/tunnel_boundary.nim'
            (work / 'tunnel_boundary.nim').write_text(rendered_path_text(
                source.read_text(encoding='utf-8')), encoding='utf-8')
            (work / 'driver.nim').write_text(DRIVER, encoding='utf-8')
            env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(work),
                   'TMPDIR': str(work), 'TMP': str(work), 'TEMP': str(work)}
            binary = work / 'driver'
            build = subprocess.run(['/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath', '--mm:arc',
                '--threads:off', '-d:release', '--passC:-D_GNU_SOURCE',
                '--warningAsError:CStringConv:on', '--warningAsError:Spacing:on',
                '--warningAsError:UnusedImport:on', '--nimcache:' + str(work / 'cache'),
                '--out:' + str(binary), str(work / 'driver.nim')],
                env=env, cwd=work, capture_output=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stderr.decode(errors='replace'))
            invalid = subprocess.run([str(binary), 'invalid'], env=env, cwd=work,
                                     capture_output=True, timeout=5, **identity)
            self.assertEqual(invalid.returncode, 0, invalid.stderr)
            # SCM_RIGHTS avoids a PID/path lookup across the UID mapping.
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            app = driver = None
            namespace = None
            try:
                parent.settimeout(8)
                app = subprocess.Popen(['/usr/bin/unshare', '--user', '--map-current-user',
                    '--net', '--', '/usr/bin/python3', '-IB', '-c', APP, str(child.fileno())],
                    pass_fds=(child.fileno(),), cwd=work, env=env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE, **identity)
                child.close()
                msg, ancillary, flags, _ = parent.recvmsg(64, socket.CMSG_SPACE(16),
                                                          socket.MSG_CMSG_CLOEXEC)
                self.assertEqual(msg, b'namespace')
                received = []
                for level, kind, value in ancillary:
                    if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                        fds = array.array('i')
                        fds.frombytes(value[:len(value) - len(value) % fds.itemsize])
                        received.extend(fds)
                try:
                    self.assertFalse(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
                    self.assertEqual(len(received), 1)
                    namespace = received.pop()
                finally:
                    for fd in received:
                        os.close(fd)
                driver = subprocess.Popen([str(binary), str(namespace)], pass_fds=(namespace,),
                    env=env, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, **identity)
                def line():
                    self.assertTrue(select.select([driver.stdout], [], [], 8)[0],
                                    'native owner readiness deadline')
                    return driver.stdout.readline()
                self.assertEqual(line(), b'ready\n')
                parent.send(b'S')
                self.assertEqual(parent.recv(32), b'written')
                self.assertEqual(line(), b'closed\n')
                self.assertEqual(driver.wait(timeout=5), 0)
                parent.send(b'C')
                self.assertEqual(parent.recv(32), b'closed')
                self.assertEqual(app.wait(timeout=5), 0)
            finally:
                parent.close()
                child.close()
                if namespace is not None:
                    os.close(namespace)
                for process in (driver, app):
                    if process is not None:
                        if process.poll() is None:
                            process.kill()
                        process.wait(timeout=5)
                        for stream in (process.stdout, process.stderr):
                            if stream is not None:
                                stream.close()

    def test_native_relay_projection_and_engine_contract(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc')):
            self.skipTest('requires packaged native compiler')
        native = SEED / 'scripts/native'
        modules = {
            'networking/managed_network_transport.nim': 'managed_network_transport.nim',
            'networking/managed_network_proxy.nim': 'managed_network_proxy.nim',
            'networking/managed_network_firewall.nim': 'managed_network_firewall.nim',
            'networking/managed_network_veth_tuning.nim': 'managed_network_veth_tuning.nim',
            'core/sandbox_process.nim': 'native_sandbox_process.nim',
            'core/deadlines.nim': 'native_deadlines.nim',
            'security/trusted_paths.nim': 'native_trusted_paths.nim',
            'ipc/seqpacket.nim': 'native_seqpacket.nim',
        }
        driver = r'''
import std/[os, posix]
import managed_network_transport, managed_network_proxy, managed_network_firewall
import managed_network_veth_tuning, native_trusted_paths
import native_sandbox_process, native_seqpacket, native_deadlines

# Cancellation wins over simultaneous readiness and must not consume
# either packet or close any borrowed descriptor.
block:
  var channel = socketPair()
  var stop = socketPair()
  try:
    doAssert posix.write(channel[0], "r".cstring, 1) == 1
    doAssert posix.write(stop[0], "s".cstring, 1) == 1
    var value: char
    let deadline = deadlineAfter(5000)
    doAssert receivePacket(channel[1],addr value,1,deadline,@[stop[1]]) == -1
    doAssert receivePacket(channel[1],addr value,1,deadline) == 1 and value == 'r'
    doAssert receivePacket(stop[1],addr value,1,deadline) == 1 and value == 's'
    closeOwned(stop[0])
    doAssert receivePacket(channel[1],addr value,1,deadline,@[stop[1]]) == -1
    doAssert remainingMillis(deadline) > 0
  finally:
    for fd in mitems(channel): closeOwned(fd)
    for fd in mitems(stop): closeOwned(fd)

# Exercise the exact production HEV configuration, SOCKS authentication,
# relay identity, denied tuple and TUN address allocation contracts.
doAssert systemOwnerUid("/usr") == 0
doAssert transportSelfTest()
doAssert firewallSelfTest()
doAssert proxySelfTest()
doAssert tunnelSlotSelfTest()
if paramCount() != 0: quit(2)
'''
        with tempfile.TemporaryDirectory(prefix='native-tunnel-contract-') as name:
            work = Path(name)
            for source, destination in modules.items():
                (work / destination).write_text(rendered_path_text(
                    (native / source).read_text(encoding='utf-8')), encoding='utf-8')
            (work / 'driver.nim').write_text(driver, encoding='utf-8')
            binary = work / 'driver'
            env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(work),
                   'TMPDIR': str(work), 'TMP': str(work), 'TEMP': str(work)}
            build = subprocess.run(['/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath', '--mm:arc',
                '--threads:off', '-d:release', '--assertions:on', '--passC:-D_GNU_SOURCE',
                '--warningAsError:CStringConv:on', '--warningAsError:Spacing:on',
                '--warningAsError:UnusedImport:on', '--nimcache:' + str(work / 'cache'),
                '--out:' + str(binary), str(work / 'driver.nim')],
                env=env, cwd=work, capture_output=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stderr.decode(errors='replace'))
            result = subprocess.run([str(binary)], env=env, cwd=work,
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
