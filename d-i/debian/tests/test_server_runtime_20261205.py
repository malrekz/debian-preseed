"""Server runtime fixtures: no installed services, real networks or engines."""
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import ast
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile
import unittest

RUNTIME = Path(__file__).resolve().parents[1] / 'hooks/target/usr/local'


def selected(path, names, namespace=None, *, source=None):
    """Compile exactly the named function definitions; never import a target."""
    code = (RUNTIME / path).read_text() if source is None else source
    tree = ast.parse(code)
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    if len(nodes) != len(names) or {node.name for node in nodes} != set(names):
        raise AssertionError('server fixture function inventory changed')
    future = ast.ImportFrom(module='__future__', names=[ast.alias(name='annotations')], level=0)
    scope = dict(namespace or {})
    exec(compile(ast.fix_missing_locations(ast.Module(body=[future, *nodes], type_ignores=[])),
                 str(RUNTIME / path), 'exec'), scope)
    return scope


class ServerRuntimeFixtures(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='server-contract-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_controller_rejects_ambiguous_documents_archive_paths_and_roles(self):
        module = selected('libexec/server/installer-serverctl.py.tmpl',
                          {'json_document', 'relative', 'selected_server_roles'},
                          {'json': json, 'ROLES': {'server/devops': (), 'server/technitium': ()},
                           'SELECTED_ROLES': ('server/devops', 'server/technitium')})
        self.assertEqual(module['json_document'](b'{"nested":{"n":1}}'), {'nested': {'n': 1}})
        for raw in (b'{"x":1,"x":2}', b'{"a":{"x":1,"x":2}}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                module['json_document'](raw)
        self.assertEqual(module['relative']('././share/bin/tool'), 'share/bin/tool')
        for path in ('', '/etc/passwd', '../escape', 'a//b', 'a/./b', 'a/../b', 'a\\b', 'x\nz', 'x' * 241):
            with self.subTest(path=path), self.assertRaises(ValueError):
                module['relative'](path)
        self.assertEqual(module['selected_server_roles'](), ['server/devops', 'server/technitium'])
        for roles in ((), ('server/devops', 'server/devops'), ('desktop',)):
            module['SELECTED_ROLES'] = roles
            with self.assertRaises(ValueError):
                module['selected_server_roles']()

    def test_incus_elf_dependencies_are_data_only_and_bounded(self):
        inspect = selected('lib/server/technitium_incus.py.tmpl', {'elf_dependencies'},
                           {'struct': struct, 're': re})['elf_dependencies']
        self.assertEqual(inspect(b'fixture script'), ([], None))
        image = bytearray(1024)
        image[:7] = b'\x7fELF\x02\x01\x01'
        struct.pack_into('<H', image, 18, 62)
        struct.pack_into('<Q', image, 32, 64)
        struct.pack_into('<HH', image, 54, 56, 3)
        interpreter = b'/lib64/ld-linux-x86-64.so.2\0'
        names = b'libc.so.6\0'
        struct.pack_into('<IIQQQQQQ', image, 64, 1, 0, 0, 0x400000, 0, len(image), len(image), 0)
        struct.pack_into('<IIQQQQQQ', image, 120, 2, 0, 256, 0, 0, 64, 64, 0)
        struct.pack_into('<IIQQQQQQ', image, 176, 3, 0, 384, 0, 0, len(interpreter), len(interpreter), 0)
        for index, (tag, value) in enumerate(((1, 0), (5, 0x400000 + 448), (10, len(names)), (0, 0))):
            struct.pack_into('<qQ', image, 256 + 16 * index, tag, value)
        image[384:384 + len(interpreter)] = interpreter
        image[448:448 + len(names)] = names
        self.assertEqual(inspect(bytes(image)), (['libc.so.6'], '/lib64/ld-linux-x86-64.so.2'))
        variants = [image[:63]]
        for offset, raw in ((18, b'\x03\0'), (32, struct.pack('<Q', 999999)),
                            (448, b'../bad.so\0'), (384, b'/bad')):
            changed = bytearray(image)
            changed[offset:offset + len(raw)] = raw
            variants.append(changed)
        for bad in variants:
            with self.assertRaises(ValueError):
                inspect(bytes(bad))

    def test_dns_preflight_rejects_busy_or_malformed_synthetic_socket_tables(self):
        inspect = selected('libexec/server/technitium-preflight.py.tmpl',
                           {'require_port_available'})['require_port_available']
        header = b'sl local_address rem_address st\n'
        for name in ('tcp', 'udp', 'tcp6', 'udp6'):
            (self.root / name).write_bytes(header)
        inspect(self.root, True)
        (self.root / 'tcp').write_bytes(header + b'0: 00000000:0035 00000000:0000 01\n')
        inspect(self.root, True)
        for name in ('tcp', 'udp', 'tcp6', 'udp6'):
            path = self.root / name
            for record in (b'0: 00000000:0035 00000000:0000 0A\n',
                           b'bad row\n', b'x' * 4097, b'0: 00000000:10000 0 00\n'):
                with self.subTest(name=name, record=record[:40]):
                    path.write_bytes(header + record)
                    with self.assertRaises((ValueError, IndexError)):
                        inspect(self.root, True)
            path.write_bytes(header)
        (self.root / 'udp6').unlink()
        (self.root / 'tcp6').unlink()
        inspect(self.root, False)
        with self.assertRaises(FileNotFoundError):
            inspect(self.root, True)

    def test_headless_codex_path_identity_rejects_links_and_wrong_types(self):
        direct = selected('bin/server/codex.tmpl', {'direct'},
                          {'Path': Path, 'os': os, 'stat': stat})['direct']
        path = self.root / 'file'
        path.write_bytes(b'fixture')
        self.assertEqual(direct(path, owner=os.getuid()).st_size, 7)
        self.assertTrue(stat.S_ISDIR(direct(self.root, directory=True).st_mode))
        with self.assertRaises(ValueError):
            direct(path, owner=os.getuid() + 1)
        link = self.root / 'symbolic'
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            direct(link)
        os.link(path, self.root / 'alias')
        with self.assertRaises(ValueError):
            direct(path)
        with self.assertRaises(ValueError):
            direct(self.root, directory=False)
        with self.assertRaises(ValueError):
            direct(Path('relative'))

    def job_functions(self):
        path = 'libexec/server/ci-github-job-start.sh.tmpl'
        source = (RUNTIME / path).read_text().split("<<'PY'\n", 1)[1].rsplit('\nPY\n', 1)[0]
        return selected(path, {'directory', 'public'}, {'os': os, 'stat': stat}, source=source)

    def test_github_job_directories_reject_unsafe_metadata(self):
        module = self.job_functions()
        directory = self.root / 'private'
        fd = module['directory'](directory, create=True)
        try:
            self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode), 0o700)
        finally:
            os.close(fd)
        directory.chmod(0o755)
        with self.assertRaises(ValueError):
            module['directory'](directory)
        alias = self.root / 'alias'
        alias.symlink_to(directory, target_is_directory=True)
        with self.assertRaises(OSError):
            module['directory'](alias)

    @unittest.skipUnless(os.getuid() == 0, 'root-owned synthetic job policy required')
    def test_github_job_public_policy_reads_only_trusted_regular_files(self):
        public = self.job_functions()['public']
        policy = self.root / 'policy'
        policy.write_bytes(b'fixture')
        policy.chmod(0o644)
        self.assertEqual(public(policy), b'fixture')
        policy.chmod(0o666)
        with self.assertRaises(ValueError):
            public(policy)
        policy.chmod(0o644)
        os.link(policy, self.root / 'alias')
        with self.assertRaises(ValueError):
            public(policy)
        (self.root / 'alias').unlink()
        policy.write_bytes(b'x' * 16385)
        with self.assertRaises(ValueError):
            public(policy)
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            public(fifo)

    def stub(self, name, source):
        path = self.root / name
        path.write_text('#!/usr/bin/python3 -I\n' + source)
        path.chmod(0o755)
        return path

    def shell(self, source, argv=(), env=None):
        return subprocess.run(['/bin/sh', '-eu', '-c', source, 'fixture', *argv],
                              cwd=self.root, env={'PATH': str(self.root) + ':/usr/bin:/bin',
                                                  'HOME': str(self.root), 'LC_ALL': 'C',
                                                  'FIXTURE_ROOT': str(self.root), **(env or {})},
                              capture_output=True, text=True, timeout=5)

    def test_ci_runner_control_checks_identity_action_and_fixed_engine_arguments(self):
        source = (RUNTIME / 'libexec/server/ci-runners-control').read_text()
        policy = self.root / 'ci-runners'
        policy.mkdir()
        (policy / 'admin.conf').write_text('primary_uid=1000\n')
        self.stub('id', 'print(0)\n')
        self.stub('getent', 'import sys\nsys.exit(0 if sys.argv[1:] in (["passwd","ci-github"],["passwd","ci-gitlab"]) else 1)\n')
        self.stub('runuser', 'import json,sys\nprint(json.dumps(sys.argv[1:]))\n')
        for token, value in {'DIR_ETC': str(self.root), 'DIR_SERVER_GITHUB': '/fixture/github',
                             'DIR_SERVER_GITLAB': '/fixture/gitlab', 'DIR_USR_SBIN': str(self.root),
                             'DIR_USR_BIN': '/usr/bin', 'DIR_BIN': '/bin'}.items():
            source = source.replace('__INSTALLER_PATH_' + token + '__', value)
        self.assertNotIn('__INSTALLER_', source)
        for provider, uid in (('github', '2101'), ('gitlab', '2102')):
            result = self.shell(source, (provider, 'logs', 'fixture-name'), {'PKEXEC_UID': '1000'})
            self.assertEqual(result.returncode, 0, result.stderr)
            args = json.loads(result.stdout)
            self.assertEqual(args[:5], ['-u', 'ci-' + provider, '--', 'env', '-i'])
            self.assertIn('XDG_RUNTIME_DIR=/run/user/' + uid, args)
            self.assertEqual(args[-8:], ['/usr/bin/podman', '--remote', '--url',
                                        'unix:///run/user/' + uid + '/podman/podman.sock',
                                        'logs', '--tail', '200', 'fixture-name'])
        for argv, uid in ((('github', 'status'), '1001'), (('unknown', 'status'), '1000'),
                          (('github', 'exec'), '1000'), (('github', 'logs', '--all'), '1000'),
                          (('github', 'ps', 'extra'), '1000')):
            result = self.shell(source, argv, {'PKEXEC_UID': uid})
            self.assertEqual(result.returncode, 64, result.stderr)
            self.assertEqual(result.stdout, '')

    def test_ci_runner_user_wrapper_forwards_literal_arguments_only_to_fixed_helper(self):
        source = (RUNTIME / 'bin/server/ci-runners').read_text()
        directory = self.root / 'libexec/server'
        directory.mkdir(parents=True)
        helper = directory / 'ci-runners-control'
        helper.write_text('fixture only\n')
        helper.chmod(0o755)
        self.stub('pkexec', 'import json,sys\nprint(json.dumps(sys.argv[1:]))\n')
        source = source.replace('__INSTALLER_PATH_DIR_USR_LOCAL__', str(self.root))
        source = source.replace('__INSTALLER_PATH_DIR_USR__/bin/pkexec', str(self.root / 'pkexec'))
        self.assertNotIn('__INSTALLER_', source)
        result = self.shell(source, ('gitlab', 'logs', 'literal;not-a-command'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [str(helper), 'gitlab', 'logs', 'literal;not-a-command'])
        helper.unlink()
        self.assertEqual(self.shell(source, ('github', 'status')).returncode, 69)

    def test_dns_guest_init_dispatches_only_fixture_network_and_unprivileged_child(self):
        source = (RUNTIME / 'lib/server/technitium-init.sh.tmpl').read_text()
        private = self.root / 'private'
        private.mkdir()
        acl = private / 'recursion-acl'
        acl.write_text('192.0.2.0/24\n')
        logger = ('import json,os,sys\nfrom pathlib import Path\n'
                  'with (Path(os.environ["FIXTURE_ROOT"])/"calls").open("a") as out:\n'
                  ' out.write(json.dumps([Path(sys.argv[0]).name,*sys.argv[1:]])+"\\n")\n')
        self.stub('ip', logger)
        self.stub('tini', logger)
        source = source.replace('PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'PATH=' + str(self.root) + ':/usr/bin:/bin')
        source = source.replace('exec /usr/bin/tini ', 'exec ' + str(self.root / 'tini') + ' ')
        values = {'INSTALLER_PATH_DIR_SERVER_DNS_GUEST_CONFIG': str(self.root / 'config'),
                  'INSTALLER_PATH_DIR_SERVER_DNS_GUEST_APP': str(self.root / 'app'),
                  'INSTALLER_PATH_DIR_SERVER_DNS_GUEST_PRIVATE': str(private),
                  'INSTALLER_TECHNITIUM_INCUS_IPV4_CIDR': '192.0.2.1/24',
                  'INSTALLER_TECHNITIUM_INCUS_IPV4_ADDRESS': '192.0.2.2',
                  'INSTALLER_TECHNITIUM_INCUS_IPV6_CIDR': '2001:db8::1/64',
                  'INSTALLER_TECHNITIUM_INCUS_IPV6_ADDRESS': '2001:db8::2'}
        for key, value in values.items():
            source = source.replace('__' + key + '__', value)
        self.assertNotIn('__INSTALLER_', source.replace('__INSTALLER_IPV6_ENABLE__', 'false'))
        for ipv6 in ('false', 'true'):
            result = self.shell(source.replace('__INSTALLER_IPV6_ENABLE__', ipv6))
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = [json.loads(line) for line in (self.root / 'calls').read_text().splitlines()]
            self.assertEqual(calls[:4], [['ip','link','set','lo','up'], ['ip','link','set','eth0','up'],
                                         ['ip','address','add','192.0.2.2/24','dev','eth0'],
                                         ['ip','route','add','default','via','192.0.2.1']])
            self.assertEqual(len(calls), 7 if ipv6 == 'true' else 5)
            if ipv6 == 'true':
                self.assertEqual(calls[4:6], [['ip','-6','address','add','2001:db8::2/64','dev','eth0'],
                                              ['ip','-6','route','add','default','via','2001:db8::1']])
            self.assertEqual(calls[-1][:4], ['tini','-g','--','/usr/bin/setpriv'])
            self.assertIn('--reuid=2103', calls[-1])
            self.assertIn('--bounding-set=-all', calls[-1])
            self.assertIn('--no-new-privs', calls[-1])
            self.assertEqual(calls[-1][-2:], ['--portable-app','--stop-if-bind-fails'])
            (self.root / 'calls').unlink()
        acl.write_text('invalid; command\n')
        self.assertNotEqual(self.shell(source.replace('__INSTALLER_IPV6_ENABLE__', 'false')).returncode, 0)
        self.assertFalse((self.root / 'calls').exists())
