"""Rootless design regressions; no account, systemd, package or container mutations.

Root-only filesystem fixtures are created in a private temporary directory.
Incus HTTP behavior uses a real AF_UNIX loopback server or an in-memory API.
"""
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

from payload_fixture import source_exists as payload_source_exists, source_is_file as payload_source_is_file, source_stat as payload_source_stat
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text
import copy
import http.server
import json
import os
import grp
import pwd
import shutil
from pathlib import Path
import signal
import socket
import socketserver
import stat
import subprocess
import tempfile
import threading
import time
import tomllib
import types
import unittest
from unittest import mock

from test_environment import skip_unless_filesystem_unix_socket

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / 'hooks/target'
TEMPLATES = TARGET / 'data/config/podman/templates/devops'


def load(relative):
    path = TARGET / relative
    module = types.ModuleType('redesign_' + path.name.replace('-', '_'))
    module.__file__ = str(path)
    exec(compile(payload_read_bytes(path), str(path), 'exec'), module.__dict__)
    return module


HOST = load('usr/local/libexec/podman-devops-host')
OCI = load('usr/local/libexec/desktop/podman-devops-crun')
CLIENT = types.ModuleType('podman_client_reference')
_reference = FORKY / 'tests/fixtures/podman-devops-client-reference.py'
exec(compile(_reference.read_bytes(), str(_reference), 'exec'), CLIENT.__dict__)
MENU = load('usr/local/bin/labwc-podman-menu')
INCUS = load('usr/local/libexec/incus-host')
CONFIG = {'INCUS_MANAGED_POOL_NAME': 'local',
          'INCUS_MANAGED_POOL_PATH': '/pool/incus',
          'INCUS_MANAGED_BRIDGE_NAME': 'incusbr0',
          'INCUS_MANAGED_BRIDGE_IPV4': 'auto',
          'INCUS_MANAGED_BRIDGE_IPV6': 'none',
          'INCUS_MANAGED_WAIT_SECONDS': '60',
          'INCUS_MANAGED_RETRY_DELAY_SECONDS': '3'}


def config_text(config=None):
    return '\n'.join(f'{k}="{v}"' for k, v in (config or CONFIG).items()) + '\n'


class SubordinateIDTests(unittest.TestCase):
    def test_comments_and_numeric_identity(self):
        self.assertEqual(HOST.subid_rows('# comment\n999:131072:65536\n'), [('999', 131072, 65536)])

    def test_malformed_ranges(self):
        for raw in ('u:x:3', 'u:0:3', 'u:3:0', 'u:4294967294:2', 'u:2:3:4'):
            with self.subTest(raw=raw), self.assertRaises(HOST.Failure):
                HOST.subid_rows(raw)

    def test_new_range_is_aligned_and_disjoint(self):
        self.assertEqual(HOST.choose_subids([('other', 100000, 65536)], 999, {0, 1000}), (196608, 65536, True))

    def test_new_range_skips_real_accounts(self):
        self.assertEqual(HOST.choose_subids([], 999, {131072})[0], 196608)

    def test_existing_valid_range_is_preserved(self):
        self.assertEqual(HOST.choose_subids([('devops', 100000, 65536)], 999, {0, 999}), (100000, 65536, False))

    def test_numeric_owner_is_preserved(self):
        self.assertFalse(HOST.choose_subids([('999', 131072, 65536)], 999, {999})[2])

    def test_existing_overlap_is_fatal(self):
        with self.assertRaises(HOST.Failure):
            HOST.choose_subids([('devops', 100000, 65536), ('other', 150000, 65536)], 999, {999})

    def test_duplicate_identity_ranges_are_fatal(self):
        with self.assertRaises(HOST.Failure):
            HOST.choose_subids([('devops', 100000, 65536), ('999', 200000, 65536)], 999, {999})

    def test_small_low_or_real_account_collision_is_fatal(self):
        for row, actual in [(('devops', 10, 65536), set()), (('devops', 100000, 2), set()),
                            (('devops', 100000, 65536), {100001})]:
            with self.subTest(row=row), self.assertRaises(HOST.Failure):
                HOST.choose_subids([row], 999, actual)

    def test_range_exhaustion_is_fatal(self):
        with self.assertRaises(HOST.Failure):
            HOST.choose_subids([('other', HOST.MAX_ID - 65535, 65536)], 999, set())


class DelegatedCgroupTests(unittest.TestCase):
    def test_parent_is_derived_from_exact_service_subgroup(self):
        self.assertEqual(
            HOST.delegated_cgroup_parent('0::/system.slice/podman-devops.service/podman-api\n'),
            Path('/sys/fs/cgroup/system.slice/podman-devops.service'))
        for value in ('0::/\n', '0::/system.slice/podman-devops.service\n',
                      '0::/other.service/podman-api\n',
                      '0::/../podman-devops.service/podman-api\n',
                      '0::/podman-devops.service/.control\n',
                      '0::/podman-devops.service/podman-api\n0::/\n'):
            with self.subTest(value=value), self.assertRaises(HOST.Failure):
                HOST.delegated_cgroup_parent(value)

    def test_enables_only_missing_available_controllers(self):
        with tempfile.TemporaryDirectory() as root:
            parent = Path(root)
            (parent / 'cgroup.type').write_text('domain\n')
            (parent / 'cgroup.procs').write_text('')
            (parent / 'cgroup.controllers').write_text('cpu io memory pids cpuset\n')
            control = parent / 'cgroup.subtree_control'
            control.write_text('cpu pids\n')
            original_write = Path.write_text

            def kernel_write(path, data, *args, **kwargs):
                self.assertEqual(path, control)
                self.assertEqual(data, '+cpuset +io +memory\n')
                return original_write(path, 'cpu cpuset io memory pids\n')

            with mock.patch.object(Path, 'write_text', autospec=True, side_effect=kernel_write) as write:
                HOST.prepare_delegated_cgroups(parent)
                HOST.prepare_delegated_cgroups(parent)
                self.assertEqual(write.call_count, 1)

    def test_readonly_readiness_requires_enabled_controllers(self):
        with tempfile.TemporaryDirectory() as root:
            parent = Path(root)
            (parent / 'cgroup.type').write_text('domain\n')
            (parent / 'cgroup.procs').write_text('')
            control = parent / 'cgroup.subtree_control'
            control.write_text('cpu pids\n')
            with self.assertRaisesRegex(HOST.Failure, 'memory'):
                HOST.validate_delegated_cgroups(parent, os.geteuid())
            self.assertEqual(control.read_text(), 'cpu pids\n')
            control.write_text('cpu memory pids\n')
            HOST.validate_delegated_cgroups(parent, os.geteuid())

    def test_refuses_populated_threaded_or_missing_controller_parent(self):
        with tempfile.TemporaryDirectory() as root:
            parent = Path(root)
            control = parent / 'cgroup.subtree_control'
            for kind, members, available in (
                    ('domain threaded', '', 'cpu memory pids'),
                    ('domain', '123\n', 'cpu memory pids'),
                    ('domain', '', 'cpu pids')):
                (parent / 'cgroup.type').write_text(kind)
                (parent / 'cgroup.procs').write_text(members)
                (parent / 'cgroup.controllers').write_text(available)
                control.write_text('cpu')
                with self.subTest(kind=kind, members=members, available=available), self.assertRaises(HOST.Failure):
                    HOST.prepare_delegated_cgroups(parent)
                self.assertEqual(control.read_text(), 'cpu')


class OCICgroupAdapterTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native compiler required in the isolated guest')
    def test_native_oci_adapter_preserves_document_bytes_and_descriptor_abi(self):
        import importlib.util
        from fixture_render import rendered_path_text
        native = FORKY / 'scripts/native'
        spec = importlib.util.spec_from_file_location('oci_native_fixture',native/'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        work = self.root
        cgroup = work/'cgroups'
        parent = cgroup/OCI.CGROUP_PARENT.lstrip('/')
        parent.mkdir(parents=True)
        for leaf, data in (('cgroup.type','domain\n'),('cgroup.procs',''),
                           ('cgroup.subtree_control','cpu memory pids\n')):
            (parent/leaf).write_text(data)
        member = work/'membership'
        member.write_text('0::'+OCI.CGROUP_PARENT+'/podman-api\n')
        runtime = work/'crun-fixture'
        runtime.write_text('#!/usr/bin/python3 -I\nimport json,os,sys\n'
                           'if "FIXTURE_FD" in os.environ: os.fstat(int(os.environ["FIXTURE_FD"]))\n'
                           'print(json.dumps(sys.argv[1:]))\n')
        runtime.chmod(0o700)
        source = rendered_path_text((native/'podman-devops-crun.nim').read_text())
        for old,new in (('/usr/bin/crun',runtime),('/sys/fs/cgroup',cgroup),
                        ('/proc/self/cgroup',member),('/pool/podman/storage',work)):
            source=source.replace(json.dumps(old),json.dumps(str(new)))
        (work/'source.nim').write_text(source)
        release=compiler.build(work,'podman-crun')
        compiler.executable_admission_smoke(release,work,'podman-crun')
        compiler.appearance_smoke(release,work,'podman-crun')
        readfd,writefd=os.pipe()
        try:
            def invoke(args):
                return subprocess.run([str(release),*args],cwd=work,
                    env=dict(compiler.environment(work),FIXTURE_FD=str(readfd)),
                    pass_fds=(readfd,),capture_output=True,timeout=5)
            args=['--root','literal create','create','--bundle',str(self.bundle),self.id]
            raw=b'{ "linux": { }, "number": 123456789012345678901234567890, "process": {"args":["literal $value"]} }\n'
            self.path.write_bytes(raw);self.path.chmod(0o600)
            run=invoke(args)
            self.assertEqual(run.returncode,0,run.stderr)
            self.assertEqual(json.loads(run.stdout),args)
            expected=raw.replace(b'{ }',b'{ "cgroupsPath":"'+(OCI.CGROUP_PARENT+'/libpod-'+self.id).encode()+b'"}',1)
            self.assertEqual(self.path.read_bytes(),expected)
            inode=self.path.stat().st_ino
            member.write_text('0::/foreign.service/child\n')
            self.assertEqual(invoke(args).returncode,0)
            self.assertEqual(self.path.stat().st_ino,inode)
            self.assertEqual(self.path.read_bytes(),expected)
            for raw in (b'{"linux":{}}',b'{"linux":{},"\\u006cinux":{}}',
                        b'{"linux":{"cgroupsPath":null}}',b'{"linux":{},"bad":NaN}'):
                self.path.write_bytes(raw)
                self.assertNotEqual(invoke(args).returncode,0)
                self.assertEqual(self.path.read_bytes(),raw)
                self.assertEqual(list(self.bundle.iterdir()),[self.path])
            passthrough=['--root','create','exec',self.id,'run']
            self.assertEqual(json.loads(invoke(passthrough).stdout),passthrough)
        finally:
            os.close(readfd);os.close(writefd)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native compiler required in the isolated guest')
    def test_native_api_delegation_helper_passes_admission_and_self_test(self):
        import importlib.util
        from fixture_render import rendered_path_text
        native = FORKY / 'scripts/native'
        spec = importlib.util.spec_from_file_location('podman_serve_fixture', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        work = self.root
        source = rendered_path_text((native / 'podman-devops-serve.nim').read_text())
        (work / 'source.nim').write_text(source)
        release = compiler.build(work, 'podman-serve')
        compiler.verify_elf(release, 'amd64', 'podman-serve')
        compiler.executable_admission_smoke(release, work, 'podman-serve')
        compiler.appearance_smoke(release, work, 'podman-serve')

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='podman-oci-fixture-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bundle = self.root / 'bundle'
        self.bundle.mkdir(mode=0o700)
        self.path = self.bundle / 'config.json'
        self.id = 'a' * 64
        patch = mock.patch.object(OCI, 'BUNDLE_ROOTS', (self.root,))
        patch.start()
        self.addCleanup(patch.stop)

    def write_spec(self, spec):
        self.path.write_text(json.dumps(spec, indent=2))
        self.path.chmod(0o600)

    def test_native_command_boundary_and_literal_values(self):
        request = OCI.creation_request(['--root', 'create', '--log-format=json',
                                        '--log', 'run', 'create', '--bundle', str(self.bundle),
                                        '--pid-file', 'fixture.pid', '--no-new-keyring', self.id])
        self.assertEqual(request, (str(self.bundle), 'config.json', self.id))
        self.assertEqual(OCI.creation_request(['run', '-b', str(self.bundle),
                                               '--config=config.json', '--detach', self.id]), request)
        for args in (['--version'], ['--root', 'create', 'exec', self.id, 'run'],
                     ['--root', 'create', 'delete', '--force', self.id],
                     ['state', self.id], ['create', '--help'],
                     ['--cgroup-manager', 'disabled', 'create', self.id],
                     ['--cgroup-manager=disabled', 'run', self.id],
                     ['--systemd-cgroup', 'create', self.id],
                     ['--cgroup-manager=systemd', 'create', self.id]):
            with self.subTest(args=args):
                self.assertIsNone(OCI.creation_request(args))
                with mock.patch.object(OCI, 'normalize') as normalize, \
                     mock.patch.object(OCI.os, 'execv') as execute:
                    OCI.main(args)
                normalize.assert_not_called()
                execute.assert_called_once_with(OCI.CRUN, [OCI.CRUN, *args])
        for args in (['create', '../foreign'], ['create', self.id, self.id],
                     ['create', '--bundle', str(self.bundle), '-b', str(self.bundle), self.id],
                     ['--unrecognized', 'create', self.id],
                     ['create', '--unknown', self.id]):
            with self.subTest(args=args), self.assertRaises(OCI.Failure):
                OCI.creation_request(args)

    def test_missing_path_changes_only_cgroups_path_and_execs_native_runtime(self):
        for linux in ({'resources': {'pids': {'limit': 64}}},
                      {'cgroupsPath': '', 'resources': {'memory': {'limit': 134217728}}}):
            with self.subTest(linux=linux):
                spec = {'ociVersion': '1.1.0', 'linux': linux,
                        'process': {'args': ['/bin/sh', '-c', 'literal $value'],
                                    'env': ['PRIVATE=fixture']},
                        'annotations': {'fixture': 'preserve'}}
                self.write_spec(spec)
                args = ['--root', 'fixture', 'create', '--bundle', str(self.bundle), self.id]
                with mock.patch.object(OCI, 'validate_delegation') as validate, \
                     mock.patch.object(OCI.os, 'execv') as execute:
                    OCI.main(args)
                validate.assert_called_once_with()
                execute.assert_called_once_with(OCI.CRUN, [OCI.CRUN, *args])
                expected = copy.deepcopy(spec)
                expected['linux']['cgroupsPath'] = OCI.CGROUP_PARENT + '/libpod-' + self.id
                self.assertEqual(json.loads(self.path.read_text()), expected)
                self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
                self.assertEqual(list(self.bundle.iterdir()), [self.path])

    def test_explicit_and_pod_or_split_paths_are_byte_preserved(self):
        for path in (OCI.CGROUP_PARENT + '/libpod-' + self.id,
                     OCI.CGROUP_PARENT + '/pod-fixture/libpod-' + self.id,
                     OCI.CGROUP_PARENT + '/podman-api/container'):
            with self.subTest(path=path):
                self.write_spec({'linux': {'cgroupsPath': path}})
                original = self.path.read_bytes()
                inode = self.path.stat().st_ino
                with mock.patch.object(OCI, 'validate_delegation') as validate:
                    self.assertFalse(OCI.normalize((str(self.bundle), 'config.json', self.id)))
                validate.assert_not_called()
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(self.path.stat().st_ino, inode)

    def test_invalid_delegation_leaves_config_untouched_and_never_execs(self):
        self.write_spec({'linux': {}})
        original = self.path.read_bytes()
        with mock.patch.object(OCI, 'validate_delegation', side_effect=OCI.Failure('fixture')), \
             mock.patch.object(OCI.os, 'execv') as execute:
            with self.assertRaises(OCI.Failure):
                OCI.main(['create', '--bundle', str(self.bundle), self.id])
        execute.assert_not_called()
        self.assertEqual(self.path.read_bytes(), original)

    def test_real_delegation_fixture_checks_membership_and_controller_state(self):
        membership = self.root / 'membership'
        cgroup_root = self.root / 'cgroups'
        parent = cgroup_root / OCI.CGROUP_PARENT.lstrip('/')
        parent.mkdir(parents=True)
        for name, value in (('cgroup.type', 'domain\n'), ('cgroup.procs', ''),
                            ('cgroup.subtree_control', 'cpu memory pids\n')):
            (parent / name).write_text(value)
        membership.write_text('0::' + OCI.CGROUP_PARENT + '/podman-api\n')
        with mock.patch.object(OCI, 'MEMBERSHIP', membership), \
             mock.patch.object(OCI, 'CGROUP_ROOT', cgroup_root):
            OCI.validate_delegation()
            for leaf, invalid, original in (
                    ('cgroup.type', 'domain threaded\n', 'domain\n'),
                    ('cgroup.procs', '123\n', ''),
                    ('cgroup.subtree_control', 'cpu pids\n', 'cpu memory pids\n')):
                with self.subTest(leaf=leaf):
                    (parent / leaf).write_text(invalid)
                    with self.assertRaises(OCI.Failure):
                        OCI.validate_delegation()
                    (parent / leaf).write_text(original)
            membership.write_text('0::/foreign.service/podman-api\n')
            with self.assertRaises(OCI.Failure):
                OCI.validate_delegation()

    def test_unsafe_bundle_and_config_are_rejected_without_writes(self):
        self.write_spec({'linux': {}})
        for directory, name in ((str(self.root), 'config.json'),
                                (str(self.bundle), '../outside.json'),
                                (str(self.bundle), str(self.root / 'outside.json'))):
            with self.subTest(directory=directory, name=name), self.assertRaises(OCI.Failure):
                OCI.normalize((directory, name, self.id))
        symlink = self.root / 'alias'
        symlink.symlink_to(self.bundle, target_is_directory=True)
        with self.assertRaises(OSError):
            OCI.normalize((str(symlink), 'config.json', self.id))
        foreign = self.root / 'foreign.json'
        self.path.rename(foreign)
        self.path.symlink_to(foreign)
        with self.assertRaises(OSError):
            OCI.normalize((str(self.bundle), 'config.json', self.id))
        self.path.unlink()
        os.link(foreign, self.path)
        with self.assertRaises(OCI.Failure):
            OCI.normalize((str(self.bundle), 'config.json', self.id))
        self.assertEqual(json.loads(foreign.read_text()), {'linux': {}})

    def test_fifo_writable_oversized_and_replaced_config_fail_closed(self):
        os.mkfifo(self.path, 0o600)
        with self.assertRaises(OCI.Failure):
            OCI.normalize((str(self.bundle), 'config.json', self.id))
        self.path.unlink()
        self.write_spec({'linux': {}})
        self.path.chmod(0o622)
        with self.assertRaises(OCI.Failure):
            OCI.normalize((str(self.bundle), 'config.json', self.id))
        self.path.chmod(0o600)
        with mock.patch.object(OCI, 'MAX_CONFIG_BYTES', 4):
            with self.assertRaises(OCI.Failure):
                OCI.normalize((str(self.bundle), 'config.json', self.id))

        def replace_before_publication():
            newer = self.bundle / 'newer.json'
            newer.write_text('{"linux": {"cgroupsPath": "newer-generation"}}')
            newer.chmod(0o600)
            os.replace(newer, self.path)

        with mock.patch.object(OCI, 'validate_delegation', side_effect=replace_before_publication):
            with self.assertRaises(OCI.Failure):
                OCI.normalize((str(self.bundle), 'config.json', self.id))
        self.assertEqual(json.loads(self.path.read_text()),
                         {'linux': {'cgroupsPath': 'newer-generation'}})
        self.assertEqual(list(self.bundle.iterdir()), [self.path])

    def test_malformed_config_and_interrupted_publish(self):
        for raw in ('{"linux": {"cgroupsPath": null}}', '{"linux": {}, "linux": {}}',
                    '{"linux": [], "invalid": NaN}', '{}'):
            with self.subTest(raw=raw):
                self.path.write_text(raw)
                self.path.chmod(0o600)
                with self.assertRaises(OCI.Failure):
                    OCI.normalize((str(self.bundle), 'config.json', self.id))
                self.assertEqual(self.path.read_text(), raw)
        self.write_spec({'linux': {}})
        original = self.path.read_bytes()
        with mock.patch.object(OCI, 'validate_delegation'), \
             mock.patch.object(OCI.os, 'replace', side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                OCI.normalize((str(self.bundle), 'config.json', self.id))
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.bundle.iterdir()), [self.path])

    def test_bootstrap_refuses_unmanaged_runtime_selection(self):
        HOST.validate_engine_runtime({'ociRuntime': {'name': 'crun', 'path': str(HOST.OCI_ADAPTER)}})
        for runtime in ({}, {'name': 'crun', 'path': '/usr/bin/crun'},
                        {'name': 'other', 'path': str(HOST.OCI_ADAPTER)}):
            with self.subTest(runtime=runtime), self.assertRaises(HOST.Failure):
                HOST.validate_engine_runtime({'ociRuntime': runtime})


@unittest.skipUnless(os.geteuid() == 0, 'root-owned file fixtures require root')
class AtomicHostFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='podman-design-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.path = self.base / 'config'

    def test_atomic_write_is_private_and_idempotent(self):
        self.assertTrue(HOST.atomic_write(self.path, b'first', 0o640))
        before = payload_source_stat(self.path)
        self.assertFalse(HOST.atomic_write(self.path, b'first', 0o640))
        self.assertEqual(payload_source_stat(self.path).st_ino, before.st_ino)
        self.assertEqual(stat.S_IMODE(before.st_mode), 0o640)
        self.assertEqual(before.st_uid, 0)

    def test_interrupted_replace_preserves_old_file(self):
        HOST.atomic_write(self.path, b'first')
        with mock.patch.object(HOST.os, 'replace', side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                HOST.atomic_write(self.path, b'new')
        self.assertEqual(payload_read_bytes(self.path), b'first')
        self.assertEqual(list(self.base.iterdir()), [self.path])

    def test_symlink_leaf_is_rejected(self):
        real = self.base / 'real'; real.write_text('original')
        self.path.symlink_to(real)
        with self.assertRaises(HOST.Failure):
            HOST.atomic_write(self.path, b'bad')
        self.assertEqual(payload_read_text(real), 'original')

    def test_symlink_parent_is_rejected(self):
        real = self.base / 'real'; real.mkdir()
        self.path.symlink_to(real, target_is_directory=True)
        with self.assertRaises(HOST.Failure):
            HOST.atomic_write(self.path / 'file', b'bad')

    def test_hardlinked_file_is_rejected(self):
        self.path.write_text('original'); self.path.chmod(0o644)
        os.link(self.path, self.base / 'alias')
        with self.assertRaises(HOST.Failure):
            HOST.atomic_write(self.path, b'bad')

    def test_group_writable_file_is_rejected(self):
        self.path.write_text('original'); self.path.chmod(0o664)
        with self.assertRaises(HOST.Failure):
            HOST.read_root_file(self.path)

    def test_group_writable_parent_requires_sticky(self):
        self.base.chmod(0o775)
        with self.assertRaises(HOST.Failure):
            HOST.atomic_write(self.path, b'bad')
        self.base.chmod(0o1775)
        self.assertTrue(HOST.atomic_write(self.path, b'ok'))

    def test_unrelated_directory_owner_is_not_taken_over(self):
        self.path.mkdir(); os.chown(self.path, 65534, 65534)
        with self.assertRaises(HOST.Failure):
            HOST.directory(self.path, 0o700, 12345, 12345)

    def test_existing_private_data_is_not_recursively_chowned(self):
        self.path.mkdir(); child = self.path / 'data'; child.write_text('keep')
        child.chmod(0o600); os.chown(child, 65534, 65534)
        HOST.directory(self.path, 0o700)
        self.assertEqual(payload_source_stat(child).st_uid, 65534)
        self.assertEqual(payload_read_text(child), 'keep')

    def test_unit_links_are_idempotent_and_conflicts_refused(self):
        HOST.atomic_link(self.path, '/dev/null')
        HOST.atomic_link(self.path, '/dev/null')
        with self.assertRaises(HOST.Failure):
            HOST.atomic_link(self.path, '/other')

    def test_oci_adapter_manifest_requires_executable_mode_on_opened_file(self):
        self.path.write_bytes(b'fixture'); self.path.chmod(0o644)
        with mock.patch.object(HOST, 'OCI_ADAPTER', self.path):
            with self.assertRaises(HOST.Failure):
                HOST.read_oci_adapter()
            self.path.chmod(0o755)
            self.assertEqual(HOST.read_oci_adapter(), b'fixture')

    def test_file_size_limit(self):
        self.path.write_bytes(b'x' * (4 * 1024 * 1024 + 1)); self.path.chmod(0o644)
        with self.assertRaises(HOST.Failure):
            HOST.read_root_file(self.path)


class HostPolicyTests(unittest.TestCase):
    def test_engine_store_validates_all_paths_without_repair(self):
        store = {'graphRoot': '/pool/podman/storage',
                 'graphDriverName': 'overlay', 'volumePath': '/pool/podman/volumes',
                 'runRoot': '/run/podman-devops/containers'}
        HOST.validate_engine_store(store, 'overlay')
        for key in store:
            with self.subTest(key=key):
                invalid = dict(store, **{key: 'unexpected'})
                with self.assertRaisesRegex(HOST.Failure, key):
                    HOST.validate_engine_store(invalid, 'overlay')

    def test_native_drivers_and_no_unsafe_fallback(self):
        for filesystem in ('ext2', 'ext3', 'ext4', 'xfs', 'f2fs', 'btrfs'):
            self.assertEqual(HOST.driver_for(filesystem, 'auto'), 'overlay')
        self.assertEqual(HOST.driver_for('btrfs', 'btrfs'), 'btrfs')
        for filesystem, requested in (('nfs', 'auto'), ('overlayfs', 'auto'), ('xfs', 'btrfs'), ('xfs', 'vfs')):
            with self.subTest(filesystem=filesystem, requested=requested), self.assertRaises(HOST.Failure):
                HOST.driver_for(filesystem, requested)

    def test_podman_minimum_and_modern_versions(self):
        for version in ('5.8.6', '5.8.10', '6.0.0'):
            with mock.patch.object(HOST, 'run', return_value='podman version ' + version):
                HOST.require_podman_version()
        for version in ('5.8.5', '4.9.3', 'unknown'):
            with mock.patch.object(HOST, 'run', return_value='podman version ' + version), self.assertRaises(HOST.Failure):
                HOST.require_podman_version()


    def test_service_account_creation_never_creates_a_home_or_copies_a_skeleton(self):
        group = types.SimpleNamespace(gr_gid=123)
        user = types.SimpleNamespace(pw_uid=999, pw_gid=123, pw_dir=str(HOST.HOME),
                                     pw_shell=HOST.NOLOGIN)
        seen_devops = 0

        def lookup(name):
            nonlocal seen_devops
            if name == 'podsvc':
                raise KeyError(name)
            self.assertEqual(name, HOST.USER)
            seen_devops += 1
            if seen_devops == 1:
                raise KeyError(name)
            return user

        with mock.patch.object(HOST.pwd, 'getpwnam', side_effect=lookup), \
             mock.patch.object(HOST.grp, 'getgrnam', return_value=group), \
             mock.patch.object(HOST.os, 'getgrouplist', return_value=[123]), \
             mock.patch.object(HOST, 'password_locked', return_value=True), \
             mock.patch.object(HOST, 'run') as run:
            self.assertEqual(HOST.account(True), (999, 123))
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], '/usr/sbin/useradd')
        self.assertIn('--system', argv)
        self.assertIn('--no-create-home', argv)
        self.assertNotIn('--create-home', argv)
        self.assertNotIn('--skel', argv)
        self.assertEqual(argv[argv.index('--shell') + 1], HOST.NOLOGIN)
        self.assertEqual(argv[argv.index('--home-dir') + 1], '/nonexistent')

    def test_existing_system_account_is_reconciled_to_locked_nologin(self):
        group = types.SimpleNamespace(gr_gid=123)
        users = iter((
            types.SimpleNamespace(pw_uid=999, pw_gid=234, pw_dir=str(HOST.HOME),
                                  pw_shell='/bin/bash'),
            types.SimpleNamespace(pw_uid=999, pw_gid=123, pw_dir=str(HOST.HOME),
                                  pw_shell=HOST.NOLOGIN),
        ))

        def lookup(name):
            if name == 'podsvc':
                raise KeyError(name)
            return next(users)

        with mock.patch.object(HOST.pwd, 'getpwnam', side_effect=lookup), \
             mock.patch.object(HOST.grp, 'getgrnam', return_value=group), \
             mock.patch.object(HOST.os, 'getgrouplist', side_effect=([234, 777], [123])), \
             mock.patch.object(HOST, 'password_locked', return_value=True), \
             mock.patch.object(HOST, 'run') as run:
            self.assertEqual(HOST.account(True), (999, 123))
        run.assert_called_once_with(['/usr/sbin/usermod', '--shell', HOST.NOLOGIN,
                                     '--gid', HOST.USER, '--groups', '', '--lock', HOST.USER])

    def test_regular_login_identity_named_devops_is_never_taken_over(self):
        group = types.SimpleNamespace(gr_gid=123)
        user = types.SimpleNamespace(pw_uid=1000, pw_gid=123, pw_dir=str(HOST.HOME),
                                     pw_shell=HOST.NOLOGIN)

        def lookup(name):
            if name == 'podsvc':
                raise KeyError(name)
            return user

        with mock.patch.object(HOST.pwd, 'getpwnam', side_effect=lookup), \
             mock.patch.object(HOST.grp, 'getgrnam', return_value=group), \
             mock.patch.object(HOST, 'run') as run, \
             self.assertRaisesRegex(HOST.Failure, 'login account'):
            HOST.account(True)
        run.assert_not_called()

    def test_service_account_rejects_home_state(self):
        with tempfile.TemporaryDirectory(prefix='podman-no-home-') as name:
            root = Path(name)
            home = root / 'nonexistent'
            with mock.patch.object(HOST, 'HOME', home):
                HOST.reject_service_account_home()
                home.mkdir()
                with self.assertRaisesRegex(HOST.Failure, 'must not have a home'):
                    HOST.reject_service_account_home()


    def test_service_account_user_manager_state_is_forbidden(self):
        with tempfile.TemporaryDirectory(prefix='podman-no-user-manager-') as name:
            root = Path(name)
            home = root / 'home'
            runtime_root = root / 'run-user'
            home.mkdir()
            runtime_root.mkdir()
            with mock.patch.object(HOST, 'HOME', home), \
                 mock.patch.object(HOST, 'USER_RUNTIME_ROOT', runtime_root):
                HOST.reject_user_manager_state(424242)
                (home / '.config/systemd').mkdir(parents=True)
                with self.assertRaisesRegex(HOST.Failure, 'user manager'):
                    HOST.reject_user_manager_state(424242)
                (home / '.config/systemd').rmdir()
                (home / '.config').rmdir()
                runtime_user = runtime_root / '424242'
                runtime_user.mkdir()
                (runtime_user / 'bus').touch()
                with self.assertRaisesRegex(HOST.Failure, 'user manager'):
                    HOST.reject_user_manager_state(424242)
                (runtime_user / 'bus').unlink()
                (runtime_user / 'systemd').mkdir()
                with self.assertRaisesRegex(HOST.Failure, 'user manager'):
                    HOST.reject_user_manager_state(424242)

    def test_bootstrap_readiness_uses_one_budget_and_checks_both_unit_states(self):
        source = payload_read_text(TARGET / 'usr/local/libexec/podman-devops-host')
        start = source.split('def start() -> None:', 1)[1].split('def validate_engine_store', 1)[0]
        self.assertIn('deadline = time.monotonic() + 135', start)
        self.assertIn('budget(60)', start)
        self.assertIn("units.get(name, {}).get('ActiveState') != 'active'", start)
        self.assertNotIn("'daemon-reload'", start)
        self.assertNotIn("'reset-failed'", start)

    def test_preflight_does_not_acquire_activation_lock(self):
        with mock.patch.object(HOST.os, 'geteuid', return_value=0), mock.patch.object(HOST.sys, 'argv', ['host', 'verify-start']), \
             mock.patch.object(HOST, 'load_and_validate') as validate, mock.patch.object(HOST, 'locked') as lock:
            self.assertEqual(HOST.main(), 0)
            validate.assert_called_once(); lock.assert_not_called()

    def test_run_failure_includes_status_not_false_success(self):
        with self.assertRaisesRegex(HOST.Failure, 'exited 17'):
            HOST.run(['/bin/sh', '-c', 'printf failed >&2; exit 17'])

    def test_timeout_cleans_up_process_group(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            HOST.run(['/bin/sh', '-c', 'sleep 30 & wait'], timeout=0.05)

    def test_recycled_candidate_is_never_signalled_and_pidfd_is_closed(self):
        identities = {100: 10}
        with mock.patch.object(HOST, 'process_session_live_members', return_value={200}), \
             mock.patch.object(HOST, 'session_anchor', return_value=True), \
             mock.patch.object(HOST.os, 'pidfd_open', return_value=20), \
             mock.patch.object(HOST, 'pidfd_in_session', return_value=False), \
             mock.patch.object(HOST.os, 'close') as close, \
             mock.patch.object(HOST.signal, 'pidfd_send_signal') as send, \
             mock.patch.object(HOST.os, 'kill') as numeric, \
             mock.patch.object(HOST.time, 'monotonic', side_effect=[0.0, 0.0, 0.0, 1.0]):
            self.assertFalse(HOST.terminate_process_session(100, signal.SIGTERM, 0.5, identities))
        close.assert_called_once_with(20)
        send.assert_not_called()
        numeric.assert_not_called()
        self.assertEqual(identities, {100: 10})

    def test_procfs_failure_or_lost_leader_never_uses_numeric_fallback(self):
        for members in (None, {200}):
            with self.subTest(members=members), \
                 mock.patch.object(HOST, 'process_session_live_members', return_value=members), \
                 mock.patch.object(HOST, 'session_anchor', return_value=False) as anchor, \
                 mock.patch.object(HOST.os, 'pidfd_open') as pin, \
                 mock.patch.object(HOST.signal, 'pidfd_send_signal') as send, \
                 mock.patch.object(HOST.os, 'kill') as numeric, \
                 mock.patch.object(HOST.time, 'monotonic', side_effect=[1.0, 1.0, 1.0, 2.0, 2.0]):
                self.assertFalse(HOST.terminate_process_session(100, signal.SIGKILL, 1.5, {100: 10}))
                if members:
                    anchor.assert_called()
            pin.assert_not_called()
            send.assert_not_called()
            numeric.assert_not_called()

    def test_anchor_search_cannot_extend_the_cleanup_deadline(self):
        with mock.patch.object(HOST, 'process_session_live_members', return_value={200}), \
             mock.patch.object(HOST, 'session_anchor', return_value=False), \
             mock.patch.object(HOST.os, 'pidfd_open') as pin, \
             mock.patch.object(HOST.signal, 'pidfd_send_signal') as send, \
             mock.patch.object(HOST.time, 'monotonic', side_effect=[0.0, 0.0, 0.0, 1.0]):
            self.assertFalse(HOST.terminate_process_session(100, signal.SIGKILL, 0.5, {100: 10, 101: 11}))
        pin.assert_not_called()
        send.assert_not_called()

    def test_runner_closes_leader_pidfd_after_success(self):
        proc = mock.Mock(pid=100, returncode=0)
        proc.communicate.return_value = ('fixture', '')
        with mock.patch.object(HOST.subprocess, 'Popen', return_value=proc), \
             mock.patch.object(HOST, 'collect_output', return_value=('fixture', '')), \
             mock.patch.object(HOST.os, 'pidfd_open', return_value=10), \
             mock.patch.object(HOST.os, 'close') as close:
            self.assertEqual(HOST.run(['/fixture/command']), 'fixture')
        close.assert_called_once_with(10)

    def test_cancellation_cannot_interrupt_cleanup_and_handlers_are_restored(self):
        signals = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
        before = {sig: signal.getsignal(sig) for sig in signals}
        proc = mock.Mock(pid=100)
        def cleanup(*_args):
            self.assertTrue(all(signal.getsignal(sig) == signal.SIG_IGN for sig in signals))
            return True
        with mock.patch.object(HOST.subprocess, 'Popen', return_value=proc), \
             mock.patch.object(HOST, 'collect_output', side_effect=KeyboardInterrupt), \
             mock.patch.object(HOST, 'terminate_process_session', side_effect=cleanup), \
             mock.patch.object(HOST.os, 'pidfd_open', return_value=10), \
             mock.patch.object(HOST.os, 'close') as close, \
             self.assertRaises(KeyboardInterrupt):
            HOST.run(['/fixture/command'])
        close.assert_called_once_with(10)
        self.assertEqual({sig: signal.getsignal(sig) for sig in signals}, before)

    def test_unknown_cleanup_closes_pidfds_and_keeps_distinct_outcome(self):
        proc = mock.Mock(pid=100)
        failure = subprocess.TimeoutExpired(['/fixture/command'], 1)
        with mock.patch.object(HOST.subprocess, 'Popen', return_value=proc), \
             mock.patch.object(HOST, 'collect_output', side_effect=failure), \
             mock.patch.object(HOST, 'terminate_process_session', return_value=False), \
             mock.patch.object(HOST.os, 'pidfd_open', return_value=10), \
             mock.patch.object(HOST.os, 'close') as close, \
             self.assertRaises(HOST.CleanupUnknown):
            HOST.run(['/fixture/command'])
        close.assert_called_once_with(10)

    def test_stream_budget_and_closed_stream_deadline_cover_the_actual_runner(self):
        with self.assertRaisesRegex(HOST.Failure, '4 MiB'):
            HOST.run(['/usr/bin/python3', '-I', '-c', 'import os; os.write(1, b"x" * (5 * 1024 * 1024))'])
        with self.assertRaises(subprocess.TimeoutExpired):
            HOST.run(['/bin/sh', '-c', 'exec 1>&- 2>&-; sleep 30'], timeout=0.05)

    def test_timeout_also_reaps_descendant_after_leader_exit(self):
        with tempfile.TemporaryDirectory() as root:
            survivor = Path(root) / 'descendant-survived'
            command = '(sleep 0.5; printf survived > "$1") & exit 0'
            with self.assertRaises(subprocess.TimeoutExpired):
                HOST.run(['/bin/sh', '-c', command, 'sh', str(survivor)], timeout=0.05)
            # A live descendant creates the marker after the original leader has
            # exited. This remains valid when the test runner and /proc expose
            # different PID namespaces, unlike indexing /proc by shell $!.
            time.sleep(0.7)
            self.assertFalse(payload_source_exists(survivor), 'timed-out descendant survived cleanup')

    def test_resource_parser_validation(self):
        for good in ('1%', '70%', '100%'):
            self.assertEqual(HOST.percentage(good), good)
        for bad in ('0%', '101%', '1G', '$(id)', '70.5%'):
            with self.assertRaises(Exception):
                HOST.percentage(bad)


class ClientTests(unittest.TestCase):
    def test_managed_client_policy_preserves_terminal_and_exact_socket_preflight(self):
        policy = (TARGET / 'etc/apparmor.d/desktop/desktop-system-wrappers.tmpl').read_text()
        client = policy.split('profile podman-client ', 1)[1].split('\n}', 1)[0]
        self.assertIn('#include <abstractions/wrapper-base>', client)
        self.assertIn('__INSTALLER_PATH_DIR_USR__/bin/luajit{,-*} rix,', client)
        self.assertNotIn('#include <abstractions/wrapper-python>', client)
        self.assertIn('#include <abstractions/wrapper-terminal>', client)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/podman-devops-client rix,', client)
        self.assertIn('\n  / r,', client)
        self.assertIn('__INSTALLER_PATH_DIR_RUN__/ r,', client)
        self.assertIn('__INSTALLER_PATH_DIR_RUN__/podman-devops/ r,', client)
        self.assertIn('__INSTALLER_PATH_DIR_RUN__/podman-devops/podman.sock r,', client)
        self.assertNotIn('__INSTALLER_PATH_DIR_RUN__/podman-devops/**', client)
        self.assertNotIn('capability ', client)
        menu_policy = (TARGET / 'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        menu = menu_policy.split('profile labwc-podman-menu ', 1)[1].split('\n}', 1)[0]
        self.assertIn('#include <abstractions/wrapper-python>', menu)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/{podman,docker,docker-compose} rPx -> podman-client,', menu)
        for name in ('labwc-terminal', 'labwc-generic-app'):
            with self.subTest(profile=name):
                child = menu_policy.split(f'profile {name} ', 1)[1].split('\n}', 1)[0]
                self.assertIn('signal (send) set=(chld) peer=labwc-podman-menu,', child)

    def test_native_environment_preserves_desktop_identity(self):
        source = {'HOME': '/home/alice', 'USER': 'alice', 'XDG_RUNTIME_DIR': '/run/user/1000',
                  'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/1000/bus'}
        output = CLIENT.environment(source)
        for key, value in source.items():
            self.assertEqual(output[key], value)
        self.assertEqual(output['CONTAINER_HOST'], CLIENT.URI)
        self.assertEqual(output['DOCKER_HOST'], CLIENT.URI)
        self.assertEqual(output['PODMAN_SERVICE_CGROUP_PARENT'], '/system.slice/podman-devops.service')
        self.assertEqual(output['REGISTRY_AUTH_FILE'], '/home/alice/.config/containers/auth.json')
        self.assertEqual(output['DOCKER_CONFIG'], '/home/alice/.config/docker')

    def test_conflicting_selectors_removed_without_mutating_input(self):
        source = {key: 'untrusted' for key in CLIENT.SELECTORS}
        output = CLIENT.environment(source)
        for key in CLIENT.SELECTORS:
            self.assertNotIn(key, output)
            self.assertIn(key, source)

    def test_client_metadata_cannot_inherit_obsolete_engine_location(self):
        output = CLIENT.environment({'PODMAN_SERVICE_CGROUP_PARENT': '/user.slice',
                                     'PODMAN_QUADLET_ROOT': '/nonexistent/quadlet'})
        self.assertEqual(output['PODMAN_SERVICE_CGROUP_PARENT'], CLIENT.CGROUP_PARENT)
        self.assertNotIn('PODMAN_QUADLET_ROOT', output)

    def test_explicit_client_credentials_remain_client_owned(self):
        output = CLIENT.environment({'HOME': '/home/a', 'REGISTRY_AUTH_FILE': '/home/a/custom-auth', 'DOCKER_CONFIG': '/home/a/docker'})
        self.assertEqual(output['REGISTRY_AUTH_FILE'], '/home/a/custom-auth')
        self.assertEqual(output['DOCKER_CONFIG'], '/home/a/docker')

    def test_argv_is_preserved_without_shell_evaluation(self):
        args = ['run', '--name', 'literal;echo BAD', 'localhost/image', 'sh', '-c', 'printf "$HOME"']
        self.assertEqual(CLIENT.command('podman', args)[3:], args)
        self.assertEqual(CLIENT.command('docker', args)[2:], args)
        self.assertEqual(CLIENT.command('docker-compose', args)[1:], args)

    def test_common_endpoint_overrides_are_refused(self):
        for tool, flag in [('podman', '--remote=false'), ('podman', '--url=unix:///tmp/a'),
                           ('podman', '--connection=x'), ('podman', '-cother'), ('podman', '-r=false'),
                           ('docker', '-cother'), ('docker', '-Htcp://bad'),
                           ('docker', '--context=bad'), ('docker-compose', '--host=bad')]:
            with self.subTest(tool=tool, flag=flag), self.assertRaises(ValueError):
                CLIENT.command(tool, [flag, 'ps'])

    def test_endpoint_overrides_after_separate_global_values_are_refused(self):
        cases = [('podman', ['--log-level', 'debug', '--url=unix:///tmp/other', 'ps']),
                 ('docker', ['--config', '/home/a/config', '--host=unix:///tmp/other', 'ps']),
                 ('docker-compose', ['-f', 'compose.yaml', '--context=other', 'ps'])]
        for tool, args in cases:
            with self.subTest(tool=tool), self.assertRaises(ValueError):
                CLIENT.command(tool, args)

    def test_separate_global_values_and_container_arguments_are_preserved(self):
        cases = [('podman', ['--log-level', 'debug', 'run', 'image', '--url=x']),
                 ('docker', ['--config', '/home/a/config', 'run', 'image', '-c', 'echo ok']),
                 ('docker-compose', ['-f', 'compose.yaml', 'exec', 'app', '--host=x']),
                 ('podman', ['--', 'run', 'image', '--connection=x'])]
        for tool, args in cases:
            with self.subTest(tool=tool):
                self.assertEqual(CLIENT.command(tool, args)[-len(args):], args)

    def test_missing_separate_global_value_is_diagnostic(self):
        for tool, arg in [('podman', '--log-level'), ('docker', '--config'), ('docker-compose', '-f')]:
            with self.subTest(tool=tool), self.assertRaisesRegex(ValueError, 'requires a value'):
                CLIENT.command(tool, [arg])

    def test_container_command_options_not_misinterpreted_as_client_options(self):
        self.assertIn('--host', CLIENT.command('podman', ['run', 'image', '--host']))

    def test_unknown_tool_and_root_rejected(self):
        with self.assertRaises(ValueError):
            CLIENT.command('sh', [])
        with mock.patch.object(CLIENT.os, 'geteuid', return_value=0), self.assertRaises(ValueError):
            CLIENT.validate_access()

    def test_socket_missing_does_not_start_an_engine(self):
        with tempfile.TemporaryDirectory() as root:
            fake = Path(root) / 'absent'
            with mock.patch.object(CLIENT, 'SOCKET', fake), mock.patch.object(CLIENT.os, 'geteuid', return_value=1000), \
                 mock.patch.object(CLIENT.os, 'getgroups', return_value=[123]), mock.patch.object(CLIENT.os, 'getegid', return_value=1000), \
                 mock.patch.object(CLIENT.pwd, 'getpwnam', return_value=types.SimpleNamespace(pw_uid=999)), \
                 mock.patch.object(CLIENT.grp, 'getgrnam', return_value=types.SimpleNamespace(gr_gid=123)), self.assertRaises(FileNotFoundError):
                CLIENT.validate_access()

    @skip_unless_filesystem_unix_socket
    @unittest.skipUnless(shutil.which('luajit') == '/usr/bin/luajit', 'packaged LuaJIT required')
    def test_native_client_handoff_and_socket_admission(self):
        from fixture_render import rendered_path_text
        account = pwd.getpwnam('nobody') if os.geteuid() == 0 else pwd.getpwuid(os.geteuid())
        group = grp.getgrgid(account.pw_gid if os.geteuid() == 0 else os.getegid())
        drop = (dict(user=account.pw_uid, group=group.gr_gid, extra_groups=[])
                if os.geteuid() == 0 else {})
        raw = (TARGET / 'usr/local/libexec/desktop/podman-devops-client').read_text()
        with tempfile.TemporaryDirectory(prefix='podcli-', dir='/tmp') as name:
            root = Path(name).resolve()
            runtime = root / 'podman-devops'
            runtime.mkdir(mode=0o710)
            runtime.chmod(0o710)
            endpoint = runtime / 'podman.sock'
            source = root / 'client.lua'
            stub = root / 'client-fixture'
            stub.write_text('#!/usr/bin/python3 -I\nimport json,os,sys\n'
                            'print(json.dumps({"argv":sys.argv[1:],"env":dict(os.environ)}))\n')
            stub.chmod(0o755)
            rendered = rendered_path_text(raw).replace('/run/podman-devops/podman.sock',str(endpoint))
            rendered = rendered.replace('= "devops", "devops"',
                                        '= ' + json.dumps(account.pw_name) + ', ' + json.dumps(group.gr_name))
            for tool in ('docker-compose','podman','docker'):
                rendered = rendered.replace('"/usr/bin/' + tool + '"',json.dumps(str(stub)))
            source.write_text(rendered)
            source.chmod(0o644)
            if drop:
                os.chown(root,account.pw_uid,group.gr_gid)
                os.chown(runtime,account.pw_uid,group.gr_gid)
            env = {'PATH':'/usr/bin:/bin','HOME':str(root),'XDG_CONFIG_HOME':str(root / 'config'),
                   'CONTAINER_CONNECTION':'wrong','DOCKER_CONTEXT':'wrong','CONTAINER_HOST':'wrong',
                   'DOCKER_HOST':'wrong','PODMAN_QUADLET_ROOT':'wrong',
                   'DOCKER_CONFIG':str(root / 'explicit'), 'LUA_INIT':'error("must not execute")',
                   'LUA_PATH':'/untrusted/?.lua','LUA_CPATH':'/untrusted/?.so'}
            def invoke(*args, **identity):
                return subprocess.run(['/usr/bin/luajit','-E',str(source),*args],env=env,
                                      capture_output=True,text=True,timeout=5,**identity)
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
                listener.bind(str(endpoint))
                if drop:
                    os.chown(endpoint,account.pw_uid,group.gr_gid)
                endpoint.chmod(0o660)
                listener.listen(1)
                args = ['run','image','sh','-c','literal; echo "$HOME"']
                for tool,prefix in [('podman',['--remote','--url=unix://' + str(endpoint)]),
                                    ('docker',['--host=unix://' + str(endpoint)]),
                                    ('docker-compose',[])]:
                    result = invoke(tool,*args,**drop)
                    self.assertEqual(result.returncode,0,result.stderr)
                    observed = json.loads(result.stdout)
                    self.assertEqual(observed['argv'],prefix + args)
                    self.assertEqual(observed['env']['HOME'],env['HOME'])
                    self.assertEqual(observed['env']['DOCKER_HOST'],'unix://' + str(endpoint))
                    self.assertEqual(observed['env']['CONTAINER_HOST'],'unix://' + str(endpoint))
                    self.assertEqual(observed['env']['DOCKER_CONFIG'],env['DOCKER_CONFIG'])
                    self.assertEqual(observed['env']['REGISTRY_AUTH_FILE'],str(root / 'config/containers/auth.json'))
                    self.assertEqual(observed['env']['PODMAN_SERVICE_CGROUP_PARENT'],CLIENT.CGROUP_PARENT)
                    for key in ('CONTAINER_CONNECTION','DOCKER_CONTEXT','PODMAN_QUADLET_ROOT'):
                        self.assertNotIn(key,observed['env'])
                for args in [('podman','--log-level','debug','--url=unix:///tmp/other','ps'),
                             ('docker','-Htcp://bad','ps'),('docker-compose','-f'),
                             ('podman','--remote=false','ps'),('sh',)]:
                    self.assertEqual(invoke(*args,**drop).returncode,125)
                if drop:
                    self.assertEqual(invoke('podman','ps').returncode,125)
                runtime.chmod(0o770)
                self.assertEqual(invoke('podman','ps',**drop).returncode,125)
                runtime.chmod(0o710)
                endpoint.chmod(0o666)
                self.assertEqual(invoke('podman','ps',**drop).returncode,125)
                endpoint.chmod(0o660)
                moved = runtime / 'actual.sock'
                endpoint.rename(moved)
                endpoint.symlink_to(moved.name)
                self.assertEqual(invoke('podman','ps',**drop).returncode,125)
                endpoint.unlink()
                moved.rename(endpoint)
                moved_dir = root / 'actual-runtime'
                runtime.rename(moved_dir)
                runtime.symlink_to(moved_dir.name)
                self.assertEqual(invoke('podman','ps',**drop).returncode,125)
                runtime.unlink()
                moved_dir.rename(runtime)
            endpoint.unlink()
            self.assertEqual(invoke('podman','ps',**drop).returncode,125)

    def test_socket_group_membership_required(self):
        with mock.patch.object(CLIENT.os, 'geteuid', return_value=1000), mock.patch.object(CLIENT.os, 'getgroups', return_value=[]), \
             mock.patch.object(CLIENT.os, 'getegid', return_value=1000), mock.patch.object(CLIENT.pwd, 'getpwnam', return_value=object()), \
             mock.patch.object(CLIENT.grp, 'getgrnam', return_value=types.SimpleNamespace(gr_gid=123)), self.assertRaisesRegex(ValueError, 'lacks group'):
            CLIENT.validate_access()


class FuzzelTests(unittest.TestCase):
    def test_labels_strip_control_characters(self):
        self.assertEqual(MENU.text('abc\n\x1bdef'), 'abc??def')

    def test_menu_rejects_freeform_selection(self):
        result = subprocess.CompletedProcess([], 0, 'rm everything\n')
        with mock.patch.object(MENU.subprocess, 'run', return_value=result):
            self.assertIsNone(MENU.menu('choose', ['safe']))

    def test_cancel_does_not_confirm(self):
        with mock.patch.object(MENU, 'menu', return_value=None):
            self.assertFalse(MENU.confirm('Delete object'))

    def test_ids_are_hex_only(self):
        self.assertEqual(MENU.identifier({'Id': 'sha256:' + 'a' * 64}), 'a' * 64)
        for invalid in ('abc', 'a;id', '--all', '../bad'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                MENU.identifier({'Id': invalid})

    def test_object_records_validate_type(self):
        with mock.patch.object(MENU, 'execute', return_value='{"bad": 1}'), self.assertRaises(ValueError):
            MENU.records('ps')

    def test_null_records_are_empty(self):
        with mock.patch.object(MENU, 'execute', return_value='null'):
            self.assertEqual(MENU.records('ps'), [])

    def test_image_and_object_inputs_cannot_inject_flags_or_shell(self):
        for invalid in ('--privileged', 'docker.io/a;id', 'docker.io/a\nBAD'):
            with mock.patch.object(MENU, 'entry', return_value=invalid), self.assertRaises(ValueError):
                MENU.image_name('image')
        with mock.patch.object(MENU, 'entry', return_value='x;id'), self.assertRaises(ValueError):
            MENU.create_object('network')

    def test_menu_standalone_run_uses_delegated_parent(self):
        with mock.patch.object(MENU, 'entry', side_effect=['docker.io/library/alpine:latest', 'fixture']), \
             mock.patch.object(MENU, 'terminal') as terminal:
            MENU.interactive_action('Run image')
        terminal.assert_called_once_with('podman', 'run', '--detach', '--name', 'fixture',
                                         '--cgroup-parent=/system.slice/podman-devops.service',
                                         '--restart=unless-stopped', 'docker.io/library/alpine:latest')

    def test_terminal_launch_is_argv_only(self):
        with mock.patch.object(MENU.subprocess, 'run') as run:
            MENU.terminal('podman', 'build', '/tmp/path with spaces;literal')
        argv = run.call_args.args[0]
        self.assertEqual(argv[-1], '/tmp/path with spaces;literal')
        self.assertNotIn('shell', run.call_args.kwargs)
        self.assertEqual(run.call_args.kwargs['env']['LABWC_MENU_ACTION_WAIT'], '1')
        self.assertNotIn('sudo', argv)

    def test_private_runtime_lock_rejects_second_holder(self):
        with tempfile.TemporaryDirectory() as runtime, mock.patch.dict(MENU.os.environ, {'XDG_RUNTIME_DIR': runtime}):
            fd = MENU.runtime_lock()
            try:
                with self.assertRaises(BlockingIOError):
                    MENU.runtime_lock()
            finally:
                os.close(fd)
            self.assertTrue(payload_source_exists(Path(runtime) / 'labwc-podman-menu.lock'))

    def test_runtime_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as runtime:
            link = Path(runtime) / 'alias'; link.symlink_to(runtime)
            with mock.patch.dict(MENU.os.environ, {'XDG_RUNTIME_DIR': str(link)}), self.assertRaises(ValueError):
                MENU.runtime_lock()


class IncusConfigurationTests(unittest.TestCase):
    def test_valid_native_configuration(self):
        self.assertEqual(INCUS.parse_config(config_text()), CONFIG)

    def test_staged_template_renders_to_valid_configuration(self):
        text = payload_read_text(TARGET / 'etc/incus/host.conf.tmpl')
        text = text.replace('__INSTALLER_DIR_POOL_INCUS__', '/pool/incus').replace('__INSTALLER_INCUS_BRIDGE_NAME__', 'incusbr0')
        self.assertEqual(INCUS.parse_config(text), CONFIG)

    def test_shell_evaluation_and_unknown_keys_refused(self):
        for suffix in ('\ntouch /tmp/never', '\nEVIL="x"', '\nINCUS_MANAGED_POOL_NAME="other"'):
            with self.subTest(suffix=suffix), self.assertRaises(INCUS.Failure):
                INCUS.parse_config(config_text() + suffix)

    def test_path_traversal_and_shell_substitution_refused(self):
        for path in ('/pool/../etc', '/pool//incus', '/pool/incus/', '/etc', '/pool/$(id)', '/pool'):
            config = dict(CONFIG, INCUS_MANAGED_POOL_PATH=path)
            with self.subTest(path=path), self.assertRaises(INCUS.Failure):
                INCUS.parse_config(config_text(config))

    def test_invalid_address_family_and_time_bounds_refused(self):
        for key, value in [('INCUS_MANAGED_BRIDGE_IPV4', '::1/64'), ('INCUS_MANAGED_BRIDGE_IPV6', 'bad'),
                           ('INCUS_MANAGED_WAIT_SECONDS', '999'), ('INCUS_MANAGED_RETRY_DELAY_SECONDS', '0')]:
            config = dict(CONFIG); config[key] = value
            with self.subTest(key=key), self.assertRaises(INCUS.Failure):
                INCUS.parse_config(config_text(config))

    def test_validate_mode_does_not_write_or_call_api(self):
        with mock.patch.object(INCUS.os, 'geteuid', return_value=0), mock.patch.object(INCUS.sys, 'argv', ['incus-host', '--validate-config']), \
             mock.patch.object(INCUS, 'validate_static', return_value=CONFIG), mock.patch.object(INCUS, 'locked') as lock, \
             mock.patch.object(INCUS, 'API') as api, mock.patch.object(INCUS, 'prepare_storage') as prepare:
            self.assertEqual(INCUS.main(), 0)
            lock.assert_not_called(); api.assert_not_called(); prepare.assert_not_called()

    def test_prepare_mode_does_not_activate_api(self):
        with mock.patch.object(INCUS.os, 'geteuid', return_value=0), mock.patch.object(INCUS.sys, 'argv', ['incus-host', '--prepare-install']), \
             mock.patch.object(INCUS, 'validate_static', return_value=CONFIG), mock.patch.object(INCUS, 'locked'), \
             mock.patch.object(INCUS, 'API') as api, mock.patch.object(INCUS, 'prepare_storage') as prepare:
            self.assertEqual(INCUS.main(), 0)
            api.assert_not_called(); prepare.assert_called_once_with(CONFIG)


class FakeAPI:
    def __init__(self):
        self.state = {'/1.0': {'config': {}}, '/1.0/profiles/default': {'description': 'keep', 'config': {'user.note': 'retain'}, 'devices': {}}}
        self.writes = []
        self.conflicts = 0

    def get(self, path):
        if path not in self.state:
            raise INCUS.HTTPFailure(404, 'not found')
        return copy.deepcopy(self.state[path]), '"v1"'

    def exists(self, path):
        return copy.deepcopy(self.state.get(path))

    def create(self, path, payload):
        self.writes.append(('POST', path))
        value = copy.deepcopy(payload)
        if path == '/1.0/networks':
            value['managed'] = True
            if value['config']['ipv4.address'] == 'auto':
                value['config']['ipv4.address'] = '10.123.0.1/24'
        self.state[path + '/' + value['name']] = value

    def mutate(self, method, path, payload, etag=None):
        if etag != '"v1"':
            raise AssertionError('missing expected ETag')
        self.writes.append((method, path))
        if self.conflicts:
            self.conflicts -= 1
            raise INCUS.HTTPFailure(412, 'changed')
        self.state[path] = copy.deepcopy(payload)


class IncusReconciliationTests(unittest.TestCase):
    def test_empty_host_is_initialized_and_rerun_is_noop(self):
        api = FakeAPI(); INCUS.reconcile(api, CONFIG)
        self.assertEqual(len(api.writes), 3)
        profile = api.state['/1.0/profiles/default']
        self.assertEqual(profile['config']['user.note'], 'retain')
        self.assertEqual(profile['config']['security.privileged'], 'false')
        self.assertEqual(profile['devices']['root']['pool'], 'local')
        api.writes.clear(); INCUS.reconcile(api, CONFIG)
        self.assertEqual(api.writes, [])

    def test_existing_pool_does_not_skip_missing_network_or_profile(self):
        api = FakeAPI()
        api.state['/1.0/storage-pools/local'] = {'driver': 'dir', 'config': {'source': '/pool/incus'}}
        INCUS.reconcile(api, CONFIG)
        self.assertEqual([m for m, _ in api.writes], ['POST', 'PUT'])

    def test_remote_api_is_not_adopted(self):
        api = FakeAPI(); api.state['/1.0']['config']['core.https_address'] = '[::]:8443'
        with self.assertRaises(INCUS.Failure):
            INCUS.reconcile(api, CONFIG)
        self.assertFalse(api.writes)

    def test_wrong_storage_driver_or_source_is_not_overwritten(self):
        for pool in ({'driver': 'btrfs', 'config': {'source': '/pool/incus'}}, {'driver': 'dir', 'config': {'source': '/other'}}):
            api = FakeAPI(); api.state['/1.0/storage-pools/local'] = pool
            with self.subTest(pool=pool), self.assertRaises(INCUS.Failure):
                INCUS.reconcile(api, CONFIG)
            self.assertFalse(api.writes)

    def test_privileged_default_is_not_silently_reconfigured(self):
        api = FakeAPI(); api.state['/1.0/profiles/default']['config']['security.privileged'] = 'true'
        with self.assertRaises(INCUS.Failure):
            INCUS.reconcile(api, CONFIG)
        self.assertEqual(api.state['/1.0/profiles/default']['config']['security.privileged'], 'true')

    def test_conflicting_profile_device_is_not_overwritten(self):
        api = FakeAPI(); api.state['/1.0/profiles/default']['devices']['root'] = {'type': 'disk', 'pool': 'other'}
        with self.assertRaises(INCUS.Failure):
            INCUS.reconcile(api, CONFIG)

    def test_etag_conflict_retries_are_bounded(self):
        api = FakeAPI(); api.conflicts = 2
        INCUS.reconcile(api, CONFIG)
        self.assertEqual(sum(method == 'PUT' for method, _ in api.writes), 3)
        api = FakeAPI(); api.conflicts = 99
        with self.assertRaises(INCUS.HTTPFailure):
            INCUS.reconcile(api, CONFIG)
        self.assertEqual(sum(method == 'PUT' for method, _ in api.writes), 3)

    def test_missing_etag_prevents_profile_write(self):
        api = FakeAPI(); original = api.get
        api.get = lambda path: (original(path)[0], None)
        with self.assertRaisesRegex(INCUS.Failure, 'ETag'):
            INCUS.reconcile(api, CONFIG)
        self.assertNotIn(('PUT', '/1.0/profiles/default'), api.writes)

    def test_bridge_address_and_nat_are_validated(self):
        bridge = {'type': 'bridge', 'managed': True, 'config': {'ipv4.address': '10.5.0.1/24', 'ipv6.address': 'none', 'ipv4.nat': 'true'}}
        INCUS.verify_network(bridge, CONFIG)
        for key, value in [('ipv4.address', 'auto'), ('ipv4.nat', 'false'), ('ipv6.address', 'auto')]:
            wrong = copy.deepcopy(bridge); wrong['config'][key] = value
            with self.subTest(key=key), self.assertRaises(INCUS.Failure):
                INCUS.verify_network(wrong, CONFIG)

    def test_api_only_404_means_missing(self):
        api = INCUS.API()
        with mock.patch.object(api, 'get', side_effect=INCUS.HTTPFailure(404, 'absent')):
            self.assertIsNone(api.exists('/1.0/test'))
        for code in (401, 403, 409, 500, 503):
            with mock.patch.object(api, 'get', side_effect=INCUS.HTTPFailure(code, 'error')), self.assertRaises(INCUS.HTTPFailure):
                api.exists('/1.0/test')

    def test_only_create_conflict_is_deferred_to_verification(self):
        api = INCUS.API()
        with mock.patch.object(api, 'mutate', side_effect=INCUS.HTTPFailure(409, 'exists')):
            api.create('/1.0/networks', {})
        with mock.patch.object(api, 'mutate', side_effect=INCUS.HTTPFailure(503, 'offline')), self.assertRaises(INCUS.HTTPFailure):
            api.create('/1.0/networks', {})

    def test_async_operation_path_cannot_escape_local_endpoint(self):
        api = INCUS.API()
        for path in ('http://host/steal', '/1.0/../bad', '/1.0/operations/not-hex'):
            with mock.patch.object(api, 'request', return_value=({'type': 'async', 'operation': path}, None)), self.assertRaises(INCUS.Failure):
                api.mutate('POST', '/1.0/networks', {})

    def test_async_operation_success_and_failure(self):
        api = INCUS.API()
        with mock.patch.object(api, 'request', return_value=({'type': 'async', 'operation': '/1.0/operations/abcd-1234'}, None)), \
             mock.patch.object(api, 'get', return_value=({'status_code': 200}, None)):
            api.mutate('POST', '/1.0/networks', {})
        with mock.patch.object(api, 'request', return_value=({'type': 'async', 'operation': '/1.0/operations/abcd-1234'}, None)), \
             mock.patch.object(api, 'get', return_value=({'status_code': 400, 'err': 'injected'}, None)), self.assertRaises(INCUS.Failure):
            api.mutate('POST', '/1.0/networks', {})


class UnixHTTPTests(unittest.TestCase):
    @skip_unless_filesystem_unix_socket
    def test_real_unix_http_status_json_and_etag(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                status = 404 if self.path.endswith('/missing') else 200
                body = b'{"error":"missing"}' if status == 404 else b'{"metadata":{"ok":true}}'
                self.send_response(status)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('ETag', '"fixture"')
                self.end_headers(); self.wfile.write(body)
            def log_message(self, *args):
                pass
        with tempfile.TemporaryDirectory() as root:
            sock = Path(root) / 'api.sock'
            with socketserver.UnixStreamServer(str(sock), Handler) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
                try:
                    api = INCUS.API(sock)
                    self.assertEqual(api.get('/1.0'), ({'ok': True}, '"fixture"'))
                    self.assertIsNone(api.exists('/1.0/missing'))
                finally:
                    server.shutdown(); thread.join(timeout=2)


class IntegrationContractTests(unittest.TestCase):
    def test_desktop_skeleton_is_role_scoped_and_devops_has_no_skeleton(self):
        skeleton = TARGET / 'etc/skel-desktop'
        self.assertTrue(skeleton.is_dir())
        for relative in ('.profile', '.bashrc', '.config/labwc',
                         '.config/systemd/user/podman.service'):
            path = skeleton / relative
            if relative.endswith('podman.service'):
                self.assertFalse(payload_source_exists(path))
            else:
                self.assertTrue(payload_source_exists(path), path)

        generic_skeleton = TARGET / 'etc/skel'
        self.assertFalse(payload_source_exists(generic_skeleton / 'primary'))
        self.assertFalse(payload_source_exists(generic_skeleton / 'devops'))
        hook = payload_read_text(FORKY / 'scripts/late/podman.sh')
        self.assertIn('etc/skel-desktop/.profile.d/71-devops-de.sh', hook)
        self.assertNotIn('etc/skel/devops/', hook)
        profile = payload_read_text(TARGET / 'etc/skel-desktop/.profile.d/71-devops-de.sh')
        self.assertIn('PODMAN_SERVICE_HOME=/nonexistent', profile)
        self.assertIn('PODMAN_SERVICE_CGROUP_PARENT=/system.slice/podman-devops.service', profile)
        self.assertIn('PODMAN_SERVER_CONTAINERS_CONF=/etc/podman-devops/server/containers/containers.conf', profile)
        self.assertIn('unset PODMAN_QUADLET_ROOT', profile)
        self.assertNotIn('PODMAN_QUADLET_ROOT=', profile)

    def test_engine_templates_are_valid_toml_with_correct_paths(self):
        containers = tomllib.loads(payload_read_text(TEMPLATES / 'containers.conf.tmpl'))
        storage = tomllib.loads(
            payload_read_text(TEMPLATES / 'storage.conf.tmpl').replace('@DRIVER@', 'overlay')
        )
        self.assertEqual(containers['engine']['cgroup_manager'], 'cgroupfs')
        self.assertEqual(containers['engine']['runtime'], 'crun')
        self.assertEqual(containers['engine']['runtimes']['crun'],
                         [str(HOST.OCI_ADAPTER)])
        hook = payload_read_text(FORKY / 'scripts/late/podman.sh')
        self.assertIn('installer_compile_native_helper podman-crun || return', hook)
        self.assertIn('installer_compile_native_helper podman-serve || return', hook)
        self.assertNotIn('stage_target_asset "$(installer_repo_file_value hooks/target/usr/local/libexec/desktop/podman-devops-crun)"', hook)
        source = payload_read_text(TARGET / 'usr/local/libexec/podman-devops-host')
        self.assertIn('managed = {str(OCI_ADAPTER): adapter_digest}', source)
        self.assertIn('validate_engine_runtime(host)', source)
        self.assertEqual(containers['engine']['tmp_dir'],
                         '/run/podman-devops/libpod/tmp')
        self.assertEqual(containers['engine']['volume_path'], '/pool/podman/volumes')
        self.assertEqual(containers['network']['network_config_dir'],
                         '/pool/podman/networks')
        self.assertEqual(storage['storage']['graphroot'], '/pool/podman/storage')
        self.assertEqual(storage['storage']['runroot'], '/run/podman-devops/containers')
        client = tomllib.loads(payload_read_text(TEMPLATES / 'client.conf'))
        self.assertTrue(client['engine']['remote'])
        self.assertEqual(
            client['engine']['service_destinations']['devops']['uri'],
            'unix:///run/podman-devops/podman.sock',
        )
        self.assertNotIn('storage', client)
        tomllib.loads(payload_read_text(TEMPLATES / 'registries.conf'))

    def test_pid1_manages_the_rootless_service_without_a_user_manager(self):
        api = payload_read_text(TEMPLATES / 'podman-devops.service.tmpl')
        socket_unit = payload_read_text(TEMPLATES / 'podman-devops.socket')
        reboot = payload_read_text(TEMPLATES / 'podman-devops-restart.service.tmpl')
        for line in ('User=devops', 'Group=devops', 'Delegate=yes',
                     'DelegateSubgroup=podman-api', 'Slice=system.slice',
                     'ExecStart=/usr/local/libexec/podman-devops-serve',
                     'RuntimeDirectory=podman-devops', 'ProtectHome=yes',
                     'Environment=HOME=/nonexistent',
                     'Environment=XDG_RUNTIME_DIR=/run/podman-devops',
                     'Environment=XDG_DATA_HOME=/pool/podman/xdg-data',
                     'Environment=XDG_CACHE_HOME=/pool/podman/xdg-cache',
                     'Environment=CONTAINERS_CONF=/etc/podman-devops/server/containers/containers.conf',
                     'Environment=CONTAINERS_STORAGE_CONF=/etc/podman-devops/server/containers/storage.conf',
                     'ExecStartPre=+/usr/local/libexec/podman-devops-host verify-start',
                     'CPUWeight=@CPU_WEIGHT@', 'IOWeight=@IO_WEIGHT@',
                     'TasksMax=@TASKS_MAX@', 'MemoryHigh=@MEMORY_HIGH@',
                     'MemoryMax=@MEMORY_MAX@'):
            self.assertIn(line, api)
        self.assertIn('KillMode=process', api)
        self.assertNotIn('NoNewPrivileges=yes', api)
        self.assertNotIn('/run/user/', api)
        self.assertNotIn('Environment=DBUS_SESSION_BUS_ADDRESS=', api)
        self.assertIn('ListenStream=/run/podman-devops/podman.sock', socket_unit)
        self.assertIn('SocketUser=devops', socket_unit)
        self.assertIn('SocketGroup=devops', socket_unit)
        self.assertIn('Service=podman-devops.service', socket_unit)
        self.assertIn('/usr/bin/podman --remote --url=unix:///run/podman-devops/podman.sock start', reboot)
        self.assertIn('--filter should-start-on-boot=true', reboot)
        self.assertIn('ExecStop=/usr/bin/podman --remote=false stop --service --all --time 20', reboot)
        self.assertNotIn('ExecStop=/usr/bin/podman --remote --url=', reboot)
        self.assertIn('Environment=CONTAINERS_CONF=/etc/podman-devops/server/containers/containers.conf', reboot)
        self.assertIn('Environment=CONTAINERS_STORAGE_CONF=/etc/podman-devops/server/containers/storage.conf', reboot)
        self.assertNotRegex(reboot, r'(?m)^Requires=.*podman-devops-bootstrap[.]service')
        self.assertIn('Wants=podman-devops-bootstrap.service podman-devops.service\n', reboot)
        self.assertIn('ExecStartPre=/usr/bin/systemctl is-active --quiet podman-devops-bootstrap.service', reboot)
        self.assertNotIn('ExecStartPre=+/usr/local/libexec/podman-devops-host verify-start', reboot)
        self.assertIn('After=podman-devops-bootstrap.service podman-devops.service\n', reboot)
        self.assertNotIn('Requires=podman-devops-bootstrap.service podman-devops.service', reboot)
        self.assertNotIn('NoNewPrivileges=yes', reboot)
        self.assertFalse(payload_source_exists(TEMPLATES / 'user-manager.conf.tmpl'))
        self.assertFalse(payload_source_exists(TEMPLATES / 'user-slice.conf.tmpl'))
        self.assertFalse(payload_source_exists(TEMPLATES / 'podman.service.tmpl'))
        self.assertFalse(payload_source_exists(TEMPLATES / 'podman.socket'))
        bootstrap = payload_read_text(TARGET / 'etc/systemd/system/podman-devops-bootstrap.service')
        self.assertNotIn('systemd-logind.service', bootstrap)
        self.assertNotIn('systemd-user-sessions.service', bootstrap)
        self.assertNotIn('/run/user/', bootstrap)
        self.assertIn('Wants=podman-devops.socket', bootstrap)
        tmpfiles = payload_read_text(TARGET / 'etc/tmpfiles.d/55-podman-devops.conf')
        self.assertIn('d /run/podman-devops 0710 devops devops -', tmpfiles)

    def test_service_account_has_no_home_linger_user_units_or_desktop_inheritance(self):
        self.assertEqual(HOST.HOME, Path('/nonexistent'))
        self.assertFalse(hasattr(HOST, 'SERVICE_ACCOUNT_FORBIDDEN_HOME_PATHS'))
        self.assertFalse(hasattr(HOST, 'SERVICE_ACCOUNT_MASKED_USER_UNITS'))
        source = payload_read_text(TARGET / 'usr/local/libexec/podman-devops-host')
        self.assertIn('def reject_user_manager_state(uid: int)', source)
        self.assertIn("Path('/var/lib/systemd/linger') / USER", source)
        self.assertNotIn("'/usr/bin/loginctl'", source)
        self.assertNotIn("'/usr/bin/systemctl', '--user'", source)
        self.assertNotIn('systemctl --user', source)
        self.assertNotIn("HOME / '.config/systemd/user'", source)
        self.assertNotIn('/usr/sbin/runuser', source)
        self.assertIn("USER_RUNTIME_ROOT / str(uid) / 'bus'", source)
        self.assertIn("USER_RUNTIME_ROOT / str(uid) / 'systemd'", source)
        self.assertIn('def reject_service_account_home()', source)
        self.assertIn("raise Failure('/pool must be root:devops mode 3775')", source)
        firstboot = payload_read_text(FORKY / 'scripts/firstboot/04-validation.sh')
        self.assertIn('devops_processes=$(/usr/bin/python3 -I -B /var/lib/firstboot/lib/service-account-processes.py "$uid")', firstboot)
        self.assertNotIn('ps -U', firstboot)
        for process in ('pipewire', 'wireplumber', 'mako', 'gpg-agent', 'ssh-agent',
                        'dbus-broker', 'polkit-mate-aut', 'xdg-desktop-por'):
            self.assertIn(process, firstboot)
        with mock.patch.object(HOST, 'run', return_value='') as run:
            HOST.service_command(['/usr/bin/true'])
        command = run.call_args.args[0]
        self.assertEqual(command[:2], ['/usr/bin/env', '-i'])
        self.assertIn('HOME=/root', command)
        self.assertNotIn('HOME=/nonexistent', command)
        self.assertFalse(any(item.startswith('XDG_') for item in command))
        self.assertNotIn('DBUS_SESSION_BUS_ADDRESS=unix:', command)

        smoke_path = FORKY.parents[1] / 'tools/podman-incus-smoke.py'
        smoke = types.ModuleType('podman_incus_smoke')
        smoke.__file__ = str(smoke_path)
        exec(compile(payload_read_bytes(smoke_path), str(smoke_path), 'exec'), smoke.__dict__)
        self.assertFalse(hasattr(smoke, 'SERVICE_ACCOUNT_FORBIDDEN_HOME_PATHS'))
        self.assertFalse(hasattr(smoke, 'SERVICE_ACCOUNT_MASKED_USER_UNITS'))
        smoke_source = payload_read_text(smoke_path)
        self.assertIn('0 < user.pw_uid < 1000', smoke_source)
        self.assertIn("user.pw_dir == '/nonexistent'", smoke_source)
        self.assertIn("Path('/data/accounts/devops')", smoke_source)
        self.assertIn("f'user@{user.pw_uid}.service'", smoke_source)
        self.assertIn("manager.returncode != 0", smoke_source)
        self.assertIn("Path('/var/lib/systemd/linger/devops')", smoke_source)
        self.assertIn("runtime_user = Path('/run/user') / str(user.pw_uid)", smoke_source)
        self.assertIn("unit_state('podman-devops.service')", smoke_source)
        self.assertNotIn('for unit in SERVICE_ACCOUNT_MASKED_USER_UNITS:', smoke_source)

    def test_no_container_sudo_bridge_or_container_ssh_credentials(self):
        sudo = payload_read_text(TARGET / 'etc/sudoers.d/account.tmpl')
        self.assertNotIn('PODBIN', sudo)
        self.assertNotIn('PODMAN_SERVICE', sudo)
        self.assertFalse(payload_source_exists(TARGET / 'usr/local/sbin/podbin.tmpl'))
        self.assertFalse(payload_source_exists(TARGET / 'data/config/podman/templates/rootless'))
        self.assertIn('DenyUsers devops', payload_read_text(FORKY / 'ssh/sshd_config'))

    def test_selected_addon_installs_real_clients_and_profile(self):
        packages = payload_read_text(FORKY / 'classes/class-addon/podman.cfg')
        active = next(line for line in packages.splitlines() if line.startswith('d-i pkgsel/include string'))
        for package in ('podman', 'docker-cli', 'docker-compose', 'python3', 'uidmap',
                        'netavark', 'aardvark-dns', 'iproute2', 'nftables',
                        'systemd-resolved'):
            self.assertIn(package, active.split())
        self.assertNotIn('docker.io', active.split())
        self.assertNotIn('podman-docker', active.split())
        self.assertNotIn('dbus-user-session', active.split())
        hook = payload_read_text(FORKY / 'scripts/late/podman.sh')
        self.assertIn('install_target_account_shell_assets', hook)
        self.assertTrue(payload_source_is_file(TARGET / 'data/docs/podman-devops.md'))

    def test_all_host_profiles_use_devops(self):
        profiles = list((FORKY / 'hosts/profiles').glob('*.env'))
        self.assertEqual(len(profiles), 10)
        for path in profiles:
            text = payload_read_text(path)
            self.assertIn('PODMAN_USER="devops"', text)
            self.assertIn('PODMAN_USER_HOME="/nonexistent"', text)
            self.assertNotIn('PODMAN_USER="podsvc"', text)
            self.assertNotIn('/data/accounts/devops', text)

    def test_shared_pool_is_sticky_and_private_store_not_shared(self):
        tmpfiles = payload_read_text(TARGET / 'etc/tmpfiles.d/10-runtime-storage-roots.conf').replace('__INSTALLER_DIR_POOL__', '/pool').replace('__INSTALLER_DIR_POOL_PODMAN__', '/pool/podman')
        self.assertRegex(tmpfiles, r'd\s+/pool\s+3775\s+root\s+devops')
        self.assertRegex(tmpfiles, r'd\s+/pool/podman\s+0711\s+root\s+root')

    def test_profile_has_native_selectors_without_identity_impersonation(self):
        text = payload_read_text(TARGET / 'etc/skel-desktop/.profile.d/71-devops-de.sh').split('podman_devops_apply_environment() {', 1)[1]
        self.assertIn('CONTAINER_HOST=unix:///run/podman-devops/podman.sock', text)
        self.assertIn('DOCKER_HOST=$CONTAINER_HOST', text)
        self.assertIn('unset CONTAINER_CONNECTION', text)
        self.assertNotIn('\n  HOME=', text)
        self.assertNotIn('\n  XDG_RUNTIME_DIR=', text)
        self.assertNotIn('\n  CONTAINERS_STORAGE_CONF=', text)

    def test_bootstrap_has_no_service_user_bus_or_logind_dependency(self):
        text = payload_read_text(TARGET / 'etc/systemd/system/podman-devops-bootstrap.service')
        active = {line.split('=', 1)[0]: line.split('=', 1)[1]
                  for line in text.splitlines() if '=' in line and not line.lstrip().startswith('#')}
        # Soft Wants + After preserves boot ordering with app-veth.service without
        # blocking the rootless Podman API daemon or offline containers if app-veth is down.
        self.assertNotIn('app-veth.service', active.get('Requires', '').split())
        self.assertIn('app-veth.service', active['Wants'].split())
        self.assertIn('podman-devops.socket', active['Wants'].split())
        self.assertIn('app-veth.service', active['After'].split())
        self.assertEqual(active['ProtectHome'], 'yes')
        self.assertEqual(active['ProtectSystem'], 'strict')
        self.assertEqual(active['ReadWritePaths'], '/run/lock /run/podman-devops')
        self.assertEqual(active['NoNewPrivileges'], 'yes')
        self.assertNotIn('systemd-logind.service', text)
        self.assertNotIn('systemd-user-sessions.service', text)
        self.assertNotIn('DBUS_SESSION_BUS_ADDRESS', text)
        api_unit = payload_read_text(TEMPLATES / 'podman-devops.service.tmpl')
        api_active = {line.split('=', 1)[0]: line.split('=', 1)[1]
                      for line in api_unit.splitlines() if '=' in line and not line.lstrip().startswith('#')}
        self.assertEqual(api_active['Requires'].split(), ['podman-devops.socket'])
        self.assertIn('app-veth.service', api_active['Wants'].split())
        self.assertIn('app-veth.service', api_active['After'].split())

    def test_incus_confined_group_is_not_elevated(self):
        qemu = payload_read_text(FORKY / 'scripts/common/virtualization.sh')
        self.assertIn('incus-admin', qemu)
        self.assertNotIn('--append --groups incus-admin', qemu)
        dropin = payload_read_text(TARGET / 'etc/systemd/system/incus-user.service.d/20-bootstrap.conf')
        self.assertIn('Requires=incus-host.service', dropin)


if __name__ == '__main__':
    unittest.main()
