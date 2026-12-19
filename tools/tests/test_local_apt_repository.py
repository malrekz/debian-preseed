#!/usr/bin/python3
"""Offline regression tests; assemble tiny fixture archives, never build software."""

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[2] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import contextlib
import gzip
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct
import tarfile
import zlib
import tempfile
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[2] / 'd-i/debian/hooks/target/usr/local/libexec/apt-repo-local'
loader = importlib.machinery.SourceFileLoader('local_apt_repository', str(SOURCE))
spec = importlib.util.spec_from_loader(loader.name, loader)
repo = importlib.util.module_from_spec(spec)
loader.exec_module(repo)
repo.ENV['HOME'] = os.environ['HOME']


def fixture(path, version='1.0', package='fixture-app', arch='all', depends='libc6, libexample (>= 1) | libother, libextra:any'):
    control = {'Package': package, 'Version': version, 'Architecture': arch,
               'Maintainer': 'Offline Test <test@localhost>', 'Description': 'Offline repository fixture'}
    if depends:
        control['Depends'] = depends
    streams = []
    for name, data in [('control', repo.control_bytes(control)), ('usr/share/fixture-app/data', b'unchanged payload\n')]:
        target = io.BytesIO()
        with tarfile.open(fileobj=target, mode='w:', format=tarfile.GNU_FORMAT) as archive:
            member = tarfile.TarInfo('./' + name)
            member.size = len(data)
            member.mode = 0o644
            member.mtime = 0
            archive.addfile(member, io.BytesIO(data))
        streams.append(gzip.compress(target.getvalue(), mtime=0))
    with path.open('xb') as out:
        out.write(b'!<arch>\n')
        for name, data in [('debian-binary', b'2.0\n'), ('control.tar.gz', streams[0]), ('data.tar.gz', streams[1])]:
            out.write(repo.ar_header(name, len(data)))
            out.write(data)
            if len(data) % 2:
                out.write(b'\n')
    os.chmod(path, 0o600)
    return streams[1]


def install_source_template(repository):
    """Stage the checked-in runtime template exactly as software.sh does."""
    source = Path(__file__).resolve().parents[2] / 'd-i/debian/hooks/target/usr/local/share/desktop/software/apt-repo-local.sources.in.tmpl'
    repository.source_template.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    repository.source_template.write_bytes(source.read_bytes())
    repository.source_template.chmod(0o644)


class RepositoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Keep the production ownership check and use the private guest tree.
        cls.base = Path('/workspace/apt-repo-local-tests')
        cls.base.mkdir(mode=0o755, exist_ok=True)

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(dir=self.base))
        self.root = self.directory / 'software'
        self.etc = self.directory / 'etc'
        self.repository = repo.Repository(self.root, self.etc)
        install_source_template(self.repository)
        self.package = self.directory / 'input.deb'
        self.payload = fixture(self.package)

    def tearDown(self):
        home = self.root / 'repository-signing'
        if home.exists():
            subprocess.run(['/usr/bin/gpgconf', '--homedir', str(home), '--kill', 'gpg-agent'], check=False, capture_output=True)
        shutil.rmtree(self.directory)


    def test_ledger_icon_is_normalized_before_package_publication(self):
        def png(width, height):
            def chunk(name, data):
                return (struct.pack(">I", len(data)) + name + data
                        + struct.pack(">I", zlib.crc32(name + data)))
            return (b"\x89PNG\r\n\x1a\n"
                    + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
                    + chunk(b"IDAT", zlib.compress((b"\0" + b"\xff\0\0\x80" * width) * height))
                    + chunk(b"IEND", b""))

        path = self.directory / "ledger.png"
        for dimensions, expected in (((1024, 1024), (512, 512)),
                                     ((1024, 256), (512, 128)),
                                     ((128, 128), (128, 128))):
            with self.subTest(dimensions=dimensions):
                original = png(*dimensions)
                path.write_bytes(original)
                blob = repo.read_vendor_icon("ledger", path)
                self.assertEqual(repo.ledger_png_dimensions(blob), expected)
                self.assertEqual(path.read_bytes(), original)
                if dimensions == expected:
                    self.assertEqual(blob, original)

        # Verify the cache identity and actual Debian data member agree.
        # All fixture paths are owned by this private test directory.
        original = png(1024, 256)
        path.write_bytes(original)
        tree = self.directory / "ledger-tree"
        tree.mkdir(mode=0o755)
        (tree / "AppRun").write_bytes(b"fixture")
        control = {"Package": "ledger", "Version": "1.0+localrepo1",
                   "Architecture": "amd64", "Maintainer": "Fixture <root@localhost>",
                   "Description": "Fixture", "X-Local-Source-Digest": "a" * 64}
        output = self.directory / "ledger.deb"
        icon_payloads = {}
        with mock.patch.dict(repo.VENDOR_ICONS, {"ledger": (str(path),)}), \
                mock.patch.object(repo, "repack_recipe", return_value="fixture-recipe"):
            key, _, snapshots = repo.vendor_cache_identity(
                tree, "/opt/ledger", control, {}, "ledger", icon_payloads=icon_payloads)
            normalized = icon_payloads[str(path)]
            self.assertEqual(repo.ledger_png_dimensions(normalized), (512, 128))
            self.assertEqual(key, repo.vendor_cache_identity(
                tree, "/opt/ledger", control, {}, "ledger")[0])
            with mock.patch.object(repo, "read_vendor_icon",
                                   side_effect=AssertionError("icon decoded twice")):
                repo.assemble_binary_package(output, tree, "/opt/ledger", control,
                                             {}, "ledger", icon_payloads=icon_payloads)
            repo.verify_vendor_cache_snapshot(snapshots)
        with output.open("rb") as stream:
            for name, size, offset in repo.ar_members(stream):
                if name == "data.tar.xz":
                    stream.seek(offset)
                    with tarfile.open(fileobj=io.BytesIO(stream.read(size)), mode="r:xz") as archive:
                        self.assertEqual(archive.extractfile("./" + str(path).lstrip("/")).read(),
                                         normalized)
                    break
            else:
                self.fail("Ledger data archive missing")
        self.assertEqual(path.read_bytes(), original)

        path.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"
                         + struct.pack(">II", 4097, 1) + b"\0" * 9)
        with self.assertRaises(repo.Error):
            repo.read_vendor_icon("ledger", path)

    def test_vendor_assembly_cache_reuses_bytes_and_invalidates_payload(self):
        tree = self.directory / "vendor-tree"
        tree.mkdir(mode=0o755)
        payload = tree / "program"
        payload.write_bytes(b"fixture-one")
        payload.chmod(0o755)
        control = {"Package": "postman", "Version": "1.0+localrepo1",
                   "Architecture": "amd64", "Maintainer": "Fixture <root@localhost>",
                   "Description": "Fixture", "X-Local-Source-Digest": "a" * 64}
        state = {"postman.installed": "fixture"}
        with mock.patch.object(repo, "repack_recipe", return_value="fixture-recipe"):
            first = self.directory / "first.deb"
            self.repository.assemble_cached_vendor(first, tree, "/opt/postman", control, state, "postman")
            with mock.patch.object(repo, "assemble_binary_package", side_effect=AssertionError("warm cache reassembled")):
                second = self.directory / "second.deb"
                self.repository.assemble_cached_vendor(second, tree, "/opt/postman", control, state, "postman")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            key1, _, _ = repo.vendor_cache_identity(tree, "/opt/postman", control, state, "postman")
            payload.write_bytes(b"fixture-two")
            key2, _, _ = repo.vendor_cache_identity(tree, "/opt/postman", control, state, "postman")
            self.assertNotEqual(key1, key2)
            payload.chmod(0o644)
            key3, _, _ = repo.vendor_cache_identity(tree, "/opt/postman", control, state, "postman")
            self.assertNotEqual(key2, key3)

    def test_authenticated_repack_record_and_recipe_invalidation(self):
        directory = self.directory / 'derived'
        secret = b'x' * 32
        digest = repo.digest_file(self.package)
        fields = repo.inspect_deb(self.package, self.repository.architectures)
        policy = {'remove_depends': ['libexample'], 'local_revision': 1}
        with mock.patch.object(repo, 'repack_recipe', return_value='test-recipe-v1'):
            key = repo.repack_identity(fields, digest, policy, ['libexample'], {})
            self.assertNotEqual(key, repo.repack_identity(fields, digest,
                                dict(policy, local_revision=2), ['libexample'], {}))
            self.assertNotEqual(key, repo.repack_identity(fields, 'a' * 64, policy, ['libexample'], {}))
            self.assertNotEqual(key, repo.repack_identity(fields, digest, policy, ['libexample'], {'fixture': b'changed'}))
        repo.retain_repack(directory, self.package, digest, key, secret)
        record = directory / digest
        destination = self.directory / 'restored.deb'
        repo.restore_repack(record, destination, key, secret)
        self.assertEqual(repo.digest_file(destination), digest)
        destination.unlink()
        for candidate, authority in [('f' * 64, secret), (key, b'y' * 32), (key, None)]:
            with self.assertRaises(repo.Error):
                repo.restore_repack(record, destination, candidate, authority)
            self.assertFalse(destination.exists())
        with record.open('r+b') as stream:
            stream.seek(-1, os.SEEK_END)
            stream.write(b'X')
        with self.assertRaises(repo.Error):
            repo.restore_repack(record, destination, key, secret)
        self.assertFalse(destination.exists())

    def test_local_repack_cache_reuses_transformation_without_resigning_cache(self):
        fields = repo.inspect_deb(self.package, self.repository.architectures)
        digest = repo.digest_file(self.package)
        policy = {'remove_depends': ['libexample'], 'local_revision': 1}
        with self.repository.locked(), mock.patch.object(repo, 'repack_recipe', return_value='test-recipe-v1'):
            first = self.repository.inbox / '.first.part'
            second = self.repository.inbox / '.second.part'
            self.repository.rewrite_cached(self.package, first, fields, ['libexample'], policy, {}, digest)
            self.assertTrue(list((self.repository.root / 'state/repack-cache-v1').iterdir()))
            with mock.patch.object(repo, 'rewrite_depends', side_effect=AssertionError('unexpected cache miss')):
                self.repository.rewrite_cached(self.package, second, fields, ['libexample'], policy, {}, digest)
            self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_external_repack_hit_avoids_local_rewrite_and_external_export(self):
        fields = repo.inspect_deb(self.package, self.repository.architectures)
        digest = repo.digest_file(self.package)
        policy = {'remove_depends': ['libexample'], 'local_revision': 1}
        transport = self.directory / '.repack-cache.fixture'
        transport.mkdir(mode=0o700)
        for directory in ('incoming', 'outgoing'):
            (transport / directory).mkdir(mode=0o700)
        (transport / 'export').touch(mode=0o600)
        self.repository._repack_transport = transport
        self.repository._repack_secret = b'x' * 32
        with self.repository.locked(), mock.patch.object(repo, 'repack_recipe', return_value='test-recipe-v1'):
            first = self.repository.inbox / '.first.part'
            second = self.repository.inbox / '.second.part'
            self.repository.rewrite_cached(self.package, first, fields, ['libexample'], policy, {}, digest)
            key = repo.repack_identity(fields, digest, policy, ['libexample'], {})
            local = self.repository.root / 'state/repack-cache-v1' / key
            repo.retain_repack(transport / 'incoming', first, digest, key, b'x' * 32)
            before = local.stat()
            with mock.patch.object(repo, 'rewrite_depends', side_effect=AssertionError('unexpected cache miss')), \
                    mock.patch.object(repo, 'retain_repack', wraps=repo.retain_repack) as retain:
                self.repository.rewrite_cached(self.package, second, fields, ['libexample'], policy, {}, digest,
                                               external=True)
                retain.assert_not_called()
            self.assertEqual(second.read_bytes(), first.read_bytes())
            self.assertEqual(local.stat().st_ino, before.st_ino)
            self.assertEqual(local.stat().st_mtime_ns, before.st_mtime_ns)
            self.assertEqual((transport / 'outgoing' / (digest + '.hit')).read_text(), digest + '\n')
            self.assertFalse((transport / 'outgoing' / digest).exists())

    def test_ingest_signed_indexes_and_no_nested_apt(self):
        with self.repository.locked():
            item = self.repository.ingest(self.repository.stage(self.package))
            self.repository.publish()
            self.assertTrue((self.repository.repo / item['filename']).is_file())
            self.assertFalse(list(self.repository.inbox.glob('*.deb')))
            self.assertIn('pool/', (self.repository.repo / 'Packages').read_text())
            self.assertEqual(gzip.decompress((self.repository.repo / 'Packages.gz').read_bytes()), (self.repository.repo / 'Packages').read_bytes())
            self.assertIn('Acquire-By-Hash: yes', (self.repository.repo / 'Release').read_text())
            self.assertEqual(self.repository.keyring, self.etc / 'apt/keyrings/apt-repo-local.gpg')
            self.assertTrue(self.repository.keyring.is_file())
            self.assertEqual(self.repository.source, self.etc / 'apt/sources.list.d/apt-repo-local.sources')
            self.assertTrue(self.repository.source.is_file())
            self.assertIn('By-Hash: force', self.repository.source.read_text())
            subprocess.run(['/usr/bin/gpgv', '--keyring', str(self.repository.keyring), str(self.repository.repo / 'InRelease')], check=True, capture_output=True)
            for parent in (self.repository.repo / item['filename']).parents:
                if parent == self.root:
                    break
                self.assertEqual(parent.stat().st_mode & 0o005, 0o005)
        source = SOURCE.read_text()
        self.assertNotIn('"/usr/bin/apt', source)
        self.assertNotIn('"--install"', source)

    def test_empty_repository_is_signed(self):
        with self.repository.locked():
            self.repository.publish()
            self.assertEqual((self.repository.repo / 'Packages').read_bytes(), b'')
            self.assertTrue((self.repository.repo / 'InRelease').is_file())

    def test_dependency_metadata_only(self):
        with self.repository.locked():
            record = self.repository.ingest(self.repository.stage(self.package),
                {'automatic': False, 'remove_depends': ['libexample', 'libextra'], 'local_revision': 1})
            self.repository.publish()
            self.assertEqual(record['version'], '1.0+localrepo1')
            self.assertEqual(record['control']['Depends'], 'libc6, libother')
            with (self.repository.repo / record['filename']).open('rb') as stream:
                for name, size, offset in repo.ar_members(stream):
                    if name == 'data.tar.gz':
                        stream.seek(offset)
                        self.assertEqual(stream.read(size), self.payload)

    def test_unknown_dependency_rejected(self):
        with self.assertRaises(repo.Error):
            repo.remove_dependencies('libc6, libother', ['not-present'])

    def test_reject_html_wrong_arch_and_identity(self):
        with self.repository.locked():
            html = self.directory / 'html.deb'
            html.write_text('<html>not a package</html>')
            for path in [html]:
                with self.assertRaises(repo.Error):
                    self.repository.ingest(self.repository.stage(path))
            with self.assertRaises(repo.Error):
                self.repository.ingest(self.repository.stage(self.package), expected=('other-package', 'all'))
            wrong = self.directory / 'wrong.deb'
            fixture(wrong, arch='not-a-real-arch')
            with self.assertRaises(repo.Error):
                self.repository.ingest(self.repository.stage(wrong))

    def test_atomic_signing_failure_retains_previous_generation(self):
        with self.repository.locked():
            self.repository.ingest(self.repository.stage(self.package))
            self.repository.publish()
            before = os.readlink(self.repository.repo / 'current')
            second = self.directory / 'new.deb'
            fixture(second, version='2.0')
            incoming = self.repository.stage(second)
            self.repository.ingest(incoming)
            original = repo.run
            def fail_signing(argv, **kwargs):
                if '--clearsign' in argv:
                    raise repo.Error('injected signature failure')
                return original(argv, **kwargs)
            with mock.patch.object(repo, 'run', side_effect=fail_signing):
                with self.assertRaises(repo.Error):
                    self.repository.publish()
            self.assertEqual(os.readlink(self.repository.repo / 'current'), before)
            self.assertTrue(incoming.exists())
            self.assertIn('Version: 1.0\n', (self.repository.repo / 'Packages').read_text())

    def test_reject_same_version_changed_bytes_and_downgrade(self):
        with self.repository.locked():
            self.repository.ingest(self.repository.stage(self.package))
            self.repository.publish()
            for version, depends in [('1.0', 'libchanged'), ('0.9', 'libc6')]:
                path = self.directory / (version + '.deb')
                fixture(path, version=version, depends=depends)
                with self.assertRaises(repo.Error):
                    self.repository.ingest(self.repository.stage(path))
            self.assertEqual(self.repository.catalog['packages']['fixture-app:all']['version'], '1.0')

    def test_static_package_never_downloads(self):
        with self.repository.locked():
            self.repository.ingest(self.repository.stage(self.package), {'automatic': False, 'url': 'https://example.test/pkg'})
            self.repository.publish()
            with mock.patch.object(repo, 'download', side_effect=AssertionError('unexpected network')):
                self.repository.refresh()

    def test_delete_publishes_empty_keeps_cached_pool(self):
        with self.repository.locked():
            item = self.repository.ingest(self.repository.stage(self.package))
            self.repository.publish()
            with mock.patch('builtins.input', return_value='1'):
                repo.interactive_delete(self.repository)
            self.assertEqual((self.repository.repo / 'Packages').read_bytes(), b'')
            self.assertTrue((self.repository.repo / item['filename']).exists())
            self.assertIn('fixture-app:all', self.repository.catalog['disabled_seeds'])

    def test_https_only(self):
        for value in ['http://example.test/a', 'https://u:p@example.test/a', 'https://example.test/a\n', 'file:///etc/passwd']:
            with self.assertRaises(repo.Error):
                repo.https_url(value)
        self.assertEqual(repo.https_url('https://example.test/raw?id=1'), 'https://example.test/raw?id=1')

    def test_release_asset_urls_discover_project_releases(self):
        for url, kind, expected in [
            ('https://github.com/team/app/releases/download/v1.0/fixture-app_1.0_amd64.deb', 'github',
             'https://api.github.com/repos/team/app/releases?per_page=100'),
            ('https://gitlab.example.test/team/app/-/releases/v1.0/downloads/fixture-app_1.0_amd64.deb', 'gitlab',
             'https://gitlab.example.test/api/v4/projects/team%2Fapp/releases?per_page=100&order_by=released_at&sort=desc'),
            ('https://sourceforge.net/projects/app/files/1.0/fixture-app_1.0_amd64.deb/download', 'sourceforge',
             'https://sourceforge.net/projects/app/rss?path=/&limit=100'),
        ]:
            source = repo.source_for(url)
            self.assertEqual(source['kind'], kind)
            self.assertEqual(source['url'], expected)
            self.assertEqual(source['family'], 'fixture-app_{version}_amd64.deb')
        raw = 'https://example.test/raw?id=1'
        self.assertEqual(repo.source_for(raw), {'kind': 'direct', 'url': raw})

    def test_release_api_urls_and_malformed_metadata(self):
        for url, kind in [
            ('https://api.github.com/repos/team/app/releases/tags/v1.0', 'github'),
            ('https://gitlab.example.test/api/v4/projects/team%2Fapp/releases/v1.0', 'gitlab'),
        ]:
            source = repo.source_for(url)
            self.assertEqual(source['kind'], kind)
            self.assertIn('/releases?per_page=100', source['url'])
        source = repo.source_for('https://github.com/team/app/releases/latest')
        for document in [{}, [None], [{'tag_name': 'v1.0', 'published_at': '2026-01-01T00:00:00Z', 'assets': 'invalid'}]]:
            with mock.patch.object(self.repository.discovery, 'metadata', return_value=json.dumps(document).encode()):
                with self.assertRaises(repo.Error):
                    self.repository.discovery.release(source, 'fixture-app', 'amd64', self.directory)

    def test_prebuilt_payload_archival_preserves_bytes_and_hardlinks(self):
        tree = self.directory / 'prebuilt'
        tree.mkdir()
        binary = tree / 'AppRun'
        binary.write_bytes(b'prebuilt-payload-bytes\0not-executed')
        binary.chmod(0o6755)
        os.link(binary, tree / 'hardlink')
        (tree / 'symlink').symlink_to('AppRun')
        repo.normalize_staged_tree(tree)
        self.assertEqual(binary.stat().st_mode & 0o7777, 0o755)
        output = self.directory / 'vendor.deb'
        fields = {'Package': 'fixture-app', 'Version': '1.0+localrepo1', 'Architecture': 'amd64',
                  'Maintainer': 'Offline Test <test@localhost>', 'Description': 'Prebuilt fixture'}
        repo.assemble_binary_package(output, tree, '/opt/fixture-app', fields,
                                     {'tuta.installed.sha256': 'a' * 64 + '\n'}, 'tuta')
        self.assertEqual(repo.inspect_deb(output, {'amd64', 'all'})['Version'], '1.0+localrepo1')
        with output.open('rb') as stream:
            for name, size, offset in repo.ar_members(stream):
                if name == 'data.tar.xz':
                    stream.seek(offset)
                    with tarfile.open(fileobj=io.BytesIO(stream.read(size)), mode='r:xz') as archive:
                        item = archive.getmember('./opt/fixture-app/AppRun')
                        self.assertEqual(item.mode, 0o755)
                        self.assertEqual(archive.extractfile(item).read(), binary.read_bytes())
                        self.assertTrue(archive.getmember('./opt/fixture-app/hardlink').islnk())
                        self.assertTrue(archive.getmember('./opt/fixture-app/symlink').issym())

    def test_prebuilt_payload_escape_rejected(self):
        tree = self.directory / 'unsafe-tree'
        tree.mkdir()
        (tree / 'escape').symlink_to('/etc/passwd')
        with self.assertRaises(repo.Error):
            repo.assemble_binary_package(self.directory / 'unsafe-vendor.deb', tree,
                                         '/opt/fixture-app', {}, {}, 'tuta')

    def test_symlink_source_and_symlink_root_rejected(self):
        link = self.directory / 'link.deb'
        link.symlink_to(self.package)
        with self.repository.locked():
            with self.assertRaises(OSError):
                self.repository.stage(link)
        unsafe = self.directory / 'unsafe'
        unsafe.symlink_to(self.root)
        with self.assertRaises(repo.Error):
            with repo.Repository(unsafe, self.etc).locked():
                pass


@unittest.skipUnless(os.geteuid() == 0, 'root-owned package fixture requires root')
class VendorPackageModeTests(unittest.TestCase):
    def test_vendor_package_never_preserves_privileged_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tree = root / 'postman'
            tree.mkdir()
            for name in ('Postman', 'chrome-sandbox', 'other-helper'):
                path = tree / name
                path.write_bytes(b'fixture payload')
                path.chmod(0o6755)
            repo.normalize_staged_tree(tree)
            output = root / 'postman.deb'
            fields = {'Package': 'postman', 'Version': '1.0+localrepo1',
                      'Architecture': 'amd64', 'Maintainer': 'Offline Test <test@localhost>',
                      'Description': 'Prebuilt fixture'}
            repo.assemble_binary_package(output, tree, '/opt/postman', fields,
                                         {'postman.installed': '1.0|fixture\n'}, 'postman')
            with output.open('rb') as stream:
                for name, size, offset in repo.ar_members(stream):
                    if name != 'data.tar.xz':
                        continue
                    stream.seek(offset)
                    with tarfile.open(fileobj=io.BytesIO(stream.read(size)), mode='r:xz') as archive:
                        self.assertEqual(archive.getmember('./opt/postman/chrome-sandbox').mode, 0o755)
                        for other in ('Postman', 'other-helper'):
                            self.assertEqual(archive.getmember('./opt/postman/' + other).mode, 0o755)
                    break
                else:
                    self.fail('packaged data archive is missing')
            if shutil.which('dpkg-deb'):
                listing = subprocess.check_output(['dpkg-deb', '-c', str(output)], text=True)
                self.assertRegex(listing, r'(?m)^-rwxr-xr-x\s+root/root\s+.*\./opt/postman/chrome-sandbox$')


if __name__ == '__main__':
    unittest.main(verbosity=2)
