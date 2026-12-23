"""Data-only wheel-cache trust tests; run in the reviewed isolated boundary."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import copy
import hashlib
import importlib.util
import os
import tempfile
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / 'scripts/desktop/python-wheelhouse.py'
SPEC = importlib.util.spec_from_file_location('installer_wheelhouse', SOURCE)
WHEELHOUSE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WHEELHOUSE)


class PublicWheelTrustTests(unittest.TestCase):
    def setUp(self):
        self.payload = b'wheel fixture only'
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.filename = 'demo-1.0-py3-none-any.whl'
        self.url = 'https://files.pythonhosted.org/packages/aa/bb/' + self.filename
        self.row = {
            'is_yanked': False, 'is_direct': False,
            'metadata': {'name': 'demo', 'version': '1.0'},
            'download_info': {'url': self.url,
                              'archive_info': {'hashes': {'sha256': self.digest}}},
        }
        self.document = {'urls': [{
            'filename': self.filename, 'url': self.url,
            'packagetype': 'bdist_wheel', 'yanked': False,
            'digests': {'sha256': self.digest}, 'size': len(self.payload),
        }]}

    def resolve(self, row=None, doc=None):
        return WHEELHOUSE.public_record(
            self.row if row is None else row,
            lambda name, version: self.document if doc is None else doc)

    def test_requires_matching_independent_release_record(self):
        self.assertEqual(self.resolve(),
                         (self.digest, len(self.payload), self.filename, self.url))
        doc = copy.deepcopy(self.document)
        doc['urls'][0]['digests']['sha256'] = 'f' * 64
        self.assertIsNone(self.resolve(doc=doc))

    def test_yanked_direct_and_untrusted_origins_are_not_candidates(self):
        for key in ('is_yanked', 'is_direct'):
            row = copy.deepcopy(self.row)
            row[key] = True
            self.assertIsNone(self.resolve(row=row))
        row = copy.deepcopy(self.row)
        row['download_info']['url'] = 'https://example.invalid/' + self.filename
        self.assertIsNone(self.resolve(row=row))
        doc = copy.deepcopy(self.document)
        doc['urls'][0]['yanked'] = True
        self.assertIsNone(self.resolve(doc=doc))

    def test_invalid_size_and_nonwheel_are_rejected(self):
        for size in (0, True, WHEELHOUSE.MAX_WHEEL + 1):
            doc = copy.deepcopy(self.document)
            doc['urls'][0]['size'] = size
            self.assertIsNone(self.resolve(doc=doc))
        doc = copy.deepcopy(self.document)
        doc['urls'][0]['packagetype'] = 'sdist'
        self.assertIsNone(self.resolve(doc=doc))

    def test_release_metadata_is_grouped_and_results_preserve_report_order(self):
        second = copy.deepcopy(self.row)
        second["metadata"]["version"] = "2.0"
        wrong = copy.deepcopy(self.row)
        wrong["download_info"]["archive_info"]["hashes"]["sha256"] = "f" * 64
        direct = copy.deepcopy(self.row)
        direct["is_direct"] = True
        with mock.patch.object(WHEELHOUSE, "current_metadata", return_value=self.document) as fetch:
            records = WHEELHOUSE.authenticated_records([self.row, second, wrong, direct, self.row])
        self.assertEqual([index for index, _ in records], [0, 1, 4])
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual({call.args[:2] for call in fetch.call_args_list},
                         {("demo", "1.0"), ("demo", "2.0")})
        self.assertTrue(all(0 < call.kwargs["timeout"] <= 8 for call in fetch.call_args_list))

    def test_metadata_lookup_failure_does_not_discard_other_releases(self):
        second = copy.deepcopy(self.row)
        second["metadata"]["version"] = "2.0"
        def metadata(name, version, **kwargs):
            if version == "1.0":
                raise OSError("fixture unavailable")
            return self.document
        with mock.patch.object(WHEELHOUSE, "current_metadata", side_effect=metadata):
            self.assertEqual([index for index, _ in WHEELHOUSE.authenticated_records(
                [self.row, second])], [1])

    def test_preferred_wheel_preparation_defers_only_consuming_hash(self):
        source = (SOURCE.parents[1] / "common/modules/offline-python.sh").read_text()
        prepare = source.split("installer_offline_prepare_python() (", 1)[1].split(
            "installer_offline_restore_python() (", 1)[0]
        self.assertIn('policy=${4:-strict}', prepare)
        self.assertIn('prefer) [ -z "$verified" ] && installer_prefer_cache_allowed', prepare)
        self.assertIn('offline_selection_require_artifact', prepare)
        self.assertIn('elif [ "$policy" = strict ]; then', prepare)
        self.assertIn('installer_offline_prepare_python "$scope" "$pin" "" prefer', source)
        restore = source.split("installer_offline_restore_python() (", 1)[1].split(
            "installer_prefer_restore_python() (", 1)[0]
        self.assertIn('installer_artifact_restore "$digest" "$file" "$size"', restore)

    def test_capture_verifies_bytes_and_rejects_indirect_files(self):
        # The fixture directory is supplied by the isolated test runner.
        for mode in ('valid', 'corrupt', 'symlink'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as name:
                stage = Path(name)
                download = stage / 'download'
                wheels = stage / 'wheels'
                download.mkdir()
                wheels.mkdir()
                source = download / self.filename
                if mode == 'symlink':
                    target = stage / 'indirect'
                    target.write_bytes(self.payload)
                    source.symlink_to(target)
                else:
                    source.write_bytes(self.payload if mode == 'valid' else
                                       b'x' * len(self.payload))
                if mode != 'symlink':
                    source.chmod(0o600)
                (stage / 'missing').write_text(
                    f'{self.digest}|{len(self.payload)}|{self.filename}|{self.url}\n',
                    encoding='ascii')
                fd = os.open(download, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    WHEELHOUSE.capture(stage, fd, os.getuid())
                finally:
                    os.close(fd)
                if mode == 'valid':
                    self.assertEqual((wheels / self.filename).read_bytes(), self.payload)
                    self.assertIn(self.digest, (stage / 'captured').read_text())
                else:
                    self.assertFalse((wheels / self.filename).exists())
                    self.assertEqual((stage / 'captured').read_text(), '')


if __name__ == '__main__':
    unittest.main()
