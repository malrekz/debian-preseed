"""Native AI owner compilation and legacy data compatibility contracts."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import json
import subprocess
import tempfile
import unittest

from ai_native_fixture import KINDS, NATIVE, action_run, build_fixture, core_run, environment

SEED = NATIVE.parents[1]
CATALOG = SEED / 'hooks/target/usr/local/share/desktop/labwc-ai-copilots'


class NativeAIOwners(unittest.TestCase):
    def test_all_native_owners_compile_and_self_test(self):
        with tempfile.TemporaryDirectory(prefix='native-ai-owners-') as name:
            root = Path(name)
            for kind in KINDS:
                with self.subTest(kind=kind):
                    work = root / kind
                    work.mkdir(mode=0o700)
                    binary = build_fixture(kind, work)
                    for args, code in ((['--installer-self-test'], 0),
                                       (['--installer-invalid-argument'], 64)):
                        result = subprocess.run([str(binary), *args], cwd=work, env=environment(work),
                                                stdin=subprocess.DEVNULL, capture_output=True,
                                                text=True, timeout=8)
                        self.assertEqual(result.returncode, code, result.stderr)

    def test_real_catalog_rows_preserve_exact_menu_identity(self):
        with tempfile.TemporaryDirectory(prefix='native-ai-catalog-') as name:
            root = Path(name)
            for family in ('llama', 'whisper'):
                raw = (CATALOG / f'{family}-models.tsv').read_text(encoding='ascii')
                (root / 'catalog.tsv').write_text(raw, encoding='ascii')
                reply = action_run('catalog', root, family)
                self.assertEqual(reply.returncode, 0, reply.stderr)
                expected = []
                for row in raw.splitlines()[1:]:
                    ident, title, language, params, mib, minimum, recommended, cpu, weights, _, _, _, _, notes = row.split('\t')
                    text = (f'{title[:32]:<32}  {language[:12]:<12}  {params[:7]:<7}  '
                            f'{(mib + " MiB")[:9]:>9}  {(minimum + " GiB")[:7]:>7}  '
                            f'{(recommended + " GiB")[:7]:>7}  {cpu[:7]:>7}  {weights[:10]:<10}  {notes[:36]}')
                    expected.append(ident + '\t' + text)
                self.assertEqual(reply.stdout.splitlines(), expected)

    def test_settings_transaction_preserves_legacy_values_and_rejects_unsafe_state(self):
        with tempfile.TemporaryDirectory(prefix='native-ai-settings-') as name:
            root = Path(name)
            before = action_run('settings', root)
            self.assertEqual(before.returncode, 0, before.stderr)
            doc = json.loads(before.stdout)
            self.assertEqual(doc['version'], 1)
            doc['llama']['runtime']['threads'] = '8'
            doc['llama']['runtime']['gpu_layers_overridden'] = '1'
            doc['llama']['prompt_history'] = [{'prompt': 'previous prompt', 'created_at': '1760000000'}]
            directory = root / '.config/labwc-ai-copilots'
            directory.mkdir(parents=True, mode=0o700)
            path = directory / 'settings.json'
            path.write_text(json.dumps(doc))
            path.chmod(0o600)
            result = action_run('settings-update', root, 'fixture-model')
            self.assertEqual(result.returncode, 0, result.stderr)
            after = json.loads(result.stdout)
            doc['codex']['model'] = 'fixture-model'
            self.assertEqual(after, doc)
            self.assertEqual(json.loads(path.read_text()), doc)
            self.assertEqual(path.stat().st_mode & 0o7777, 0o600)
            path.write_text('{"version":1,"version":1}')
            self.assertNotEqual(action_run('settings-update', root, 'different').returncode, 0)
            self.assertEqual(path.read_text(), '{"version":1,"version":1}')

    def test_microphone_cleanup_reports_unknown_inventory_after_default_mute(self):
        with tempfile.TemporaryDirectory(prefix='native-mute-') as name:
            root = Path(name)
            (root / 'sources.txt').write_text(
                'Audio\n  Sources:\n    * 32. alsa_input.usb-test [vol: 1.0]\n'
                '      41. alsa_input.pci-test [vol: 1.0]\n  Streams:\n')
            log = root / 'mute-calls'
            result = core_run('mute', root, 'alsa_input.pci-test')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(log.read_text().splitlines(), ['41', '@DEFAULT_AUDIO_SOURCE@'])
            log.unlink()
            (root / 'enumeration-failure').touch()
            result = core_run('mute', root, 'alsa_input.pci-test')
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(log.read_text().splitlines(), ['@DEFAULT_AUDIO_SOURCE@'])

    def test_retired_perl_sources_have_no_publication_owner(self):
        target = SEED / 'hooks/target/usr/local'
        self.assertFalse((target / 'lib/common/perl5/site_perl/whisper/WhisperMode').exists())
        self.assertFalse((target / 'lib/desktop/perl5/site_perl/ai-copilots/AICopilots').exists())
        for owner in ('whisper-cli-default-model', 'whisper-record-toggle', 'whisper-record-timed',
                      'labwc-mute-default-microphone', 'labwc-ai-copilots-action',
                      'labwc-ai-model-install-root', 'labwc-ai-llama-server'):
            self.assertFalse((target / 'libexec/desktop' / owner).exists())
        policy = (SEED / 'hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        for owner in ('whisper-record-toggle', 'labwc-mute-default-microphone', 'whisper-cli-default-model',
                      'labwc-ai-copilots-action', 'labwc-ai-model-install-root', 'labwc-ai-llama-server'):
            profile = policy.split('profile ' + owner + ' ', 1)[1].split('\n}', 1)[0]
            self.assertNotIn('wrapper-perl', profile)
            self.assertNotIn('PERL5_SITE_PERL', profile)

    def test_whisper_record_server_uses_native_loopback_probe_and_synced_staging_closure(self):
        server = (NATIVE / 'whisper-record-server.nim').read_text(encoding='utf-8')
        self.assertNotIn('child_runner', server)
        self.assertNotIn('/bin/curl', server)
        self.assertIn('wrs_wait_ready', server)
        self.assertIn('SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC', server)
        self.assertIn('signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK)', server)
        self.assertIn('GET /health HTTP/1.1', server)
        recipe = (NATIVE / 'build-waybar-run.py').read_text(encoding='utf-8')
        entry = next(line for line in recipe.splitlines() if "'whisper-record-server':" in line)
        self.assertNotIn('child_runner.nim', entry)
        publisher = (SEED / 'scripts/common/modules/target-publication.sh').read_text(encoding='utf-8')
        for line in publisher.splitlines():
            if 'child_runner.nim' in line or 'whisper-record-timed' in line:
                self.assertNotIn('whisper-record-server', line)
