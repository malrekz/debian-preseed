"""Isolated native AI fixtures. Only private data and fixed synthetic children.

Production entrypoints are never invoked against a real session, service,
microphone, model repository or installed helper. The production compiler
builds the copied source closure; fixture drivers replace only the top-level
entrypoint (and the private fake pactl path). No runtime fixture switch exists
in the installed executables.
"""
from pathlib import Path
import atexit
from functools import lru_cache
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

NATIVE = Path(__file__).resolve().parents[1] / 'scripts/native'
MODULES = {
    'bounded_json.nim': 'labwc-appearance/bounded_json.nim',
    'native_session_account.nim': 'session/account.nim',
    'native_trusted_paths.nim': 'security/trusted_paths.nim',
    'native_process.nim': 'core/process.nim',
    'child_runner.nim': 'hardware/child_runner.nim',
    'ai_coord_state.nim': 'ai-coordination-state.nim',
    **{name.replace('-', '_') + '.nim': name + '.nim' for name in (
        'whisper-state', 'whisper-audio', 'whisper-artifacts', 'whisper-speakers',
        'ai-runtime-config', 'ai-model-catalog', 'ai-model-store',
        'ai-copilot-state', 'ai-action-contract', 'ai-gguf',
        'desktop-picker-runtime')},
}
KINDS = {
    'whisper-record-timed': 'whisper-record-timed.nim',
    'whisper-record-server': 'whisper-record-server.nim',
    'whisper-record-toggle': 'whisper-record-toggle.nim',
    'whisper-record-transcribe': 'whisper-record-transcribe.nim',
    'microphone-privacy': 'labwc-mute-default-microphone.nim',
    'whisper-cli': 'whisper-cli-default-model.nim',
    'ai-action': 'labwc-ai-copilots-action.nim',
    'ai-model-install-root': 'labwc-ai-model-install-root.nim',
    'ai-llama-server': 'labwc-ai-llama-server.nim',
    'ai-model-info': 'labwc-ai-model-info.nim',
    'ai-coordinate': 'llama-whisper-coordinate.nim',
    'llama-launcher': 'llama-launcher.nim',
}
PACTl = """#!/usr/bin/python3 -IB
import json, os, pathlib, sys
home = pathlib.Path(os.environ['HOME'])
assert home.is_dir() and home.is_absolute()
args = sys.argv[1:]
with (home / 'audio-calls.jsonl').open('a') as log:
    log.write(json.dumps(args) + '\\n')
if args == ['--format=json', 'list', 'cards']:
    print((home / 'cards.json').read_text())
elif args == ['--format=json', 'list', 'sinks']:
    print((home / 'sinks.json').read_text())
elif not args or args[0] not in ('set-card-profile', 'set-sink-port', 'set-default-sink'):
    sys.exit(64)
"""

WPCTL = """#!/usr/bin/python3 -IB
import os, pathlib, sys
home = pathlib.Path(os.environ['HOME'])
args = sys.argv[1:]
if args == ['status', '--name']:
    if (home / 'enumeration-failure').exists():
        sys.exit(1)
    print((home / 'sources.txt').read_text())
elif len(args) == 3 and args[0] == 'set-mute' and args[2] == '1':
    with (home / 'mute-calls').open('a') as log:
        log.write(args[1] + '\\n')
else:
    sys.exit(64)
"""

CORE = r'''
import std/json
import whisper_artifacts, whisper_speakers, child_runner
proc fixtureMain():int =
  let args=commandLineParams()
  if args.len<2:return 64
  let root=args[1]
  if root.len<2 or root[0]!='/' or expandFilename(root)!=root:return 64
  let account=DesktopAccount(uid:uint32(getuid()),gid:uint32(getgid()),
    name:"fixture",home:root,runtime:root)
  discard umask(Mode(0o077))
  case args[0]
  of "agenda":
    if args.len!=2:return 64
    appendAgenda(account,"2026-12-02-10-20-30","same text")
  of "speakers":
    if args.len!=2:return 64
    selectSpeakers(account)
  of "speaker-plan":
    if args.len!=2:return 64
    var profiles=newJArray()
    var sinks=newJArray()
    for item in speakerProfiles(readFile(root & "/cards.json")):
      profiles.add(%*{"name":item.name,"selection":item.selection})
    for item in speakerSinks(readFile(root & "/sinks.json")):
      sinks.add(%*{"name":item.name,"selection":item.selection})
    stdout.writeLine($( %*{"profiles":profiles,"sinks":sinks}))
  of "record":
    if args.len!=3 or args[2] notin ["complete","spontaneous","invalid","wrong-rate","bad-chunk"]:return 64
    var signals=signalFd()
    if signals<0:return 1
    defer:closeFd(signals)
    var lease=acquire(account,true)
    if lease<0:return 1
    defer:closeFd(lease)
    let recording=Recording(wav:root & "/recording.wav")
    superviseCapture(recording,lease,signals,
      @["/usr/bin/python3","-IB",root & "/worker.py",recording.wav,args[2]],
      audioEnvironment(account))
  of "mute":
    if args.len!=3:return 64
    muteSource(account,args[2])
  of "capture":
    if args.len!=3:return 64
    var script:string
    var timeout=2000
    case args[2]
    of "ok":script="print('out',end='');import sys;print('err',end='',file=sys.stderr)"
    of "exit17":script="raise SystemExit(17)"
    of "signal":script="import os,signal;os.kill(os.getpid(),signal.SIGKILL)"
    of "timeout":script="import time;time.sleep(30)";timeout=200
    else:return 64
    let response=runChild(@["/usr/bin/python3","-IB","-c",script],audioEnvironment(account),timeout)
    stdout.writeLine($( %*{"outcome": $response.outcome,"status":response.status,
      "stdout":response.output,"stderr":response.errors}))
  else:return 64
  0

try:quit(fixtureMain())
except CatchableError as error:
  stderr.writeLine(error.msg)
  quit(1)
'''

MODEL = r'''
proc fixtureMain():int =
  let args=commandLineParams()
  if args.len<2 or getuid()!=Uid(0) or geteuid()!=Uid(0):return 64
  discard umask(Mode(0o077))
  if installSignals()!=0:return 1
  let kind=family(args[1])
  let gid=Gid(0)
  case args[0]
  of "download":
    if args.len!=6:return 64
    let policy=Endpoints(web:"https://huggingface.co",api:"https://huggingface.co/api")
    return download(kind,InstallRequest(url:args[2],filename:args[3],digest:args[4],
      size:positive(args[5],MaxModelBytes)),policy,gid)
  of "prune":
    if args.len!=2:return 64
    return prune(kind,gid)
  else:return 64

try:quit(fixtureMain())
except CatchableError as error:
  stderr.writeLine(error.msg)
  quit(1)
'''
ACTION = r'''
proc fixtureMain():int =
  let args=commandLineParams()
  if args.len<2:return 64
  let root=args[1]
  if root.len<2 or root[0]!='/' or expandFilename(root)!=root:return 64
  let account=DesktopAccount(uid:uint32(getuid()),gid:uint32(getgid()),
    name:"fixture",home:root,runtime:root)
  let ctx=Context(account:account)
  discard umask(Mode(0o077))
  case args[0]
  of "diagnostic":
    if args.len!=2:return 64
    stdout.write(readDiagnostic(ctx,root & "/diagnostic",16,true))
  of "catalog":
    if args.len!=3:return 64
    let entries=parseCatalog(family(args[2]),readFile(root & "/catalog.tsv"))
    for entry in entries:stdout.writeLine(entry.id & "\t" & displayRow(entry))
  of "settings":
    if args.len!=2:return 64
    stdout.writeLine($settingsSnapshot(account))
  of "settings-update":
    if args.len!=3:return 64
    mutateSettings(account,proc(doc:JsonNode) =
      doc["codex"]["model"] = %args[2])
    stdout.writeLine($settingsSnapshot(account))
  of "contract":
    if args.len!=2:return 64
    for action in ActionArguments:
      stdout.writeLine(action[0] & "\t" & $action[1] & "\t" & $action[2])
  else:return 64
  0

try:quit(fixtureMain())
except CatchableError as error:
  stderr.writeLine(error.msg)
  quit(1)
'''

def environment(root):
    root = str(Path(root).resolve())
    return {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8', 'HOME': root,
            'TMPDIR': root, 'TMP': root, 'TEMP': root}


def build_fixture(kind, work, driver=None, model=False):
    """Render fixed paths in a private compiler tree, not production output."""
    require_test_isolation()
    spec = importlib.util.spec_from_file_location('ai_fixture_builder', NATIVE / 'build-waybar-run.py')
    compiler = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compiler)
    # Use the exact compiler-declared closure; optional fixture-only modules
    # are explicit below rather than importing another installed package.
    names = set(compiler.NATIVE_OWNER_INPUTS[kind])
    if kind in compiler.NATIVE_PICKER_INPUT:
        names.add('desktop_picker_runtime.nim')
    if driver == CORE:
        names.update(('whisper_artifacts.nim', 'whisper_speakers.nim'))
    root = work / 'case'
    paths = {'USR': '/usr', 'USR_LOCAL_LIBEXEC': str(root / 'libexec'),
             'USR_LOCAL_BIN': str(root / 'bin'), 'USR_LOCAL_SBIN': str(root / 'sbin'),
             'USR_LOCAL_SHARE': str(root / 'share'), 'DEV': '/dev',
             'RUN_USER': str(root / 'run'), 'HOME': str(root / 'home'),
             'ETC': str(root / 'etc'), 'DATA': str(root / 'data'),
             'POOL': str(root / 'pool'), 'VAR_LIB': str(root / 'var/lib'),
             'PROC': '/proc', 'RUN': str(root / 'run'), 'SYS': str(root / 'sys')}
    members = {leaf: MODULES[leaf] for leaf in sorted(names)}
    members['source.nim'] = KINDS[kind]
    for leaf, original in members.items():
        source = (NATIVE / original).read_text(encoding='utf-8')
        if model and leaf == 'source.nim':
            marker = '"__INSTALLER_PATH_DIR_USR__/bin/curl"'
            if source.count(marker) != 1:
                raise AssertionError('unexpected model transport declaration')
            source = source.replace(marker, json.dumps(str(root / 'curl')))
            # Inject the existing post-rename failure boundary only in the
            # private compilation copy, never via an installed runtime option.
            marker = '    published=true\n    sync(root)'
            if source.count(marker) != 1:
                raise AssertionError('unexpected model publication boundary')
            source = source.replace(marker, '    published=true\n    if fileExists(' +
                                    json.dumps(str(root / 'post-publish-fail')) +
                                    '):reject("fixture post-publication interruption")\n    sync(root)')
        if driver == CORE and leaf == 'whisper_speakers.nim':
            source = source.replace('"__INSTALLER_PATH_DIR_USR__/bin/pactl"', json.dumps(str(work / 'pactl')))
        if driver == CORE and leaf == 'whisper_audio.nim':
            source = source.replace('"__INSTALLER_PATH_DIR_USR__/bin/wpctl"', json.dumps(str(work / 'wpctl')))
        source = re.sub(r'__INSTALLER_PATH_DIR_([A-Z_]+)__',
                        lambda m: paths[m.group(1)], source)
        if '__INSTALLER_' in source:
            raise AssertionError('unresolved fixture placeholder: ' + original)
        if leaf == 'source.nim' and driver is not None:
            marker = '\ntry:quit(main())\n'
            if source.count(marker) != 1:
                raise AssertionError('unexpected native entrypoint: ' + original)
            source = source.split(marker, 1)[0] + '\n' + driver
        (work / leaf).write_text(source, encoding='utf-8')
    if driver == CORE:
        for name, body in (('pactl', PACTl), ('wpctl', WPCTL)):
            executable = work / name
            executable.write_text(body, encoding='utf-8')
            executable.chmod(0o700)
    return compiler.build(work, kind)


@lru_cache(maxsize=1)
def core_executable():
    temporary = tempfile.TemporaryDirectory(prefix='native-whisper-fixture-')
    atexit.register(temporary.cleanup)
    return build_fixture('whisper-record-timed', Path(temporary.name), CORE)


def core_run(operation, root, *args, timeout=8):
    root = Path(root).resolve()
    return subprocess.run([str(core_executable()), operation, str(root), *args],
                          cwd=root, env=environment(root), stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=timeout)


@lru_cache(maxsize=1)
def action_executable():
    temporary = tempfile.TemporaryDirectory(prefix='native-ai-action-fixture-')
    atexit.register(temporary.cleanup)
    return build_fixture('ai-action', Path(temporary.name), ACTION)


def action_run(operation, root, *args):
    root = Path(root).resolve()
    return subprocess.run([str(action_executable()), operation, str(root), *args],
                          cwd=root, env=environment(root), stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=8)
