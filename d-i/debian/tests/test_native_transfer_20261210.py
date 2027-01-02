"""Native transfer source/ABI regression checks; live kernel tests are explicit."""
from __future__ import annotations
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import ctypes as C
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import struct
import tempfile
import unittest
from native_build_plan import publisher_projection

SEED = Path(__file__).resolve().parents[1]
SRC = SEED / 'scripts/native/transfer'

class TransferContracts(unittest.TestCase):
    def test_installer_and_manual_compiler_owner_closure(self):
        publisher = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        owners, _ = publisher_projection(publisher)
        recipe = (SEED / 'scripts/native/build-waybar-run.py').read_text()
        for owner in ('archive-manager', 'download-manager'):
            self.assertIn(owner, owners)
            self.assertIn(f"'{owner}': 64", recipe)
            self.assertIn(f'installer_compile_native_helper {owner}',
                          (SEED / 'scripts/desktop/components/target-assets.sh').read_text())
        self.assertIn("'download-manager': ('luajit',)", recipe)
        self.assertIn('download_policy.lua', recipe)

    def test_archive_format_registry_and_build_closure(self):
        registry = (SRC / 'archive_formats.nim').read_text()
        recipe = (SEED / 'scripts/native/build-waybar-run.py').read_text()
        publisher = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        for suffix in ('7z', 'apk', 'bz2', 'bz3', 'cp7', 'cb7', 'cbr', 'cbt', 'cbz',
                       'cpio', 'docx', 'epub', 'fbz', 'gz', 'jar', 'lrz', 'lz4', 'lz',
                       'lzma', 'lzo', 'mozlz4', 'odt', 'oxt', 'rar', 'rz', 'snap',
                       'squashfs', 'erofs', 'erofs.img', 'tar', 'tar.bzip2', 'tar.bzip3', 'tar.gzip',
                       'tar.lrzip', 'tar.lz4', 'tar.lzip', 'tar.lzma', 'tar.lzop',
                       'tar.rzip', 'tar.xz', 'tar.zstd', 'xpi', 'xz', 'zip', 'zpaq',
                       'zpaqfranz', 'zpaqfranq'):
            self.assertRegex(registry, r'\.' + suffix.replace('.', r'\.') + r'(?=[ "\n])')
        for module in ('archive_formats.nim', 'archive_mozlz4.c'):
            self.assertIn(module, recipe)
            self.assertGreaterEqual(publisher.count(module), 2)
        self.assertIn("'archive-manager': ('liblz4',)", recipe)
        self.assertIn("'liblz4': 'liblz4-dev'", recipe)
        for suite in ('forky', 'trixie'):
            for profile in ('base', 'medium', 'full'):
                cfg = SEED.parent / suite / 'classes/class-select/role/desktop' / (profile + '.cfg')
                packages = next(line for line in cfg.read_text().splitlines()
                                if line.startswith('d-i pkgsel/include string ')).split()[3:]
                for package in ('libarchive-tools', 'zip', 'rar', 'unrar', 'gzip', 'bzip2', 'bzip3',
                                'xz-utils', 'lz4', 'lzip', 'lzop', 'lrzip', 'rzip', 'zstd',
                                'zpaq', 'zpaqfranz', 'squashfs-tools', 'erofs-utils', 'liblz4-dev'):
                    self.assertIn(package, packages, (suite, profile))

    def test_transfer_package_identity_is_exact_and_complete(self):
        # Read only the pure ABI inventory helpers, without importing the
        # installer recipe or consulting this machine's package database.
        import ast
        recipe = ast.parse((SEED / 'scripts/native/build-waybar-run.py').read_text())
        wanted = {'transfer_abi_package', 'transfer_abi_identity_complete'}
        nodes = [node for node in recipe.body if
                 (isinstance(node, ast.FunctionDef) and node.name in wanted) or
                 (isinstance(node, ast.Assign) and any(
                     isinstance(target, ast.Name) and target.id == 'TRANSFER_ABI_PACKAGES'
                     for target in node.targets))]
        namespace = {}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), '<abi-fixture>', 'exec'), namespace)
        relevant = namespace['transfer_abi_package']
        complete = namespace['transfer_abi_identity_complete']
        self.assertTrue(relevant('archive-manager', 'liblz4-dev'))
        self.assertTrue(relevant('archive-manager', 'liblz4-1'))
        self.assertFalse(relevant('archive-manager', 'liblz4-tool'))
        self.assertFalse(complete('archive-manager', {'liblz4-dev'}))
        self.assertTrue(complete('archive-manager', {'liblz4-dev', 'liblz4-1'}))
        self.assertFalse(complete('download-manager', {'libluajit-5.1-dev'}))
        self.assertTrue(complete('download-manager', {'libluajit-5.1-dev', 'libluajit-5.1-2'}))
        self.assertFalse(complete('download-manager', {'libluajit-5.1-dev', 'libluajit2-5.1-2'}))

    def test_erofs_dispatch_contract(self):
        registry = (SRC / 'archive_formats.nim').read_text()
        owner = (SRC / 'archive-manager.nim').read_text()
        self.assertIn('mkErofs, akErofs', registry)
        self.assertIn('of akErofs: fsckErofs', registry)
        for engine in ('mkfs.erofs', 'fsck.erofs', 'dump.erofs'):
            self.assertIn('bin & "' + engine + '"', registry)
        self.assertIn('tx.run(@[fsckErofs, "--extract", source], input)', owner)
        self.assertIn('tx.run(@[fsckErofs, "--extract=./" & payload, "--no-xattrs", source], input)', owner)
        self.assertIn('tx.run(@[dumpErofs, "--ls", "--path=/", source], input)', owner)
        self.assertIn('tx.publishDirectory(payload, name)', owner)
        self.assertNotIn('mount.erofs', owner)

    @unittest.skipUnless(all(shutil.which(cmd) for cmd in ('mkfs.erofs', 'fsck.erofs', 'dump.erofs')),
                         'erofs-utils unavailable')
    def test_erofs_codec_fixture(self):
        # Codec command contract only; full owner admission needs a target kernel.
        if os.getuid() == 0:
            self.skipTest('EROFS fixture requires an ordinary fixture account')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'source tree'
            source.mkdir()
            (source / 'nested').mkdir()
            (source / 'nested' / 'file with spaces').write_bytes(b'EROFS fixture\0' * 8192)
            (source / 'empty').write_bytes(b'')
            def run(args):
                return subprocess.run(args, cwd=root, stdin=subprocess.DEVNULL,
                                      capture_output=True, timeout=30, check=True)
            for i, codec in enumerate(('lz4', 'lz4hc', '')):
                image = './image-' + str(i) + '.erofs'
                args = ['mkfs.erofs', '--all-root', '-x', '-1']
                if codec:
                    args += ['-z', codec]
                run(args + [image, str(source)])
                run(['fsck.erofs', '--extract', image])
                listing = run(['dump.erofs', '--ls', '--path=/', image])
                self.assertIn(b'nested', listing.stdout)
                target = root / ('out-' + str(i))
                target.mkdir(mode=0o700)
                run(['fsck.erofs', '--extract=' + str(target), '--no-xattrs', image])
                self.assertEqual((target / 'nested' / 'file with spaces').read_bytes(),
                                 (source / 'nested' / 'file with spaces').read_bytes())
                self.assertEqual((target / 'empty').read_bytes(), b'')

    @unittest.skipUnless(shutil.which('gcc'), 'C compiler unavailable')
    def test_mozilla_lz4_codec_fixture(self):
        # Only the controlled isolated test boundary may execute this fixture.
        if os.getuid() == 0:
            self.skipTest('codec worker requires an ordinary fixture account')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'worker.c'
            source.write_text('#include <stdlib.h>\nint archive_mozlz4(const char *,int);\n'
                              'int main(int argc,char **argv){return argc==3?archive_mozlz4(argv[2],atoi(argv[1])):2;}\n')
            worker = root / 'worker'
            subprocess.run(['gcc', '-std=c17', '-Wall', '-Wextra', '-Werror',
                            str(SRC / 'archive_mozlz4.c'), str(source), '-llz4', '-o', str(worker)],
                           check=True, timeout=30)
            plain, encoded = root / 'plain', root / 'encoded'
            def run(decode, path):
                return subprocess.run([str(worker), str(int(decode)), str(path)], cwd=root,
                                      stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
            # Independently constructed raw-LZ4 literal block; not a self-round-trip.
            encoded.write_bytes(b'mozLz40\0' + struct.pack('<I', 5) + b'\x50hello')
            self.assertEqual(run(True, encoded).stdout, b'hello')
            for data in (b'', b'hello\0world' * 4096):
                plain.write_bytes(data)
                result = run(False, plain)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout[:12], b'mozLz40\0' + struct.pack('<I', len(data)))
                encoded.write_bytes(result.stdout)
                result = run(True, encoded)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout, data)
            for bad in (b'not-an-lz4-envelope', b'mozLz40\0' + struct.pack('<I', 0xffffffff) + b'\0',
                        b'mozLz40\0' + struct.pack('<I', 5) + b'\x50he',
                        b'mozLz40\0' + struct.pack('<I', 0) + b'\x00' * 32,
                        b'mozLz40\0' + struct.pack('<I', 5) + b'\x50hello\x00'):
                encoded.write_bytes(bad)
                result = run(True, encoded)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'')

    @unittest.skipUnless(shutil.which('gcc') and shutil.which('pkg-config'),
                         'C compiler or pkg-config unavailable')
    def test_download_policy_bounded_and_atomic(self):
        # The isolation guard runs before discovery; the fixture executes no
        # installed program and uses only a privately compiled bridge.
        pkg = subprocess.run(['pkg-config', '--cflags', '--libs', 'luajit'],
                             capture_output=True, text=True, timeout=10)
        if pkg.returncode:
            self.skipTest('LuaJIT development metadata unavailable')
        with tempfile.TemporaryDirectory(prefix='transfer-policy-') as name:
            root = Path(name)
            # Run every policy in a fresh child so a panic, OOM or unexpected
            # instruction-hook failure is a test failure, not a lost runner.
            worker = root / 'policy-worker.c'
            worker.write_text(r'''#include <stdio.h>
#include <stddef.h>
int transfer_policy(const char *,size_t,int [6]);
int main(void) {
    char text[4097]; int out[6]={-1,-1,-1,-1,-1,-1};
    size_t n=fread(text,1,sizeof text,stdin);
    if (ferror(stdin)) return 3;
    int rc=transfer_policy(text,n,out);
    printf("%d %d %d %d %d %d %d\n",rc,out[0],out[1],out[2],out[3],out[4],out[5]);
    return 0;
}
''')
            binary = root / 'policy-worker'
            subprocess.run(['gcc', '-std=c17', '-Wall', '-Wextra', '-Werror',
                            str(SRC / 'download_policy.c'), str(worker),
                            *shlex.split(pkg.stdout), '-o', str(binary)],
                           check=True, timeout=30, cwd=root)
            valid = b'return {connections=4,split=4,retries=3,timeout=60,connect_timeout=15,retry_wait=5}'
            def run(text):
                result = subprocess.run([str(binary)], input=text, capture_output=True,
                                        check=True, timeout=5, cwd=root)
                return tuple(map(int,result.stdout.split()))
            self.assertEqual(run(valid), (0,4,4,3,60,15,5))
            for bad in (b'', b'\x1bLJ\x02', b'return nil', b'while true do end',
                        b'local s="x"; for i=1,25 do s=s..s end; ' + valid,
                        b'return os.execute("false")', b'return setmetatable({}, {})',
                        valid + b', nil', valid + b'\0', b'x' * 4097,
                        valid.replace(b'connections=4', b'connections="4"'),
                        valid.replace(b'retry_wait=5', b'retry_wait=0'),
                        valid.replace(b'retries=3', b'retries=3.5'),
                        valid.replace(b'retry_wait=5', b'retry_wait=5,extra=true'),
                        valid.replace(b',retry_wait=5', b'')):
                with self.subTest(policy=bad[:80]):
                    self.assertEqual(run(bad), (-1,-1,-1,-1,-1,-1,-1))
            self.assertEqual(run((SRC / 'download_policy.lua').read_bytes())[0], 0)

    @unittest.skipUnless(shutil.which('nim') and shutil.which('gcc'), 'Nim or GCC unavailable')
    def test_transfer_flag_and_bounded_input(self):
        with tempfile.TemporaryDirectory(prefix='transfer-input-') as name:
            root = Path(name)
            for source in ('transfer_common.nim', 'transfer_guard.c'):
                shutil.copyfile(SRC / source, root / source)
            fixture = root / 'input_fixture.nim'
            fixture.write_text('''import transfer_common
assert cFlag(false) == 0.cint and cFlag(true) == 1.cint
for _ in 0..<3:
  try:
    let line = boundedLine(stdin)
    echo line.len
  except TransferError:
    echo "overflow"
  except Cancelled:
    echo "eof"
''')
            binary = root / 'input-fixture'
            subprocess.run(['nim','c','--cc:gcc','--mm:arc','--threads:off',
                            '-d:release','-d:useMalloc','--passC:-D_FORTIFY_SOURCE=3',
                            '--checks:on','--overflowChecks:on','--boundChecks:on','--assertions:on',
                            '--skipUserCfg:on','--skipParentCfg:on','--skipProjCfg:on',
                            '--noNimblePath','--nimcache:' + str(root / 'cache'),
                            '--out:' + str(binary),str(fixture)], cwd=root, check=True, timeout=120)
            def run(data):
                return subprocess.run([str(binary)],input=data,capture_output=True,
                                      timeout=5,check=True,cwd=root).stdout.splitlines()
            self.assertEqual(run(b'x'*65536+b'\r\nnext\n'), [b'65536',b'4',b'eof'])
            self.assertEqual(run(b'x'*65537+b'\nnext\n'), [b'overflow',b'4',b'eof'])
            self.assertEqual(run(b'\nabc'), [b'0',b'3',b'eof'])
            self.assertEqual(run(b'x'*1000000), [b'overflow',b'eof',b'eof'])

    def test_foreground_terminal_actions_not_dispatched_as_gui(self):
        menu = (SEED / 'hooks/target/usr/local/bin/desktop/labmgmt').read_text()
        self.assertIn('"Archive Manager": (BIN / "archive-manager",)', menu)
        self.assertIn('"Download Manager": (BIN / "download-manager",)', menu)
        self.assertIn('status = run_selected(action)', menu)
        self.assertIn('"YouTube Downloader": (BIN / "youtube-dl", "--menu")', menu)
        self.assertNotIn('labwc-download-files.py', menu)
        self.assertNotIn('labwc-torrent-download.py', menu)

    def test_required_desktop_apparmor_profiles_have_staged_sources(self):
        # The late mode reconciler must never require a deleted policy file.
        target = SEED / 'hooks/target/etc'
        modes = (target / 'apparmor/desktop/modes.conf.tmpl').read_text()
        rows = [line.split() for line in modes.splitlines()
                if line.strip() and not line.lstrip().startswith('#')]
        self.assertNotIn('compz', {row[2] for row in rows})
        security = (SEED / 'scripts/late/security.sh').read_text()
        staged = set()
        for family in ('system', 'desktop'):
            start = f"apparmor_managed_{family}_profile_files() {{\n  cat <<'EOF'\n"
            staged.update(security.split(start, 1)[1].split('\nEOF', 1)[0].splitlines())
        for _, presence, name, _ in rows:
            if presence != 'required':
                continue
            with self.subTest(profile=name):
                self.assertIn(name, staged)
                self.assertTrue(any((target / 'apparmor.d' / family / leaf).is_file()
                                    for family in ('common', 'desktop')
                                    for leaf in (name, name + '.tmpl')))

    def test_firstboot_validates_native_transfer_and_retains_telegram(self):
        firstboot = (SEED / 'scripts/firstboot/04-validation.sh.tmpl').read_text()
        for owner in ('archive-manager', 'download-manager'):
            self.assertIn(f'__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/{owner}', firstboot)
        self.assertIn('check_command desktop-telegram-fetch-source', firstboot)
        self.assertIn('labwc-telegram-fetch.py"', firstboot)
        self.assertNotIn('check_command desktop-download-manager-sources', firstboot)
        for retired in ('labwc-download-files.py', 'labwc-torrent-download.py'):
            self.assertIn('check_absent_path desktop-retired-download-source '
                          f'"__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/{retired}"', firstboot)

    def test_compz_runtime_retired(self):
        target = SEED / 'hooks/target'
        for path in ('usr/local/bin/desktop/compz', 'usr/local/libexec/desktop/compz-worker',
                     'usr/local/libexec/desktop/compz-pipeline', 'usr/local/libexec/desktop/compz-sandbox',
                     'usr/local/lib/desktop/python3/dist-packages/labwc_compz'):
            self.assertFalse((target / path).exists(), path)

    @unittest.skipUnless(shutil.which('gcc'), 'C compiler unavailable')
    def test_guard_compiles_with_strict_diagnostics(self):
        subprocess.run(['gcc', '-std=c17', '-Wall', '-Wextra', '-Werror', '-fsyntax-only',
                        str(SRC / 'transfer_guard.c')], check=True, timeout=30)

    @unittest.skipUnless(shutil.which('gcc'), 'C compiler unavailable')
    def test_direct_child_supervision_cancellation_and_reap(self):
        # Exercise the actual private waiter, not a second implementation.
        # No terminal, external codec, network, or installer is needed.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'supervision.c'
            source.write_text(r'''#include "transfer_guard.c"
static void successful_cancel(int sig) { (void)sig; _exit(0); }
int main(void) {
    sigset_t mask;
    if (sigemptyset(&mask)||sigaddset(&mask,SIGTERM)||
        sigprocmask(SIG_BLOCK,&mask,NULL)) return 10;
    int cancel=signalfd(-1,&mask,SFD_CLOEXEC|SFD_NONBLOCK);
    if (cancel<0) return 11;
    for (int mode=0;mode<3;++mode) {
        int ready[2];
        if (pipe2(ready,O_CLOEXEC)) return 12;
        pid_t parent=getpid(),pid=fork();
        if (pid<0) return 13;
        if (!pid) {
            if (prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent) _exit(14);
            close(ready[0]);
            if (mode==1) signal(SIGTERM,SIG_IGN);
            if (mode==2) signal(SIGTERM,successful_cancel);
            if (sigprocmask(SIG_UNBLOCK,&mask,NULL)||write(ready[1],"x",1)!=1) _exit(14);
            close(ready[1]);
            if (!mode) _exit(7);
            for (;;) pause();
        }
        close(ready[1]);
        char byte;
        if (read(ready[0],&byte,1)!=1) return 15;
        close(ready[0]);
        int64_t start=transfer_now_ms();
        if (mode && kill(getpid(),SIGTERM)) return 16;
        int result=transfer_wait_child(pid,cancel);
        int64_t elapsed=transfer_now_ms()-start;
        if (result!=(mode?143:7)) return 17+mode;
        if (elapsed<0 || elapsed>(mode==1?6500:2000)) return 20+mode;
        int status;
        if (waitpid(pid,&status,WNOHANG)!=-1 || errno!=ECHILD) return 23;
    }
    close(cancel);
    return 0;
}
''')
            fixture = root / 'supervision'
            subprocess.run(['gcc', '-std=c17', '-Wall', '-Wextra', '-Werror',
                            '-I', str(SRC), str(source), '-o', str(fixture)],
                           check=True, timeout=30)
            result = subprocess.run([str(fixture)], capture_output=True, timeout=15,
                                    cwd=root)
            self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which('gcc'), 'C compiler unavailable')
    def test_destination_and_no_replace_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            library = Path(tmp) / 'guard.so'
            subprocess.run(['gcc','-std=c17','-Wall','-Wextra','-Werror','-shared','-fPIC',
                            str(SRC / 'transfer_guard.c'),'-o',str(library)],check=True,timeout=30)
            guard = C.CDLL(str(library), use_errno=True)
            guard.transfer_destination.argtypes = [C.c_char_p]
            guard.transfer_stage.argtypes = [C.c_int,C.c_char_p,C.c_size_t]
            guard.transfer_publish.argtypes = [C.c_int,C.c_int,C.c_char_p,C.c_char_p,C.c_int]
            guard.transfer_publish_directory.argtypes = [C.c_int,C.c_int,C.c_char_p,C.c_char_p,C.c_char_p]
            for path in (b'/',b'/etc',b'/usr',b'/run',b'/tmp',b'/proc',b'/dev',b'/run/media'):
                self.assertLess(guard.transfer_destination(path),0,path)
            if os.getuid() == 0:
                self.assertLess(guard.transfer_destination(os.fsencode(Path.home())),0)
                return
            if not os.access(Path.home(),os.W_OK):
                self.skipTest('private account home not writable')
            with tempfile.TemporaryDirectory(dir=Path.home()) as private:
                root = Path(private)
                (root/'link').symlink_to('/tmp')
                self.assertLess(guard.transfer_destination(os.fsencode(root/'link')),0)
                self.assertLess(guard.transfer_destination(os.fsencode(root)+b'/../'+os.fsencode(root.name)),0)
                dest=guard.transfer_destination(os.fsencode(root))
                self.assertGreaterEqual(dest,0)
                try:
                    name=C.create_string_buffer(64)
                    fd=guard.transfer_stage(dest,name,len(name))
                    self.assertGreaterEqual(fd,0)
                    try:
                        stage=root/os.fsdecode(name.value)
                        (stage/'result').write_bytes(b'new')
                        (root/'result').write_bytes(b'old')
                        self.assertLess(guard.transfer_publish(dest,fd,name.value,b'result',1),0)
                        self.assertEqual((root/'result').read_bytes(),b'old')
                        (root/'result').unlink()
                        self.assertEqual(guard.transfer_publish(dest,fd,name.value,b'result',1),0)
                        self.assertEqual((root/'result').read_bytes(),b'new')
                    finally: os.close(fd)
                    fd = guard.transfer_stage(dest, name, len(name))
                    self.assertGreaterEqual(fd, 0)
                    try:
                        stage = root / os.fsdecode(name.value)
                        (stage / 'payload').mkdir()
                        (stage / 'payload' / 'file').write_bytes(b'data')
                        (stage / 'unexpected').write_bytes(b'private')
                        self.assertLess(guard.transfer_publish_directory(dest, fd, name.value,
                                                                        b'payload', b'extracted'), 0)
                        (stage / 'unexpected').unlink()
                        (stage / 'payload' / 'link').symlink_to('file')
                        self.assertLess(guard.transfer_publish_directory(dest, fd, name.value,
                                                                        b'payload', b'extracted'), 0)
                        (stage / 'payload' / 'link').unlink()
                        (root / 'extracted').mkdir()
                        self.assertLess(guard.transfer_publish_directory(dest, fd, name.value,
                                                                        b'payload', b'extracted'), 0)
                        (root / 'extracted').rmdir()
                        self.assertEqual(guard.transfer_publish_directory(dest, fd, name.value,
                                                                         b'payload', b'extracted'), 0)
                        self.assertEqual((root / 'extracted' / 'file').read_bytes(), b'data')
                    finally: os.close(fd)
                finally: os.close(dest)

    def test_transfer_c_hardening_and_download_policy_safety_contracts(self):
        guard = (SRC / 'transfer_guard.c').read_text(encoding='utf-8')
        self.assertNotIn('getpass(', guard)
        self.assertIn('termios', guard)
        self.assertIn('explicit_bzero(', guard)
        self.assertIn('PR_SET_DUMPABLE', guard)
        moz = (SRC / 'archive_mozlz4.c').read_text(encoding='utf-8')
        self.assertIn('!path || !*path', moz)
        self.assertIn('getgid()!=getegid()', moz)
        policy = (SRC / 'download_policy.c').read_text(encoding='utf-8')
        self.assertIn('#include <unistd.h>', policy)
        self.assertIn('lua_atpanic(', policy)
        self.assertIn('lua_checkstack(s,8)', policy)
        alloc = policy.split('static void *policy_alloc(', 1)[1].split('\n}\n', 1)[0]
        self.assertLess(alloc.index('if (!size)'), alloc.index('if (mem->aborted) return NULL;'))
        self.assertLess(alloc.index('if (block && size<=capacity) return ptr;'),
                        alloc.index('if (mem->aborted) return NULL;'))

if __name__ == '__main__': unittest.main()
