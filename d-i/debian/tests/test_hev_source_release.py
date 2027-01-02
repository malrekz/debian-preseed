"""Pure release archive and binary tests. No compiler, network, or vendor program runs."""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import hashlib
import importlib.util
import io
import struct
import tarfile
import tempfile
import unittest
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    "hev_source_build", Path(__file__).resolve().parents[1] / "scripts/desktop/hev-source-build.py"
)
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


def elf(loader=None):
    if loader is None:
        header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + b'\0'*9,
                             2, 62, 1, 0x400040, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        return header + struct.pack('<IIQQQQQQ', 1, 5, 0, 0x400000, 0, 120, 120, 4096)
    ph_size = 56 * 2
    interp_offset = 64 + ph_size
    total = interp_offset + len(loader)
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + b'\0'*9,
                         3, 62, 1, 0x400040, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    load_ph = struct.pack('<IIQQQQQQ', 1, 5, 0, 0x400000, 0, total, total, 4096)
    interp_ph = struct.pack('<IIQQQQQQ', 3, 4, interp_offset, 0x400000 + interp_offset,
                            0, len(loader), len(loader), 1)
    return header + load_ph + interp_ph + loader


class HevSourceTests(unittest.TestCase):
    def bundle(self, root, entries):
        path = root / "release.tar.xz"
        with tarfile.open(path, "w:xz") as archive:
            for name, data, kind in entries:
                member = tarfile.TarInfo(name)
                member.type = kind
                if kind == tarfile.REGTYPE:
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
                else:
                    member.linkname = "/outside"
                    archive.addfile(member)
        return path

    def extract(self, path, output, digest=None):
        build.extract_source(path, output, "hev-socks5-tproxy", "2.15.0",
                             digest or hashlib.sha256(path.read_bytes()).hexdigest(),
                             16777216, 67108864)

    def test_production_uses_pinned_online_release_selector(self):
        seed = Path(__file__).resolve().parents[1]
        security = (seed / "scripts/late/security.sh").read_text()
        active = security.split("configure_target_app_veth() {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("configure_target_fresh_managed_network || return $?", active)
        self.assertIn("if security_target_is_desktop; then\n    configure_target_app_veth", security)
        fresh = security.split("configure_target_fresh_managed_network() (", 1)[1].split("\n)\n", 1)[0]
        self.assertIn("stage_target_native_hev_engines", fresh)
        builder = security.split("stage_target_native_hev_engines() (", 1)[1].split("\n)\n", 1)[0]
        self.assertIn('[ "$hev_arch" = amd64 ] || installer_fatal', builder)
        self.assertIn('if [ "$hev_source_build" = 1 ]; then', builder)
        self.assertIn('installer_hev_source_select "$hev_role"', builder)
        self.assertIn("download pinned $hev_name source", builder)
        self.assertIn("authenticate and extract $hev_name source", builder)
        self.assertIn("hev_unshare=$(target_real_unshare_command) || exit $?", builder)
        self.assertIn('"$hev_unshare" --net --', builder)
        self.assertIn("verify amd64", builder)
        self.assertIn("download pinned $hev_name binary", builder)
        self.assertIn("authenticate and verify amd64 $hev_name binary", builder)
        self.assertIn('"$hev_stage/source-build.py" binary', builder)
        online = (seed / "scripts/common/modules/online-artifacts.sh").read_text()
        self.assertIn("installer_hev_source_select()", online)

    def test_all_desktop_roles_supply_native_build_prerequisites(self):
        suite_root = Path(__file__).resolve().parents[2]
        common_required = {'nim', 'build-essential', 'gcc', 'make', 'pkg-config', 'python3', 'curl'}
        role_required = {'luajit', 'libluajit-5.1-dev', '3proxy', 'dnsmasq-base',
                         'stubby', 'clang-21', 'libbpf-dev', 'libelf-dev', 'libnftables-dev'}

        def packages(source):
            return {name.split('/', 1)[0] for line in source.read_text().splitlines()
                    if line.startswith('d-i pkgsel/include string ')
                    for name in line.split()[3:]}

        for suite in ('forky', 'trixie'):
            common = packages(suite_root / suite / 'fragments/apt.cfg')
            self.assertTrue(common_required <= common, (suite, common_required - common))
            for role in ('base', 'medium', 'full'):
                selected = packages(suite_root / suite / 'classes/class-select/role/desktop' / (role + '.cfg'))
                self.assertTrue(role_required <= selected, (suite, role, role_required - selected))
                if suite == 'forky':
                    self.assertIn('llvm-21', selected, (suite, role))

    def test_exact_pinned_source(self):
        for engine, prefix in (
            ("hev-socks5-tproxy", ""),
            ("hev-socks5-tproxy", "hev-socks5-tproxy-2.15.0/"),
            ("hev-socks5-server", "hev-socks5-server-2.15.0/"),
        ):
            with self.subTest(engine=engine, prefix=prefix), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                path = self.bundle(root, [
                    (prefix + "Makefile", b"all:\n", tarfile.REGTYPE),
                    (prefix + "src/main.c", b"int main(void) {return 0;}", tarfile.REGTYPE),
                    (prefix + "bin/" + engine, elf(), tarfile.REGTYPE),
                ])
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                build.extract_source(path, root / "source", engine, "2.15.0",
                                     digest, 16777216, 67108864)
                self.assertTrue((root / "source/Makefile").is_file())
                self.assertTrue((root / "source/bin" / engine).is_file())
                with self.assertRaises(ValueError):
                    build.extract_source(path, root / "wrong", engine, "2.15.0",
                                         "0" * 64, 16777216, 67108864)
                self.assertFalse((root / "wrong").exists())

    def test_verify_binary_authenticates_digest_and_elf(self):
        for engine in ("hev-socks5-tproxy", "hev-socks5-server"):
            for loader in (None, b"/lib64/ld-linux-x86-64.so.2\0", b"/lib/ld-musl-x86_64.so.1\0"):
                with self.subTest(engine=engine, loader=loader), tempfile.TemporaryDirectory() as work:
                    binary = Path(work) / f"{engine}-linux-x86_64"
                    data = elf(loader)
                    binary.write_bytes(data)
                    binary.chmod(0o600)
                    digest = hashlib.sha256(data).hexdigest()
                    build.verify_binary(binary, engine, digest, 16777216)
                    with self.assertRaises(ValueError):
                        build.verify_binary(binary, engine, "0" * 64, 16777216)
        with tempfile.TemporaryDirectory() as work:
            binary = Path(work) / "foreign-loader"
            data = elf(b"/tmp/foreign-loader.so\0")
            binary.write_bytes(data)
            binary.chmod(0o600)
            with self.assertRaises(ValueError):
                build.verify_binary(binary, "hev-socks5-tunnel",
                                    hashlib.sha256(data).hexdigest(), 16777216)

    def test_engine_program_headers(self):
        with tempfile.TemporaryDirectory() as work:
            binary = Path(work) / "engine"
            binary.write_bytes(elf())
            binary.chmod(0o700)
            build.verify_elf(binary)
            for offset, value in [(18, 183), (68, 7), (68, 4), (96, 121), (56, 2)]:
                with self.subTest(offset=offset, value=value):
                    image = bytearray(elf())
                    image[offset] = value
                    binary.write_bytes(image)
                    with self.assertRaises(ValueError):
                        build.verify_elf(binary)

    def test_invalid_archive_members(self):
        for entries in [
            [("../outside", b"x", tarfile.REGTYPE)],
            [("/outside", b"x", tarfile.REGTYPE)],
            [("symlink", b"", tarfile.SYMTYPE)],
            [("hardlink", b"", tarfile.LNKTYPE)],
            [("same", b"x", tarfile.REGTYPE), ("./same", b"y", tarfile.REGTYPE)],
            [(".git/config", b"x", tarfile.REGTYPE)],
            [("README.md", b"x", tarfile.REGTYPE)],
        ]:
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                path = self.bundle(root, entries)
                with self.assertRaises(ValueError):
                    self.extract(path, root / "source")
                self.assertFalse((root / "source").exists())
                self.assertFalse((root / "outside").exists())


if __name__ == "__main__":
    unittest.main()
