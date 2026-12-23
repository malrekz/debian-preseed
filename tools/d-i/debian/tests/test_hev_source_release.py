"""Pure release archive tests. No compiler, network, or vendor program runs."""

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


def elf():
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + b'\0'*9,
                         2, 62, 1, 0x400040, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    return header + struct.pack('<IIQQQQQQ', 1, 5, 0, 0x400000, 0, 120, 120, 4096)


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
        build.extract_source(path, output, "hev-socks5-tproxy", "2.14.0",
                             digest or hashlib.sha256(path.read_bytes()).hexdigest(),
                             16777216, 67108864)

    def test_production_and_strict_offline_share_the_pinned_release_selector(self):
        seed = Path(__file__).resolve().parents[1]
        security = (seed / "scripts/late/security.sh").read_text()
        active = security.split("configure_target_app_veth() {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("configure_target_fresh_managed_network || return $?", active)
        self.assertIn("if security_target_is_desktop; then\n    configure_target_app_veth", security)
        fresh = security.split("configure_target_fresh_managed_network() (", 1)[1].split("\n)\n", 1)[0]
        self.assertIn("stage_target_native_hev_engines", fresh)
        builder = security.split("stage_target_native_hev_engines() (", 1)[1].split("\n)\n", 1)[0]
        self.assertIn('[ "$hev_arch" = amd64 ] || installer_fatal', builder)
        self.assertLess(builder.index("installer_artifact_restore_wait"), builder.index("source_network_acquisition_allowed"))
        self.assertLess(builder.index("source_network_acquisition_allowed"), builder.index("download pinned"))
        self.assertLess(builder.index("authenticate and extract"), builder.index("installer_artifact_publish_verified"))
        self.assertIn("hev_unshare=$(target_real_unshare_command) || exit $?", builder)
        self.assertIn('"$hev_unshare" --net --', builder)
        self.assertIn("verify amd64", builder)
        offline = (seed / "scripts/common/modules/offline-snapshot.sh").read_text()
        inventory = offline.split("offline_selection_direct_artifacts() (", 1)[1].split("\n)\n", 1)[0]
        self.assertIn('installer_hev_source_select "$hev_role" || exit 1', inventory)
        self.assertIn("for hev_role in tproxy tunnel; do", inventory)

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

    def test_exact_pinned_source(self):
        for prefix in ("", "hev-socks5-tproxy-2.14.0/"):
            with self.subTest(prefix=prefix), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                path = self.bundle(root, [
                    (prefix + "Makefile", b"all:\n", tarfile.REGTYPE),
                    (prefix + "src/main.c", b"int main(void) {return 0;}", tarfile.REGTYPE),
                    (prefix + "third-part/lib/x.c", b"int x;", tarfile.REGTYPE),
                ])
                self.extract(path, root / "source")
                self.assertTrue((root / "source/Makefile").is_file())
                self.assertFalse((root / "source/bin/hev-socks5-tproxy").exists())
                with self.assertRaises(ValueError):
                    self.extract(path, root / "wrong", "0" * 64)
                self.assertFalse((root / "wrong").exists())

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
            [("Makefile", b"x", tarfile.REGTYPE)],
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
