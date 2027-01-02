"""Static and fixture coverage for deterministic LLVM APT selection."""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys

_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / "tools"))
_isolation_sys.path.insert(0, "/workspace/repository/tools")
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from payload_fixture import read_text as payload_read_text
import unittest


ROOT = _IsolationPath(__file__).resolve().parents[2]
LLVM_CLOSURES = {
    "21": {
    "clang-21", "libllvm21", "libclang-common-21-dev", "libclang1-21",
    "libclang-cpp21", "llvm-21-linker-tools", "llvm-21", "libclang-rt-21-dev",
    "clang-format-21", "clang-tidy-21", "clang-tools-21", "clangd-21",
    "libclang-21-dev", "llvm-21-dev", "llvm-21-runtime", "llvm-21-tools", "lld-21",
    },
    "22": {
        "clang-22", "clang-format-22", "clang-tidy-22", "clang-tools-22", "clangd-22",
        "libclang-22-dev", "libclang-rt-22-dev", "libclang-common-22-dev", "libclang1-22",
        "libclang-cpp22", "llvm-22", "llvm-22-dev", "llvm-22-linker-tools", "llvm-22-runtime",
        "llvm-22-tools", "libllvm22", "lld-22",
    },
    "24": {
        "clang-24", "clang-format-24", "clang-tidy-24", "clang-tools-24",
        "libclang-24-dev", "libclang-rt-24-dev", "libclang-common-24-dev", "libclang1-24",
        "libclang-cpp24", "llvm-24", "llvm-24-dev", "llvm-24-linker-tools", "llvm-24-runtime",
        "llvm-24-tools", "libllvm24", "lld-24", "lldb-24", "liblldb-24", "python3-lldb-24",
    },
}
LLVM21 = LLVM_CLOSURES["21"]
GENERIC = {"clang", "clang-format", "clang-tidy", "clang-tools", "clangd", "llvm", "lld"}


def candidate_closure(candidates: dict[str, tuple[str, str]], packages: set[str], archive: str) -> tuple[str, str]:
    selected = [candidates[name] for name in packages]
    versions = {version for version, _source in selected}
    archives = {source for _version, source in selected}
    if len(versions) != 1 or archives != {archive}:
        raise ValueError(f"mixed LLVM candidate closure versions={sorted(versions)} archives={sorted(archives)}")
    return selected[0]


class LLVMRuntimeSelectionTests(unittest.TestCase):
    def test_every_profile_selects_the_complete_closure(self):
        roles = ("role/desktop/medium.cfg", "role/desktop/full.cfg", "role/server/devops.cfg")
        for suite in ("forky", "trixie"):
            for role in roles:
                text = payload_read_text(ROOT / suite / "classes/class-select" / role)
                package_line = next(line for line in text.splitlines() if line.startswith("d-i pkgsel/include string "))
                tokens = package_line.split()[3:]
                packages = {token.split("/", 1)[0] for token in tokens}
                self.assertFalse(GENERIC & packages, f"{suite}/{role} selects generic LLVM aliases")
                for major, closure in LLVM_CLOSURES.items():
                    suffix = {
                        "21": "" if suite == "forky" else "trixie-backports",
                        "22": "" if suite == "forky" else "forky",
                        "24": "",  # Package-scoped pin, not a dependency release override.
                    }[major]
                    self.assertTrue(closure <= packages, f"{suite}/{role} omits LLVM {major} {closure - packages}")
                    for package in closure:
                        token = next(token for token in tokens if token.split("/", 1)[0] == package)
                        self.assertEqual(token.partition("/")[2], suffix)

    def test_policy_contains_one_archive_for_the_complete_llvm21_closure(self):
        for suite in ("forky", "trixie"):
            archive = "forky" if suite == "forky" else "trixie-backports"
            origin = "Debian" if suite == "forky" else "Debian Backports"
            for family in ("desktop", "server"):
                path = ROOT / suite / "hooks/target/etc/apt" / family / "preferences.d/20-vendors.pref"
                text = payload_read_text(path)
                self.assertIn("libclang-rt-21-dev", text)
                self.assertNotIn("Pin: origin apt.llvm.org\nPin-Priority: 1001", text)
                self.assertRegex(text, rf"Package: [^\n]*libclang-rt-21-dev[^\n]*\nPin: release o={origin},n={archive}\nPin-Priority: 1001")
                if suite == "forky":
                    self.assertRegex(
                        text,
                        r"Package: [^\n]*libllvm21[^\n]*\nPin: release o=Debian Backports,n=trixie-backports\nPin-Priority: -1",
                    )
                    legacy_pref = payload_read_text(
                        ROOT / suite / "hooks/target/etc/apt" / family / "preferences.d/optional/nvidia-legacy.pref"
                    )
                    self.assertNotIn("src:wayland:any libllvm21", legacy_pref)
                self.assertIn("Pin: origin apt.llvm.org\nPin-Priority: -1", text)
                self.assertIn("Pin: release n=llvm-toolchain", text)
        base_cfg = payload_read_text(ROOT / "forky/classes/class-select/role/desktop/base.cfg")
        base_tokens = set()
        for line in base_cfg.splitlines():
            if line.startswith("d-i pkgsel/include string "):
                base_tokens.update(line.split()[3:])
        for pkg in (
            "clang-21", "libllvm21", "libclang1-21",
            "libclang-common-21-dev", "libclang-cpp21", "llvm-21-linker-tools", "llvm-21",
        ):
            self.assertIn(pkg, base_tokens)

    def test_experimental_llvm24_is_binary_pinned_and_source_only_pin_is_absent(self):
        for suite in ("forky", "trixie"):
            for family in ("desktop", "server"):
                text = payload_read_text(ROOT / suite / "hooks/target/etc/apt" / family / "preferences.d/00-suite.pref")
                self.assertNotIn("src:llvm-toolchain-snapshot", text)
                self.assertRegex(text, r"Package: [^\n]*clang-24[^\n]*libllvm24[^\n]*\nPin: release o=Debian,a=experimental\nPin-Priority: 1001")
                self.assertIn("Package: *\nPin: release o=Debian,a=experimental\nPin-Priority: -1", text)
                self.assertNotIn("Package: *\nPin: release o=Debian,a=experimental\nPin-Priority: 1\n", text)
                records = [record for record in text.split("\n\n")
                           if "Pin: release o=Debian,a=experimental\nPin-Priority: 1001" in record]
                self.assertEqual(len(records), 1)
                packages = next(line for line in records[0].splitlines() if line.startswith("Package: "))
                self.assertEqual(set(packages.split()[1:]), LLVM_CLOSURES["24"])
                self.assertNotIn("clangd-24", packages.split()[1:])
                deny = packages + "\nPin: version *\nPin-Priority: -1"
                self.assertIn(deny, text)
                self.assertLess(text.index(packages), text.index(deny))

    def test_mixed_archive_solver_fixture_is_rejected(self):
        passing = {name: ("1:21.1.8-3~bpo13+2", "trixie-backports") for name in LLVM21}
        self.assertEqual(candidate_closure(passing, LLVM21, "trixie-backports"), ("1:21.1.8-3~bpo13+2", "trixie-backports"))
        mixed = dict(passing)
        mixed["libllvm21"] = ("1:21.1.8-13", "forky")
        with self.assertRaisesRegex(ValueError, "mixed LLVM candidate closure"):
            candidate_closure(mixed, LLVM21, "trixie-backports")

    def test_no_forky_backports_source_is_selected(self):
        for suite in ("forky", "trixie"):
            fragment = (ROOT / suite / "fragments/apt.cfg").read_text()
            self.assertNotIn("forky-backports", fragment)
            for family in ("desktop", "server"):
                preferences = payload_read_text(
                    ROOT / suite / "hooks/target/etc/apt" / family / "preferences.d/00-suite.pref"
                )
                self.assertNotIn("forky-backports", preferences)

    def test_native_curl_runtime_is_pinned_and_experimental_is_blocked(self):
        for suite in ("forky", "trixie"):
            fragment = (ROOT / suite / "fragments/apt.cfg").read_text()
            self.assertIn(f"wget curl/{suite} libcurl4t64/{suite} unzip", fragment)
            self.assertIn(f"openssl/{suite} libssl3t64/{suite}", fragment)
            base_packages = next(line.split()[3:] for line in fragment.splitlines()
                                 if line.startswith("d-i base-installer/includes string "))
            self.assertIn("openssl", base_packages)
            self.assertIn("libssl3t64", base_packages)
            self.assertTrue(all("/" not in token for token in base_packages))
            self.assertNotIn("wget curl libcurl4t64 unzip", fragment)
            self.assertNotIn("sbsigntool openssl kmod", fragment)
            self.assertNotIn("forky-backports", fragment)
            self.assertIn("https://mirrors.glesys.net/debian trixie-backports main", fragment)
            for family in ("desktop", "server"):
                text = payload_read_text(
                    ROOT / suite / "hooks/target/etc/apt" / family / "preferences.d/00-suite.pref"
                )
                core = "curl:any libcurl4t64:any libcurl3t64-gnutls:any libcurl4-gnutls:any libcurl4-doc:any libcurl4-openssl-dev:any libcurl4-gnutls-dev:any openssl:any openssl-provider-legacy:any openssl-provider-fips:any libssl3t64:any libssl4:any libssl-dev:any libssl-doc:any src:curl:any src:openssl:any"
                deny = f"Package: {core}\nPin: version *\nPin-Priority: -1"
                self.assertIn(deny, text)
                for archive in (suite, f"{suite}-security", f"{suite}-updates"):
                    native = f"Package: {core}\nPin: release o=Debian,n={archive}\nPin-Priority: 1001"
                    self.assertIn(native, text)
                    self.assertLess(text.index(native), text.index(deny))

    def test_role_ssl_development_and_runtime_packages_are_native(self):
        for suite in ("forky", "trixie"):
            role_root = ROOT / suite / "classes/class-select/role"
            for role in (
                "desktop/full.cfg",
                "desktop/medium.cfg",
                "server/devops.cfg",
                "server/github-actions.cfg",
                "server/technitium.cfg",
            ):
                text = payload_read_text(role_root / role)
                package_lines = [line for line in text.splitlines()
                                 if line.startswith("d-i pkgsel/include string ")]
                packages = {
                    token.split("/", 1)[0]: token
                    for line in package_lines
                    for token in line.split()[3:]
                }
                for package in ("libssl-dev", "libssl3t64"):
                    if package in packages:
                        self.assertEqual(
                            packages[package].partition("/")[2],
                            suite,
                            f"{suite}/{role} selects {package} outside the native suite",
                        )

    def test_optional_overlays_do_not_select_generic_llvm_aliases(self):
        for suite in ("forky", "trixie"):
            for overlay in ("nvidia.cfg", "nvidia-legacy.cfg", "cuda.cfg", "cuda-legacy.cfg"):
                text = payload_read_text(ROOT / suite / "classes/class-select/optional" / overlay)
                packages = set()
                for line in text.splitlines():
                    if line.startswith("d-i pkgsel/include string "):
                        packages.update(token.split("/", 1)[0] for token in line.split()[3:])
                self.assertFalse(GENERIC & packages, f"{suite}/{overlay} selects {GENERIC & packages}")


if __name__ == "__main__":
    unittest.main()
