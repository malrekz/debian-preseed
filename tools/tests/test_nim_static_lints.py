"""Static Nim hazard gates reject the audited unsafe forms."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from isolation import require_test_isolation
require_test_isolation()

import post_change_check as checker


class NimStaticLintTests(unittest.TestCase):
    def _check(self, source, check):
        with tempfile.TemporaryDirectory(prefix="nim-lint-") as directory:
            path = Path(directory) / "fixture.nim"
            path.write_text(source, encoding="utf-8")
            errors = []
            counts = {}
            check([path], errors, counts)
            return errors, counts

    def test_bare_except_is_rejected(self):
        errors, counts = self._check("proc f() =\n  try: discard\n  except: discard\n",
                                     checker._check_nim_bare_except)
        self.assertEqual(counts["nim_bare_except"], 1)
        self.assertEqual(len(errors), 1)

    def test_inline_cstring_and_boolean_cast_are_rejected(self):
        errors, counts = self._check(
            "let value = (if enabled: name else: fallback).cstring\n"
            "let flag = cint(enabled and ready)\n",
            lambda paths, found, total: (
                checker._check_nim_inline_if_cstring(paths, found, total),
                checker._check_nim_cint_bool_cast(paths, found, total),
            ),
        )
        self.assertEqual(counts["nim_inline_if_cstring"], 1)
        self.assertEqual(counts["nim_cint_bool_cast"], 1)
        self.assertEqual(len(errors), 2)

    def test_cdecl_requires_non_throwing_annotation(self):
        errors, counts = self._check(
            "proc callback(data: pointer) {.cdecl.} = discard\n",
            checker._check_nim_cdecl_exception_guard,
        )
        self.assertEqual(counts["nim_cdecl_exception_guard"], 1)
        self.assertEqual(len(errors), 1)

    def test_safe_cstring_and_numeric_cint_forms_are_not_flagged(self):
        source = (
            "if window != nil: labelText(label, message.cstring)\n"
            "let ptr = if stable.len == 0: nil else: stable.cstring\n"
            "if cint(index) == 0 and peer == cint(other): discard\n"
            "let mask = cint(POLLIN or POLLOUT)\n"
        )
        errors, counts = self._check(
            source,
            lambda paths, found, total: (
                checker._check_nim_inline_if_cstring(paths, found, total),
                checker._check_nim_cint_bool_cast(paths, found, total),
            ),
        )
        self.assertEqual(counts["nim_inline_if_cstring"], 0)
        self.assertEqual(counts["nim_cint_bool_cast"], 0)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
