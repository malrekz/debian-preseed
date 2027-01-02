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

    def _check_file(self, filename, source, check):
        with tempfile.TemporaryDirectory(prefix="native-lint-") as directory:
            path = Path(directory) / filename
            path.write_text(source, encoding="utf-8")
            errors = []
            counts = {}
            check([path], errors, counts)
            return errors, counts

    def test_deprecated_var_destroy_is_rejected_and_value_destroy_is_allowed(self):
        errors, counts = self._check(
            "proc `=destroy`(x: var Handle) = discard\n"
            "proc `=destroy`*(x: var Other) {.raises: [].} = discard\n",
            checker._check_nim_var_destroy,
        )
        self.assertEqual(counts["nim_var_destroy"], 2)
        self.assertEqual(len(errors), 2)
        ok_errors, ok_counts = self._check(
            "proc `=destroy`(x: Handle) = discard\n"
            "proc `=destroy`*(x: Other) {.raises: [].} = discard\n",
            checker._check_nim_var_destroy,
        )
        self.assertEqual(ok_counts["nim_var_destroy"], 0)
        self.assertEqual(ok_errors, [])

    def test_banned_c_apis_are_rejected_while_safe_equivalents_and_comments_pass(self):
        c_bad = (
            "void bad(char *dst, const char *src, char *buf) {\n"
            "  strcpy(dst, src);\n"
            "  strcat(dst, src);\n"
            "  sprintf(buf, \"%s\", src);\n"
            "  sscanf(src, \"%s\", buf);\n"
            "  char *p = getpass(\"pw:\");\n"
            "  char *t = strtok(buf, \",\");\n"
            "  (void)p; (void)t;\n"
            "}\n"
        )
        errors, counts = self._check_file("bad.c", c_bad, checker._check_c_banned_apis)
        self.assertEqual(counts["c_banned_apis"], 6)
        self.assertEqual(len(errors), 6)

        nim_emit_bad = '{.emit: """\nstatic void f(char *a, const char *b) { strcpy(a, b); }\n""".}\n'
        nim_errors, nim_counts = self._check(nim_emit_bad, checker._check_c_banned_apis)
        self.assertEqual(nim_counts["c_banned_apis"], 1)
        self.assertEqual(len(nim_errors), 1)

        c_ok = (
            "/* strcpy(a, b); getpass(\"x\"); */\n"
            "// sprintf(buf, \"%s\", src);\n"
            "void good(char *dst, const char *src, char *buf, char **save) {\n"
            "  const char *msg = \"strcpy(a, b) is banned\";\n"
            "  char *tok = strtok_r(buf, \",\", save);\n"
            "  (void)dst; (void)src; (void)msg; (void)tok;\n"
            "}\n"
        )
        ok_errors, ok_counts = self._check_file("good.c", c_ok, checker._check_c_banned_apis)
        self.assertEqual(ok_counts["c_banned_apis"], 0)
        self.assertEqual(ok_errors, [])

    def test_realloc_self_assignment_is_rejected_while_temp_assignment_passes(self):
        bad = (
            "void f(void *p, struct S *s) {\n"
            "  p = realloc(p, 64);\n"
            "  s->buf = (char *)realloc(s->buf, 128);\n"
            "}\n"
        )
        errors, counts = self._check_file("bad.c", bad, checker._check_c_realloc_self_assign)
        self.assertEqual(counts["c_realloc_self_assign"], 2)
        self.assertEqual(len(errors), 2)

        good = (
            "void f(void *p) {\n"
            "  void *next = realloc(p, 64);\n"
            "  if (next) p = next;\n"
            "}\n"
        )
        ok_errors, ok_counts = self._check_file("good.c", good, checker._check_c_realloc_self_assign)
        self.assertEqual(ok_counts["c_realloc_self_assign"], 0)
        self.assertEqual(ok_errors, [])

    def test_luajit_unbounded_state_requires_rlimit_and_seccomp(self):
        unbounded = "lua_State *s = luaL_newstate();\n"
        errors, counts = self._check_file("eval.c", unbounded, checker._check_luajit_unbounded_state)
        self.assertEqual(counts["luajit_unbounded_state"], 1)
        self.assertEqual(len(errors), 1)

        half_guarded = "setrlimit(RLIMIT_AS, &lim);\nlua_State *s = luaL_newstate();\n"
        h_errors, h_counts = self._check_file("half.c", half_guarded, checker._check_luajit_unbounded_state)
        self.assertEqual(h_counts["luajit_unbounded_state"], 1)
        self.assertEqual(len(h_errors), 1)

        confined = (
            "setrlimit(RLIMIT_AS, &lim);\n"
            "syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);\n"
            "lua_State *s = luaL_newstate();\n"
        )
        ok_errors, ok_counts = self._check_file("confined.c", confined, checker._check_luajit_unbounded_state)
        self.assertEqual(ok_counts["luajit_unbounded_state"], 0)
        self.assertEqual(ok_errors, [])

        # Repo files outside d-i/debian/scripts/native/ are ignored by _native_source_path.
        non_native = Path(__file__).resolve()
        self.assertFalse(checker._native_source_path(non_native))


if __name__ == "__main__":
    unittest.main()
