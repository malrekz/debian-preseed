/* One-shot restricted Tomat LuaJIT configuration evaluation. The caller
 * supplies verified root-owned bytes; no file, service or network authority.
 * The syscall filter and error bootstrap follow application/preferences_eval.c.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tomat_config_eval.h"
#include <lua.h>
#include <lauxlib.h>
#include <luajit.h>
#include <errno.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#define INPUT_LIMIT 32768U
#define INSTRUCTION_LIMIT 100000
#define TOMAT_ARCH AUDIT_ARCH_X86_64
#if !defined(__x86_64__) || defined(__ILP32__)
#error Unsupported Tomat evaluator ABI
#endif
static void fail(void) { _exit(1); }
static void worker_failure(void) { _exit(2); }
static int panic_exit(lua_State *state) { (void)state; worker_failure(); return 0; }
/* Initialize the packaged interpreter's protected error/unwind path while
 * trusted runtime initialization is still permitted. Only this fixed C
 * callback executes: no script bytes, libraries or application privileges
 * are admitted before the irreversible filter. On newer glibc/libgcc the
 * first unwind may require lazy runtime synchronization (e.g. futex). */
static int unwind_probe(lua_State *state) {
    lua_pushliteral(state, "initialization probe");
    return lua_error(state);
}
static int prepare_error_path(lua_State *state) {
    lua_pushcfunction(state, unwind_probe);
    int status = lua_pcall(state, 0, 0, 0);
    lua_settop(state, 0);
    return status == LUA_ERRRUN;
}
static void instruction_end(lua_State *state, lua_Debug *debug) {
    (void)state; (void)debug; fail();
}

static int limit_resource(int resource, rlim_t maximum) {
    struct rlimit value;
    if (getrlimit(resource, &value) != 0) return 0;
    if (value.rlim_max > maximum) value.rlim_max = maximum;
    if (value.rlim_cur > value.rlim_max) value.rlim_cur = value.rlim_max;
    return setrlimit(resource, &value) == 0;
}

#define KILL BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)
#define ALLOW BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
#define LOAD_NR BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr))
#define LOAD_ARG(n) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[n]))
#define MATCH_NR(n, skip) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, skip)
#define ALLOW_NR(n) MATCH_NR(n, 1), ALLOW

static int restrict_syscalls(void) {
    /* Same interpreter-only ABI as the appearance extension. Unlike the
     * extension worker, the only writable descriptor is the result pipe. */
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TOMAT_ARCH, 1, 0), KILL, LOAD_NR,
        MATCH_NR(write, 4), LOAD_ARG(0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, STDOUT_FILENO, 0, 1), ALLOW, KILL,
        MATCH_NR(mmap, 8), LOAD_ARG(2),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1), KILL,
        LOAD_ARG(3),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, MAP_TYPE | MAP_ANONYMOUS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MAP_PRIVATE | MAP_ANONYMOUS, 1, 0),
        KILL, ALLOW,
        MATCH_NR(mprotect, 4), LOAD_ARG(2),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1), KILL, ALLOW,
        ALLOW_NR(brk), ALLOW_NR(munmap), ALLOW_NR(mremap), ALLOW_NR(madvise),
        ALLOW_NR(clock_gettime), ALLOW_NR(rt_sigreturn), ALLOW_NR(rt_sigprocmask),
        ALLOW_NR(exit), ALLOW_NR(exit_group), KILL,
    };
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof filter / sizeof filter[0]), .filter = filter
    };
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
           syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC,
                   &program) == 0;
}

static int equals(lua_State *state, int index, const char *literal) {
    if (lua_type(state, index) != LUA_TSTRING) return 0;
    size_t size;
    const char *value = lua_tolstring(state, index, &size);
    return size == strlen(literal) && memcmp(value, literal, size) == 0;
}

static int valid_utf8(const unsigned char *p, size_t n, int plain_text);
static void evaluate_table(lua_State *state, const char *source, size_t size) {
    lua_settop(state, 0);
    if (!source || !size || size > INPUT_LIMIT || memchr(source, '\0', size) ||
        !valid_utf8((const unsigned char *)source, size, 0) ||
        luaL_loadbufferx(state, source, size, "=managed-tomat-policy", "t"))
        fail();
    /* Independent empty globals for each chunk. No libraries are opened. */
    lua_newtable(state);
    if (!lua_setfenv(state, -2)) fail();
    lua_sethook(state, instruction_end, LUA_MASKCOUNT, INSTRUCTION_LIMIT);
    if (lua_pcall(state, 0, LUA_MULTRET, 0) || lua_gettop(state) != 1 ||
        lua_type(state, 1) != LUA_TTABLE || lua_getmetatable(state, 1))
        fail();
    lua_sethook(state, NULL, 0, 0);
}

static int ascii_digit(unsigned char ch) { return ch >= '0' && ch <= '9'; }
static int valid_app(const char *id, size_t size) {
    if (!size || size > 64U || id[0] < 'a' || id[0] > 'z') return 0;
    for (size_t i = 0; i < size; ++i)
        if (!((id[i] >= 'a' && id[i] <= 'z') || ascii_digit(id[i]) || id[i] == '-')) return 0;
    return 1;
}

#define FRAME_SIZE 265U
#define APP_OFFSET 6U
#define TITLE_OFFSET 136U
_Static_assert(TITLE_OFFSET == APP_OFFSET + 2U * 65U, "Tomat application slots");
_Static_assert(FRAME_SIZE == TITLE_OFFSET + 129U, "Tomat title slot");

static void table(lua_State *s, int i) {
    if (lua_type(s, i) != LUA_TTABLE || lua_getmetatable(s, i)) fail();
}
static void keyset(lua_State *s, int i, const char *const *keys, size_t count) {
    table(s, i);
    size_t seen = 0;
    lua_pushnil(s);
    while (lua_next(s, i)) {
        size_t k;
        for (k = 0; k < count && !equals(s, -2, keys[k]); ++k) {}
        if (k == count || ++seen > count) fail();
        lua_pop(s, 1);
    }
    if (seen != count) fail();
}
static void field(lua_State *s, int i, const char *name) {
    lua_pushstring(s, name);
    lua_rawget(s, i);
}
static void schema(lua_State *s) {
    field(s, 1, "schema");
    if (lua_type(s, -1) != LUA_TNUMBER || lua_tonumber(s, -1) != 1) fail();
    lua_pop(s, 1);
}
static unsigned char boolean(lua_State *s, const char *name) {
    field(s, 1, name);
    if (lua_type(s, -1) != LUA_TBOOLEAN) fail();
    unsigned char result = (unsigned char)lua_toboolean(s, -1);
    lua_pop(s, 1);
    return result;
}
static unsigned char app_list(lua_State *s, int i, unsigned char slots[130]) {
    table(s, i);
    unsigned seen = 0;
    lua_pushnil(s);
    while (lua_next(s, i)) {
        if (lua_type(s, -2) != LUA_TNUMBER || lua_type(s, -1) != LUA_TSTRING) fail();
        lua_Number index = lua_tonumber(s, -2);
        if (index != 1 && index != 2) fail();
        unsigned slot = (unsigned)index - 1U;
        size_t n;
        const char *value = lua_tolstring(s, -1, &n);
        if (!valid_app(value, n) || (seen & (1U << slot))) fail();
        memcpy(slots + slot * 65U, value, n);
        seen |= 1U << slot;
        lua_pop(s, 1);
    }
    if (seen == 2 || (seen == 3 && !strcmp((const char *)slots, (const char *)slots + 65))) fail();
    return seen == 3 ? 2 : seen == 1 ? 1 : 0;
}
static int valid_utf8(const unsigned char *p, size_t n, int plain_text) {
    for (size_t i = 0; i < n;) {
        unsigned char ch = p[i++];
        if (plain_text && (ch < 32U || ch == 127U)) return 0;
        if (ch < 128U) continue;
        unsigned extra;
        uint32_t cp, minimum;
        if (ch >= 0xc2U && ch <= 0xdfU) { extra = 1; cp = ch & 31U; minimum = 0x80U; }
        else if (ch >= 0xe0U && ch <= 0xefU) { extra = 2; cp = ch & 15U; minimum = 0x800U; }
        else if (ch >= 0xf0U && ch <= 0xf4U) { extra = 3; cp = ch & 7U; minimum = 0x10000U; }
        else return 0;
        if (extra > n - i) return 0;
        while (extra--) {
            ch = p[i++];
            if ((ch & 0xc0U) != 0x80U) return 0;
            cp = (cp << 6) | (ch & 63U);
        }
        if (cp < minimum || cp > 0x10ffffU || (cp >= 0xd800U && cp <= 0xdfffU) ||
            (plain_text && cp >= 0x80U && cp <= 0x9fU)) return 0;
    }
    return 1;
}
static void title(lua_State *s, const char *name, unsigned char target[129]) {
    field(s, 1, name);
    if (lua_type(s, -1) != LUA_TSTRING) fail();
    size_t n;
    const char *value = lua_tolstring(s, -1, &n);
    if (!n || n > 128 || memchr(value, 0, n)) fail();
    if (!valid_utf8((const unsigned char *)value, n, 1)) fail();
    memcpy(target, value, n);
    lua_pop(s, 1);
}
static int read_exact(void *out, size_t length) {
    unsigned char *p = out;
    while (length) {
        ssize_t n = read(STDIN_FILENO, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        p += (size_t)n;
        length -= (size_t)n;
    }
    return 1;
}
static uint32_t le32(const unsigned char *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
int tomat_config_run(int long_break) {
    if (long_break != 0 && long_break != 1) return 2;
    if (geteuid() != getuid() || getegid() != getgid()) return 2;
    struct sigaction action = {0};
    sigset_t mask;
    action.sa_handler = SIG_DFL;
    if (sigemptyset(&action.sa_mask) || sigaction(SIGALRM, &action, NULL) ||
        sigemptyset(&mask) || sigaddset(&mask, SIGALRM) ||
        sigprocmask(SIG_UNBLOCK, &mask, NULL)) return 2;
    alarm(3);
    unsigned char sizes[8], extra;
    static char first[INPUT_LIMIT], second[INPUT_LIMIT];
    if (!read_exact(sizes, sizeof sizes)) return 1;
    uint32_t a = le32(sizes), b = le32(sizes + 4);
    if (!a || a > INPUT_LIMIT || !b || b > INPUT_LIMIT ||
        !read_exact(first, a) || !read_exact(second, b)) return 1;
    ssize_t tail;
    do { tail = read(STDIN_FILENO, &extra, 1); } while (tail < 0 && errno == EINTR);
    if (tail != 0) return 1;
    if (syscall(SYS_close_range, 3U, UINT_MAX, 0U) ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) ||
        !limit_resource(RLIMIT_CORE, 0) ||
        !limit_resource(RLIMIT_AS, 256U * 1024U * 1024U) ||
        !limit_resource(RLIMIT_CPU, 2)) return 2;
    (void)close(STDIN_FILENO);
    (void)close(STDERR_FILENO);
    lua_State *s = luaL_newstate();
    if (!s) worker_failure();
    lua_atpanic(s, panic_exit);
    if (!lua_checkstack(s, 16)) worker_failure();
    if (!luaJIT_setmode(s, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF) ||
        !prepare_error_path(s) || !restrict_syscalls()) worker_failure();
    unsigned char result[FRAME_SIZE] = {1}, other[130] = {0}, unused_title[129] = {0};
    static const char *const first_keys[] = {"schema", "overlay", "pause_media", "apps"};
    static const char *const phases[] = {"break_phase", "long_break_phase"};
    static const char *const second_keys[] = {"schema", "layout", "show_title", "show_countdown", "show_help", "title_break", "title_long_break"};
    evaluate_table(s, first, a);
    keyset(s, 1, first_keys, sizeof first_keys / sizeof first_keys[0]);
    schema(s);
    result[1] = boolean(s, "overlay");
    result[2] = boolean(s, "pause_media");
    field(s, 1, "apps");
    keyset(s, 2, phases, sizeof phases / sizeof phases[0]);
    for (int i = 0; i < 2; ++i) {
        field(s, 2, phases[i]);
        unsigned char n = app_list(s, 3, i == long_break ? result + APP_OFFSET : other);
        if (i == long_break) result[5] = n;
        lua_pop(s, 1);
    }
    evaluate_table(s, second, b);
    keyset(s, 1, second_keys, sizeof second_keys / sizeof second_keys[0]);
    schema(s);
    field(s, 1, "layout");
    if (!equals(s, -1, "auto")) fail();
    lua_pop(s, 1);
    result[3] = boolean(s, "show_title");
    if (!boolean(s, "show_countdown")) fail();
    result[4] = boolean(s, "show_help");
    title(s, "title_break", long_break ? unused_title : result + TITLE_OFFSET);
    title(s, "title_long_break", long_break ? result + TITLE_OFFSET : unused_title);
    size_t written = 0;
    while (written < sizeof result) {
        ssize_t n = write(STDOUT_FILENO, result + written, sizeof result - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) worker_failure();
        written += (size_t)n;
    }
    _exit(0);
}
