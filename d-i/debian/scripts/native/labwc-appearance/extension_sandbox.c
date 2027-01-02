/* Optional LuaJIT appearance draft evaluator. No standard Lua libraries,
 * FFI, JIT, module loader, inherited descriptors, files or external actions.
 * All output is inert field/value data, re-admitted by the Nim editor. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "extension_sandbox.h"
#include "bounded_transport.h"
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

#define INPUT_LIMIT (64U * 1024U)
#define OUTPUT_LIMIT (256U * 1024U)
#define MAX_FIELDS 1024U
#define MAX_KEY 128U
#define MAX_VALUE 2048U
#define INSTRUCTION_LIMIT 200000
#define MEMORY_LIMIT (128U * 1024U * 1024U)

#if defined(__x86_64__) && !defined(__ILP32__)
#define AP_AUDIT_ARCH AUDIT_ARCH_X86_64
#else
#error "Unsupported appearance extension sandbox ABI"
#endif

static char source[INPUT_LIMIT], output[OUTPUT_LIMIT];
static const char prefix[] = "appearance-extension-v1\n";

static void fail(void) {
    /* Never print Lua diagnostics, source, paths or values. */
    _exit(1);
}

static int panic_exit(lua_State *state) {
    (void)state;
    fail();
    return 0;
}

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
    (void)state;
    (void)debug;
    fail();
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
/* The admitted amd64 ABI is little-endian. Kernel int arguments use low word. */
#define LOAD_ARG(n) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[n]))
#define MATCH_NR(n, skip) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##n, 0, skip)
#define ALLOW_NR(n) MATCH_NR(n, 1), ALLOW

static int restrict_syscalls(void) {
    /* No open/openat, exec, sockets, ioctl, fork, clone, ptrace, signal
     * transmission or descriptor creation. The allocator may use private
     * anonymous memory, but it may never acquire executable mappings.
     * Unexpected syscalls terminate instead of falling back to an
     * unconstrained interpreter. Validate this ABI on both target suites. */
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AP_AUDIT_ARCH, 1, 0),
        KILL,
        LOAD_NR,
        MATCH_NR(write, 5),
        LOAD_ARG(0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, STDOUT_FILENO, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, STDERR_FILENO, 0, 1),
        ALLOW,
        KILL,
        MATCH_NR(mmap, 8),
        LOAD_ARG(2),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1),
        KILL,
        LOAD_ARG(3),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, MAP_TYPE | MAP_ANONYMOUS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MAP_PRIVATE | MAP_ANONYMOUS, 1, 0),
        KILL,
        ALLOW,
        MATCH_NR(mprotect, 4),
        LOAD_ARG(2),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1),
        KILL,
        ALLOW,
        ALLOW_NR(brk),
        ALLOW_NR(munmap),
        ALLOW_NR(mremap),
        ALLOW_NR(madvise),
        ALLOW_NR(clock_gettime),
        ALLOW_NR(rt_sigreturn),
        ALLOW_NR(rt_sigprocmask),
        ALLOW_NR(exit),
        ALLOW_NR(exit_group),
        KILL,
    };
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof filter / sizeof filter[0]), .filter = filter
    };
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
           syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC,
                   &program) == 0;
}

static int key_ok(const char *text, size_t size) {
    if (size < 3 || size > MAX_KEY || text[0] < 'A' || text[0] > 'Z') return 0;
    for (size_t i = 1; i < size; ++i) {
        char ch = text[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_'))
            return 0;
    }
    return 1;
}

static int value_ok(const char *text, size_t size) {
    if (!size || size > MAX_VALUE) return 0;
    for (size_t i = 0; i < size; ++i)
        if ((unsigned char)text[i] < 32 || (unsigned char)text[i] > 126) return 0;
    return 1;
}

static void send_all(const char *bytes, size_t length) {
    while (length) {
        ssize_t written = write(STDOUT_FILENO, bytes, length);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) fail();
        bytes += written;
        length -= (size_t)written;
    }
}

void ap_extension_run(void) {
    if (getuid() == 0 || getuid() != geteuid() || getgid() != getegid() ||
        syscall(SYS_close_range, 3U, UINT_MAX, 0U) != 0 ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        !limit_resource(RLIMIT_CORE, 0) ||
        !limit_resource(RLIMIT_AS, MEMORY_LIMIT) ||
        !limit_resource(RLIMIT_CPU, 2)) fail();

    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGALRM);
    if (sigaction(SIGALRM, &action, NULL) != 0 ||
        sigprocmask(SIG_UNBLOCK, &unblock, NULL) != 0) fail();
    alarm(6); /* direct invocation also has a wall deadline */

    size_t length = 0;
    if (ap_read_request(STDIN_FILENO, source, sizeof source, &length, 3000) != 0 ||
        !length || memchr(source, '\0', length) || close(STDIN_FILENO) != 0) fail();

    /* LuaJIT's packaged allocator is preferred over an assumed custom-
     * allocator ABI on 64-bit targets; RLIMIT_AS bounds the whole process.
     * No script is parsed or executed before the irreversible filter. */
    lua_State *state = luaL_newstate();
    if (!state) fail();
    lua_atpanic(state, panic_exit);
    if (!lua_checkstack(state, 16)) fail();
    if (!luaJIT_setmode(state, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF) ||
        !prepare_error_path(state) || !restrict_syscalls()) fail();
    if (luaL_loadbufferx(state, source, length, "=appearance-extension", "t") != 0)
        fail();
    lua_newtable(state);
    if (!lua_setfenv(state, -2)) fail();
    lua_sethook(state, instruction_end, LUA_MASKCOUNT, INSTRUCTION_LIMIT);
    if (lua_pcall(state, 0, LUA_MULTRET, 0) != 0 || lua_gettop(state) != 1 ||
        lua_type(state, 1) != LUA_TTABLE || lua_getmetatable(state, 1)) fail();
    lua_sethook(state, NULL, 0, 0);

    size_t used = sizeof prefix - 1, count = 0;
    memcpy(output, prefix, used);
    lua_pushnil(state);
    while (lua_next(state, 1)) {
        if (++count > MAX_FIELDS || lua_type(state, -2) != LUA_TSTRING ||
            lua_type(state, -1) != LUA_TSTRING) fail();
        size_t key_len, value_len;
        const char *key = lua_tolstring(state, -2, &key_len);
        const char *value = lua_tolstring(state, -1, &value_len);
        if (!key_ok(key, key_len) || !value_ok(value, value_len) ||
            key_len + value_len + 2 > sizeof output - used) fail();
        memcpy(output + used, key, key_len);
        used += key_len;
        output[used++] = '\t';
        memcpy(output + used, value, value_len);
        used += value_len;
        output[used++] = '\n';
        lua_pop(state, 1);
    }
    if (!count) fail();
    /* One-shot process: no finalizers or allocator teardown after
     * policy evaluation. The result is already independent of Lua. */
    send_all(output, used);
    _exit(0);
}
