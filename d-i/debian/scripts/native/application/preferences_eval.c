/* One-shot, interpreter-only LuaJIT preference evaluation.
 * No host file access, standard libraries, FFI, JIT, subprocesses or
 * application authority. The parent supplies bounded, admitted source bytes.
 * Only fixed-size inert results cross the process boundary. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <lua.h>
#include <lauxlib.h>
#include <luajit.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define INPUT_LIMIT (64U * 1024U)
#define PREF_FRAME_SIZE 16384U
#define PREF_VAR_OFFSET 320U
#define PREF_ABI_VERSION 2U
#define ALIAS_OUTPUT_SIZE 4608U
#define MAP_OUTPUT_SIZE 256U

#define WINDOW_SIZE 129U
#define PROFILE_SIZE 65U
#define ALLOWED_PROFILES_LIMIT 16U
#define ALIAS_COUNT_LIMIT 16U
#define ARG_COUNT_LIMIT 64U
#define ARG_LIMIT 1024U
#define APP_ID_LIMIT 64U
#define DESKTOP_ID_LIMIT 255U
#define DESKTOP_MAP_LIMIT 1024U
#define SCAN_DEPTH_LIMIT 8U
#define SCAN_ENTRY_LIMIT 1025U
#define SCAN_KEY_LIMIT 255U
#define SCAN_STRING_LIMIT ARG_LIMIT

#define HOME_MAP_LIMIT 128U
#define PERSIST_MAP_LIMIT 64U
#define RUNTIME_MAP_LIMIT 32U
#define ABSOLUTE_MAP_LIMIT 64U
#define INTEGRATION_MAP_LIMIT 64U

#define INSTRUCTION_LIMIT 300000
#define MEMORY_LIMIT (256U * 1024U * 1024U)
#define PARENT_TIMEOUT_MS 8000
#define REAP_TIMEOUT_MS 1000

#define MEM_MIN_BYTES UINT64_C(67108864)
#define MEM_MAX_BYTES UINT64_C(1099511627776)

/* Fixed preference frame header offsets (must match preferences.nim). */
#define OFF_MAGIC 0U
#define OFF_USED_BYTES 4U
#define OFF_MODE 8U
#define OFF_MODE_SET 9U
#define OFF_ACTIONS 10U
#define OFF_DISPLAY_BACKEND 15U
#define OFF_DISPLAY_XWAYLAND 16U
#define OFF_GFX_ACCEL 17U
#define OFF_GFX_RENDERER 18U
#define OFF_GFX_FLAGS 19U
#define OFF_GFX_RESERVED 20U
#define OFF_GFX_VDEC 21U
#define OFF_GFX_VENC 22U
#define OFF_GFX_WEBGL 23U
#define OFF_GFX_WEBGPU 24U
#define OFF_GFX_FALLBACK 25U
#define OFF_STOR_MODE 26U
#define OFF_STOR_PCONFIG 27U
#define OFF_STOR_PDATA 28U
#define OFF_STOR_PCACHE 29U
#define OFF_STOR_PSTATE 30U
#define OFF_STOR_SHARETMP 31U
#define OFF_STOR_DOCPORTAL 32U
#define OFF_STOR_INT_THEME 33U
#define OFF_STOR_INT_MEDIA 34U
#define OFF_STOR_INT_WORKSPACE 35U
#define OFF_STOR_INT_MESSAGING 36U
#define OFF_STOR_INT_DATABASE 37U
#define OFF_STOR_INT_VENDOR 38U
#define OFF_STOR_INT_SHARES 39U
#define OFF_STOR_MAPS_PRESENT 40U
#define OFF_NET_ENABLED 41U
#define OFF_NET_PROXY 42U
#define OFF_RESOURCES 43U
#define RESOURCE_COUNT 13U
#define OFF_DBUS 56U
#define DBUS_COUNT 7U
#define OFF_DBUS_MPRIS_APP 63U
#define OFF_PORTAL_SERVICES 64U
#define PORTAL_SERVICE_COUNT 7U
#define OFF_DIAG_ENABLED 72U
#define OFF_DIAG_PROFILE 73U
#define OFF_DIAG_REC_ENV 74U
#define OFF_DIAG_REC_GPU 75U
#define OFF_DIAG_REC_LIFE 76U
#define OFF_DIAG_RETENTION 77U
#define OFF_DIAG_MAX_BYTES 78U
#define OFF_TR_CPU_WEIGHT 82U
#define OFF_TR_IO_WEIGHT 84U
#define OFF_TR_NICE 86U
#define OFF_TR_TIMEOUT_START 88U
#define OFF_TR_TIMEOUT_STOP 90U
#define OFF_TR_FLAGS 92U
#define OFF_TR_MEM_MAX 96U
#define OFF_TR_TASKS_MAX 104U
#define OFF_NET_PROFILE 108U
#define OFF_WINDOW_ID 173U
#define OFF_PORTAL_SERVICES_EXT 302U
#define PORTAL_SERVICE_EXT_COUNT 2U
#define OFF_NET_ALLOWED_PRESENT 304U
#define OFF_OVERLAY_FLAGS 305U
#define OFF_ACTION_NORMAL 306U

/* Keep the fixed ABI sizes consistent with their maximum admitted data. */
_Static_assert(OFF_WINDOW_ID + WINDOW_SIZE <= OFF_PORTAL_SERVICES_EXT, "preference header layout");
_Static_assert(OFF_OVERLAY_FLAGS + 1U <= PREF_VAR_OFFSET, "extended preference header layout");
_Static_assert(OFF_ACTION_NORMAL < PREF_VAR_OFFSET, "normal action offset");
_Static_assert(OFF_PORTAL_SERVICES + PORTAL_SERVICE_COUNT <= OFF_DIAG_ENABLED, "portal services layout");
_Static_assert(MAP_OUTPUT_SIZE >= DESKTOP_ID_LIMIT + 1U, "desktop identity frame");
_Static_assert(ALIAS_OUTPUT_SIZE >= 1U + ALIAS_COUNT_LIMIT * (DESKTOP_ID_LIMIT + 1U),
               "desktop alias frame");

#if defined(__x86_64__) && !defined(__ILP32__)
#define PREF_ARCH AUDIT_ARCH_X86_64
#else
#error "Unsupported managed application preference ABI"
#endif

/* Gate states shared by C and Nim. Public Lua accepts only booleans. */
enum {
    GATE_UNSET = 0,
    GATE_FALSE = 1,
    GATE_TRUE = 2
};

/* Exit 1 is reserved for intentional policy rejection; 2 identifies
 * an evaluator failure. The parent never admits either as a result. */
static void fail(void) { _exit(1); }
static void worker_failure(void) { _exit(2); }
static int panic_exit(lua_State *state) { (void)state; worker_failure(); return 0; }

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
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PREF_ARCH, 1, 0), KILL, LOAD_NR,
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

static int valid_utf8(const unsigned char *text, size_t size) {
    size_t i = 0;
    while (i < size) {
        unsigned char c = text[i++];
        if (c < 0x80U) continue;
        unsigned need = (c >= 0xC2U && c <= 0xDFU) ? 1U :
                        (c >= 0xE0U && c <= 0xEFU) ? 2U :
                        (c >= 0xF0U && c <= 0xF4U) ? 3U : 0U;
        if (!need || i + need > size) return 0;
        unsigned char first = text[i];
        if ((c == 0xE0U && first < 0xA0U) || (c == 0xEDU && first >= 0xA0U) ||
            (c == 0xF0U && first < 0x90U) || (c == 0xF4U && first >= 0x90U)) return 0;
        for (unsigned j = 0; j < need; ++j)
            if ((text[i++] & 0xC0U) != 0x80U) return 0;
    }
    return 1;
}

/* Closed declarative literal scanner. Runs before LuaJIT so overwritten
 * duplicate lexical keys, expressions, computed keys, explicit numeric keys,
 * long-bracket strings/comments and non-integer numbers are always rejected. */
typedef struct { size_t start, length; } scan_span;
typedef struct {
    const char *source;
    size_t size, at;
    unsigned total_entries;
    unsigned max_table_entries;
    unsigned max_string;
    unsigned key_used;
    scan_span keys[SCAN_ENTRY_LIMIT];
} scanner;

static int scan_id_start(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int scan_id_cont(unsigned char c) {
    return scan_id_start(c) || (c >= '0' && c <= '9');
}
static int scan_peek(const scanner *p) {
    return p->at < p->size ? (unsigned char)p->source[p->at] : -1;
}
static void scan_ws(scanner *p) {
    for (;;) {
        int c = scan_peek(p);
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { ++p->at; continue; }
        if (c == '-' && p->at + 1 < p->size && p->source[p->at + 1] == '-') {
            if (p->at + 2 < p->size && p->source[p->at + 2] == '[') return;
            p->at += 2;
            while (scan_peek(p) >= 0 && scan_peek(p) != '\n' && scan_peek(p) != '\r') ++p->at;
            continue;
        }
        return;
    }
}
static int scan_take(scanner *p, int c) {
    scan_ws(p);
    if (scan_peek(p) != c) return 0;
    ++p->at;
    return 1;
}
static int scan_word(scanner *p, const char *word) {
    scan_ws(p);
    size_t length = strlen(word);
    if (length > p->size - p->at || memcmp(p->source + p->at, word, length)) return 0;
    if (p->at + length < p->size && scan_id_cont((unsigned char)p->source[p->at + length])) return 0;
    p->at += length;
    return 1;
}
static int scan_quoted(scanner *p, scan_span *out, int allow_escape, int allow_empty, size_t max_len) {
    scan_ws(p);
    int quote = scan_peek(p);
    if (quote != '\'' && quote != '"') return 0;
    out->start = ++p->at;
    size_t decoded = 0;
    while (scan_peek(p) != quote) {
        int c = scan_peek(p);
        if (c < 0x20 || c == 0x7F || decoded >= max_len) return 0;
        ++p->at;
        if (c == '\\') {
            if (!allow_escape) return 0;
            c = scan_peek(p);
            if (c != '\\' && c != '"' && c != '\'') return 0;
            ++p->at;
        }
        ++decoded;
    }
    out->length = p->at++ - out->start;
    return allow_empty ? 1 : (decoded > 0);
}
static int scan_literal(scanner *p, unsigned depth);
static int scan_table(scanner *p, unsigned depth) {
    if (depth > SCAN_DEPTH_LIMIT || !scan_take(p, '{')) return 0;
    if (scan_take(p, '}')) return 1;
    unsigned key_base = p->key_used;
    unsigned count = 0;
    int mode = 0; /* 1 = keyed map, 2 = sequence */
    for (;;) {
        if (++p->total_entries > SCAN_ENTRY_LIMIT || count >= p->max_table_entries) {
            p->key_used = key_base;
            return 0;
        }
        scan_ws(p);
        size_t saved = p->at;
        scan_span key = {0, 0};
        int keyed = 0;
        if (scan_take(p, '[')) {
            if (!scan_quoted(p, &key, 0, 0, SCAN_KEY_LIMIT) || !scan_take(p, ']') || !scan_take(p, '=')) {
                p->key_used = key_base;
                return 0;
            }
            keyed = 1;
        } else if (scan_id_start((unsigned char)scan_peek(p))) {
            key.start = p->at++;
            while (scan_id_cont((unsigned char)scan_peek(p))) ++p->at;
            key.length = p->at - key.start;
            if (scan_take(p, '=')) keyed = 1;
            else p->at = saved;
        }
        if (mode && mode != (keyed ? 1 : 2)) { p->key_used = key_base; return 0; }
        mode = keyed ? 1 : 2;
        if (keyed) {
            if (!key.length || key.length > SCAN_KEY_LIMIT || p->key_used >= SCAN_ENTRY_LIMIT) {
                p->key_used = key_base;
                return 0;
            }
            for (unsigned i = key_base; i < p->key_used; ++i) {
                if (p->keys[i].length == key.length &&
                    !memcmp(p->source + p->keys[i].start, p->source + key.start, key.length)) {
                    p->key_used = key_base;
                    return 0;
                }
            }
            p->keys[p->key_used++] = key;
        }
        ++count;
        if (!scan_literal(p, depth + 1)) { p->key_used = key_base; return 0; }
        if (scan_take(p, '}')) { p->key_used = key_base; return 1; }
        if (!scan_take(p, ',') && !scan_take(p, ';')) { p->key_used = key_base; return 0; }
        if (scan_take(p, '}')) { p->key_used = key_base; return 1; }
    }
}
static int scan_literal(scanner *p, unsigned depth) {
    scan_ws(p);
    int c = scan_peek(p);
    if (c == '{') return scan_table(p, depth);
    if (c == '\'' || c == '"') {
        scan_span span;
        return scan_quoted(p, &span, 1, 1, p->max_string);
    }
    if (scan_word(p, "true") || scan_word(p, "false")) return 1;
    size_t start = p->at;
    uint64_t number = 0;
    while (scan_peek(p) >= '0' && scan_peek(p) <= '9') {
        unsigned digit = (unsigned)(scan_peek(p) - '0');
        if (number > (UINT64_C(9007199254740991) - digit) / 10U) return 0;
        number = number * 10U + digit;
        ++p->at;
    }
    if (p->at == start) return 0;
    if (p->at - start > 1 && p->source[start] == '0') return 0;
    /* Reject trailing float dot/exponent or identifier characters. */
    int next = scan_peek(p);
    if (next == '.' || next == 'e' || next == 'E' || scan_id_cont((unsigned char)next)) return 0;
    return 1;
}
static int scan_declarative_limit(const char *source, size_t size, unsigned max_table, unsigned max_string) {
    if (!source || !size || size > INPUT_LIMIT || memchr(source, '\0', size) ||
        !valid_utf8((const unsigned char *)source, size))
        return 0;
    scanner p;
    p.source = source;
    p.size = size;
    p.at = 0;
    p.total_entries = 0;
    p.max_table_entries = max_table;
    p.max_string = max_string;
    p.key_used = 0;
    if (!scan_word(&p, "return") || !scan_table(&p, 0)) return 0;
    scan_ws(&p);
    (void)scan_take(&p, ';');
    scan_ws(&p);
    return p.at == size;
}

static int scan_declarative(const char *source, size_t size, unsigned max_table) {
    return scan_declarative_limit(source, size, max_table, SCAN_STRING_LIMIT);
}

static int equals(lua_State *state, int index, const char *literal) {
    if (lua_type(state, index) != LUA_TSTRING) return 0;
    size_t size;
    const char *value = lua_tolstring(state, index, &size);
    return size == strlen(literal) && memcmp(value, literal, size) == 0;
}

static void evaluate_table(lua_State *state, const char *source, size_t size, int scan_strict) {
    lua_settop(state, 0);
    if (!source || !size || size > INPUT_LIMIT || memchr(source, '\0', size)) fail();
    if (scan_strict && !scan_declarative(source, size, SCAN_ENTRY_LIMIT)) fail();
    if (luaL_loadbufferx(state, source, size, "=managed-application-preferences", "t"))
        fail();
    lua_newtable(state);
    if (!lua_setfenv(state, -2)) fail();
    lua_sethook(state, instruction_end, LUA_MASKCOUNT, INSTRUCTION_LIMIT);
    if (lua_pcall(state, 0, LUA_MULTRET, 0) || lua_gettop(state) != 1 ||
        lua_type(state, 1) != LUA_TTABLE || lua_getmetatable(state, 1))
        fail();
    lua_sethook(state, NULL, 0, 0);
}

static void require_table(lua_State *s) {
    if (lua_type(s, -1) != LUA_TTABLE || lua_getmetatable(s, -1)) fail();
}

static uint64_t bounded_u64(lua_State *s, uint64_t low, uint64_t high) {
    if (lua_type(s, -1) != LUA_TNUMBER) fail();
    lua_Number n = lua_tonumber(s, -1);
    if (!(n >= (lua_Number)low && n <= (lua_Number)high)) fail();
    uint64_t value = (uint64_t)n;
    if ((lua_Number)value != n) fail();
    return value;
}

static unsigned bounded_integer(lua_State *s, unsigned low, unsigned high) {
    return (unsigned)bounded_u64(s, (uint64_t)low, (uint64_t)high);
}

static unsigned char parse_gate(lua_State *s) {
    if (lua_type(s, -1) != LUA_TBOOLEAN) fail();
    return lua_toboolean(s, -1) ? GATE_TRUE : GATE_FALSE;
}

static unsigned char parse_enum(lua_State *s, const char *const *names, size_t count) {
    if (lua_type(s, -1) != LUA_TSTRING) fail();
    for (size_t i = 0; i < count; ++i)
        if (equals(s, -1, names[i])) return (unsigned char)(i + 1U);
    fail();
    return 0;
}

static int selector_alnum(unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
}

static int valid_rel_path(const char *path, size_t len) {
    if (!len || len > SCAN_KEY_LIMIT || path[0] == '/' || path[len - 1] == '/') return 0;
    size_t start = 0;
    for (size_t i = 0; i <= len; ++i) {
        if (i == len || path[i] == '/') {
            size_t clen = i - start;
            if (!clen || (clen == 1 && path[start] == '.') ||
                (clen == 2 && path[start] == '.' && path[start + 1] == '.')) return 0;
            start = i + 1;
        } else {
            unsigned char ch = (unsigned char)path[i];
            if (ch < 32U || ch == 127U) return 0;
        }
    }
    return valid_utf8((const unsigned char *)path, len);
}

static int valid_member_id(const char *id, size_t len) {
    if (!len || len > APP_ID_LIMIT || id[0] < 'a' || id[0] > 'z') return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return 0;
    }
    return 1;
}

static int valid_window_id(const char *value, size_t length) {
    if (length >= WINDOW_SIZE) return 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned char ch = (unsigned char)value[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_')) return 0;
    }
    return 1;
}

typedef struct {
    unsigned char value;
    uint16_t length;
    char key[SCAN_KEY_LIMIT + 1];
} map_entry;

typedef struct {
    uint16_t length;
    char text[ARG_LIMIT + 1];
} arg_entry;

typedef struct {
    unsigned char header[PREF_VAR_OFFSET];
    unsigned arg_count;
    arg_entry args[ARG_COUNT_LIMIT];
    unsigned home_count;
    map_entry home[HOME_MAP_LIMIT];
    unsigned persist_count;
    map_entry persist[PERSIST_MAP_LIMIT];
    unsigned runtime_count;
    map_entry runtime[RUNTIME_MAP_LIMIT];
    unsigned absolute_count;
    map_entry absolute[ABSOLUTE_MAP_LIMIT];
    unsigned integration_count;
    map_entry integration[INTEGRATION_MAP_LIMIT];
    unsigned allowed_profile_count;
    char allowed_profiles[ALLOWED_PROFILES_LIMIT][PROFILE_SIZE];
} pref_state;

static void sort_entries(map_entry *entries, unsigned count) {
    for (unsigned i = 1; i < count; ++i) {
        map_entry current = entries[i];
        unsigned j = i;
        while (j > 0) {
            const map_entry *prev = &entries[j - 1];
            size_t common = prev->length < current.length ? prev->length : current.length;
            int cmp = memcmp(prev->key, current.key, common);
            if (cmp == 0) cmp = (prev->length > current.length) - (prev->length < current.length);
            if (cmp <= 0) break;
            entries[j] = entries[j - 1];
            --j;
        }
        entries[j] = current;
    }
}

static void put16(unsigned char *out, unsigned n) {
    out[0] = (unsigned char)(n & 0xFFU);
    out[1] = (unsigned char)((n >> 8) & 0xFFU);
}
static void put32(unsigned char *out, uint32_t n) {
    out[0] = (unsigned char)(n & 0xFFU);
    out[1] = (unsigned char)((n >> 8) & 0xFFU);
    out[2] = (unsigned char)((n >> 16) & 0xFFU);
    out[3] = (unsigned char)((n >> 24) & 0xFFU);
}
static void put64(unsigned char *out, uint64_t n) {
    for (unsigned i = 0; i < 8U; ++i) out[i] = (unsigned char)((n >> (i * 8U)) & 0xFFU);
}

static void parse_string_map(lua_State *s, map_entry *out, unsigned *out_count,
                             unsigned limit, int is_home_access, int logical_id,
                             int reject_audio_runtime, int application) {
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (!application || count >= limit || lua_type(s, -2) != LUA_TSTRING) fail();
        size_t klen = 0;
        const char *k = lua_tolstring(s, -2, &klen);
        if (!k || (logical_id ? !valid_member_id(k, klen) : !valid_rel_path(k, klen))) fail();
        if (reject_audio_runtime &&
            ((klen == 10 && !memcmp(k, "pipewire-0", 10)) ||
             (klen == 12 && !memcmp(k, "pulse/native", 12)))) fail();
        unsigned char val = 0;
        if (is_home_access) {
            static const char *const access_names[] = { "deny", "ro", "rw" };
            val = parse_enum(s, access_names, 3);
        } else {
            if (lua_type(s, -1) != LUA_TBOOLEAN) fail();
            val = lua_toboolean(s, -1) ? 1U : 0U;
        }
        out[count].value = val;
        out[count].length = (uint16_t)klen;
        memcpy(out[count].key, k, klen);
        out[count].key[klen] = '\0';
        ++count;
        lua_pop(s, 1);
    }
    if (application) *out_count = count;
}

static void parse_display(lua_State *s, pref_state *st, int application) {
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > 3U) fail();
        if (equals(s, -2, "backend")) {
            static const char *const backends[] = { "wayland", "none" };
            st->header[OFF_DISPLAY_BACKEND] = parse_enum(s, backends, 2);
        } else if (equals(s, -2, "xwayland_compatibility")) {
            unsigned char g = parse_gate(s);
            if (!application && g == GATE_TRUE) fail();
            st->header[OFF_DISPLAY_XWAYLAND] = g;
        } else if (equals(s, -2, "window_id")) {
            if (lua_type(s, -1) != LUA_TSTRING) fail();
            size_t len = 0;
            const char *val = lua_tolstring(s, -1, &len);
            if (!valid_window_id(val, len)) fail();
            if (!application && len > 0) fail();
            memset(st->header + OFF_WINDOW_ID, 0, WINDOW_SIZE);
            if (len > 0) memcpy(st->header + OFF_WINDOW_ID, val, len);
        } else fail();
        lua_pop(s, 1);
    }
}

static void parse_graphics(lua_State *s, pref_state *st, int application) {
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > 7U) fail();
        if (equals(s, -2, "acceleration")) {
            st->header[OFF_GFX_ACCEL] = parse_gate(s);
        } else if (equals(s, -2, "renderer")) {
            static const char *const renderers[] = {
                "auto", "opengl", "vulkan", "software", "cairo"
            };
            st->header[OFF_GFX_RENDERER] = parse_enum(s, renderers, 5);
            st->header[OFF_GFX_FLAGS] |= application ? (1U << 0) : (1U << 2);
        } else if (equals(s, -2, "video_decode")) {
            st->header[OFF_GFX_VDEC] = parse_gate(s);
        } else if (equals(s, -2, "video_encode")) {
            st->header[OFF_GFX_VENC] = parse_gate(s);
        } else if (equals(s, -2, "webgl")) {
            st->header[OFF_GFX_WEBGL] = parse_gate(s);
        } else if (equals(s, -2, "webgpu")) {
            st->header[OFF_GFX_WEBGPU] = parse_gate(s);
        } else if (equals(s, -2, "gpu_fallback")) {
            static const char *const fallbacks[] = { "software", "reject" };
            st->header[OFF_GFX_FALLBACK] = parse_enum(s, fallbacks, 2);
            st->header[OFF_GFX_FLAGS] |= application ? (1U << 1) : (1U << 3);
        } else fail();
        lua_pop(s, 1);
    }
}

static void parse_storage_integration(lua_State *s, pref_state *st) {
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > 7U) fail();
        if (equals(s, -2, "theme")) st->header[OFF_STOR_INT_THEME] = parse_gate(s);
        else if (equals(s, -2, "media")) st->header[OFF_STOR_INT_MEDIA] = parse_gate(s);
        else if (equals(s, -2, "workspace")) {
            static const char *const ws[] = { "deny", "ro", "rw" };
            st->header[OFF_STOR_INT_WORKSPACE] = parse_enum(s, ws, 3);
        } else if (equals(s, -2, "native_messaging")) st->header[OFF_STOR_INT_MESSAGING] = parse_gate(s);
        else if (equals(s, -2, "database")) st->header[OFF_STOR_INT_DATABASE] = parse_gate(s);
        else if (equals(s, -2, "vendor_state")) st->header[OFF_STOR_INT_VENDOR] = parse_gate(s);
        else if (equals(s, -2, "external_shares")) st->header[OFF_STOR_INT_SHARES] = parse_gate(s);
        else fail();
        lua_pop(s, 1);
    }
}

static void parse_storage(lua_State *s, pref_state *st, int application) {
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > 13U) fail();
        if (equals(s, -2, "mode")) {
            static const char *const smodes[] = {
                "account", "persistent", "private-tmpfs", "ram", "dedicated"
            };
            st->header[OFF_STOR_MODE] = parse_enum(s, smodes, 5);
        } else if (equals(s, -2, "persist_config")) st->header[OFF_STOR_PCONFIG] = parse_gate(s);
        else if (equals(s, -2, "persist_data")) st->header[OFF_STOR_PDATA] = parse_gate(s);
        else if (equals(s, -2, "persist_cache")) st->header[OFF_STOR_PCACHE] = parse_gate(s);
        else if (equals(s, -2, "persist_state")) st->header[OFF_STOR_PSTATE] = parse_gate(s);
        else if (equals(s, -2, "share_temp")) st->header[OFF_STOR_SHARETMP] = parse_gate(s);
        else if (equals(s, -2, "document_portal")) st->header[OFF_STOR_DOCPORTAL] = parse_gate(s);
        else if (equals(s, -2, "home_mounts")) {
            parse_string_map(s, st->home, &st->home_count, HOME_MAP_LIMIT, 1, 0, 0, application);
            if (application) st->header[OFF_STOR_MAPS_PRESENT] |= (1U << 0);
        } else if (equals(s, -2, "persistent_paths")) {
            parse_string_map(s, st->persist, &st->persist_count, PERSIST_MAP_LIMIT, 0, 0, 0, application);
            if (application) st->header[OFF_STOR_MAPS_PRESENT] |= (1U << 1);
        } else if (equals(s, -2, "runtime_members")) {
            parse_string_map(s, st->runtime, &st->runtime_count, RUNTIME_MAP_LIMIT, 0, 0, 1, application);
            if (application) st->header[OFF_STOR_MAPS_PRESENT] |= (1U << 2);
        } else if (equals(s, -2, "absolute_members")) {
            parse_string_map(s, st->absolute, &st->absolute_count, ABSOLUTE_MAP_LIMIT, 0, 1, 0, application);
            if (application) st->header[OFF_STOR_MAPS_PRESENT] |= (1U << 3);
        } else if (equals(s, -2, "integration_members")) {
            parse_string_map(s, st->integration, &st->integration_count, INTEGRATION_MAP_LIMIT, 0, 1, 0, application);
            if (application) st->header[OFF_STOR_MAPS_PRESENT] |= (1U << 4);
        } else if (equals(s, -2, "integration")) {
            parse_storage_integration(s, st);
        } else fail();
        lua_pop(s, 1);
    }
}

static int valid_profile_name(const char *name, size_t len) {
    if (!len || len >= PROFILE_SIZE || !selector_alnum((unsigned char)name[0])) return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char ch = (unsigned char)name[i];
        if (!selector_alnum(ch) && ch != '_' && ch != '-') return 0;
    }
    return 1;
}

static void parse_allowed_profiles(lua_State *s, pref_state *st, int application) {
    if (!application) fail();
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > ALLOWED_PROFILES_LIMIT || lua_type(s, -2) != LUA_TNUMBER) fail();
        lua_pop(s, 1);
    }
    if (!count) fail();
    st->allowed_profile_count = 0;
    for (unsigned i = 1; i <= count; ++i) {
        lua_rawgeti(s, table, (int)i);
        if (lua_type(s, -1) != LUA_TSTRING) fail();
        size_t len = 0;
        const char *name = lua_tolstring(s, -1, &len);
        if (!valid_profile_name(name, len)) fail();
        for (unsigned j = 0; j < st->allowed_profile_count; ++j)
            if (strlen(st->allowed_profiles[j]) == len &&
                memcmp(st->allowed_profiles[j], name, len) == 0) fail();
        memset(st->allowed_profiles[st->allowed_profile_count], 0, PROFILE_SIZE);
        memcpy(st->allowed_profiles[st->allowed_profile_count], name, len);
        st->allowed_profile_count++;
        lua_pop(s, 1);
    }
    st->header[OFF_NET_ALLOWED_PRESENT] = 1U;
}

static void parse_network(lua_State *s, pref_state *st, int application) {
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > 4U) fail();
        if (equals(s, -2, "enabled")) {
            st->header[OFF_NET_ENABLED] = parse_gate(s);
        } else if (equals(s, -2, "profile")) {
            if (lua_type(s, -1) != LUA_TSTRING) fail();
            size_t len = 0;
            const char *name = lua_tolstring(s, -1, &len);
            if (!application || !valid_profile_name(name, len)) fail();
            memset(st->header + OFF_NET_PROFILE, 0, PROFILE_SIZE);
            memcpy(st->header + OFF_NET_PROFILE, name, len);
        } else if (equals(s, -2, "allowed_profiles")) {
            parse_allowed_profiles(s, st, application);
        } else if (equals(s, -2, "proxy")) {
            static const char *const proxies[] = { "profile", "forbid" };
            st->header[OFF_NET_PROXY] = parse_enum(s, proxies, 2);
        } else fail();
        lua_pop(s, 1);
    }
}

static void parse_resources(lua_State *s, pref_state *st, int application) {
    static const char *const names[RESOURCE_COUNT] = {
        "camera", "usb", "usb_hotplug", "hidraw", "game_devices",
        "gpu_devices", "screen_capture", "printing", "removable_media",
        "ssh_agent", "gpg_agent", "devops", "container_api"
    };
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > RESOURCE_COUNT) fail();
        unsigned i;
        for (i = 0; i < RESOURCE_COUNT; ++i)
            if (equals(s, -2, names[i])) break;
        if (i == RESOURCE_COUNT) fail();
        unsigned char gate = parse_gate(s);
        st->header[OFF_RESOURCES + i] = gate;
        if (application && gate == GATE_FALSE && (i <= 4U || i == 8U))
            st->header[OFF_OVERLAY_FLAGS] |= (1U << 1);
        lua_pop(s, 1);
    }
}

static void parse_portal_services(lua_State *s, pref_state *st, int application) {
    static const char *const names[PORTAL_SERVICE_COUNT + PORTAL_SERVICE_EXT_COUNT] = {
        "org.freedesktop.portal.FileChooser",
        "org.freedesktop.portal.Documents",
        "org.freedesktop.portal.OpenURI",
        "org.freedesktop.portal.ScreenCast",
        "org.freedesktop.portal.Screenshot",
        "org.freedesktop.portal.Print",
        "org.freedesktop.portal.Notification",
        "org.freedesktop.portal.Camera",
        "org.freedesktop.portal.Settings"
    };
    const unsigned total = PORTAL_SERVICE_COUNT + PORTAL_SERVICE_EXT_COUNT;
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > total) fail();
        unsigned i;
        for (i = 0; i < total; ++i)
            if (equals(s, -2, names[i])) break;
        if (i == total) fail();
        unsigned char gate = parse_gate(s);
        if (i < PORTAL_SERVICE_COUNT)
            st->header[OFF_PORTAL_SERVICES + i] = gate;
        else
            st->header[OFF_PORTAL_SERVICES_EXT + (i - PORTAL_SERVICE_COUNT)] = gate;
        if (application) st->header[OFF_OVERLAY_FLAGS] |= (1U << 0);
        lua_pop(s, 1);
    }
}

static void parse_dbus_services(lua_State *s, pref_state *st, int application) {
    static const char *const fixed_names[5] = {
        "org.freedesktop.Notifications",
        "org.freedesktop.secrets",
        "org.kde.StatusNotifierWatcher",
        "org.freedesktop.UPower",
        "org.freedesktop.login1"
    };
    static const char *const mpris_names[6] = {
        "org.mpris.MediaPlayer2",
        "org.mpris.MediaPlayer2.vivaldi",
        "org.mpris.MediaPlayer2.spotify",
        "org.mpris.MediaPlayer2.chromium",
        "org.mpris.MediaPlayer2.microsoft-edge",
        "org.mpris.MediaPlayer2.mpv"
    };
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    int mpris_seen = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > 6U) fail();
        unsigned i;
        for (i = 0; i < 5U; ++i)
            if (equals(s, -2, fixed_names[i])) break;
        if (i < 5U) {
            st->header[OFF_DBUS + 1U + i] = parse_gate(s);
        } else {
            unsigned m;
            for (m = 0; m < 6U; ++m)
                if (equals(s, -2, mpris_names[m])) break;
            if (m == 6U || mpris_seen) fail();
            mpris_seen = 1;
            st->header[OFF_DBUS + 6U] = parse_gate(s);
            st->header[OFF_DBUS_MPRIS_APP] = (unsigned char)m;
        }
        if (application) st->header[OFF_OVERLAY_FLAGS] |= (1U << 0);
        lua_pop(s, 1);
    }
}

static void parse_dbus(lua_State *s, pref_state *st, int application) {
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > 3U) fail();
        if (equals(s, -2, "portals")) {
            st->header[OFF_DBUS] = parse_gate(s);
            if (application) st->header[OFF_OVERLAY_FLAGS] |= (1U << 0);
        } else if (equals(s, -2, "portal_services")) {
            parse_portal_services(s, st, application);
        } else if (equals(s, -2, "services")) {
            parse_dbus_services(s, st, application);
        } else fail();
        lua_pop(s, 1);
    }
}

static void parse_diagnostics(lua_State *s, pref_state *st) {
    static const char *const profiles[] = {
        "none", "graphics", "gtk", "qt", "electron", "xwayland", "full"
    };
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > 7U) fail();
        if (equals(s, -2, "enabled")) {
            if (lua_type(s, -1) != LUA_TBOOLEAN) fail();
            st->header[OFF_DIAG_ENABLED] = lua_toboolean(s, -1) ? GATE_TRUE : GATE_FALSE;
        } else if (equals(s, -2, "profile")) {
            st->header[OFF_DIAG_PROFILE] = parse_enum(s, profiles, 7);
        } else if (equals(s, -2, "record_environment")) {
            if (lua_type(s, -1) != LUA_TBOOLEAN) fail();
            st->header[OFF_DIAG_REC_ENV] = lua_toboolean(s, -1) ? GATE_TRUE : GATE_FALSE;
        } else if (equals(s, -2, "record_gpu")) {
            if (lua_type(s, -1) != LUA_TBOOLEAN) fail();
            st->header[OFF_DIAG_REC_GPU] = lua_toboolean(s, -1) ? GATE_TRUE : GATE_FALSE;
        } else if (equals(s, -2, "record_lifecycle")) {
            if (lua_type(s, -1) != LUA_TBOOLEAN) fail();
            st->header[OFF_DIAG_REC_LIFE] = lua_toboolean(s, -1) ? GATE_TRUE : GATE_FALSE;
        } else if (equals(s, -2, "max_bytes")) {
            put32(st->header + OFF_DIAG_MAX_BYTES, (uint32_t)bounded_u64(s, 65536U, 8388608U));
        } else if (equals(s, -2, "retention_count")) {
            st->header[OFF_DIAG_RETENTION] = (unsigned char)bounded_integer(s, 1, 10);
        } else fail();
        lua_pop(s, 1);
    }
}

static void parse_transient_arguments(lua_State *s, pref_state *st, int application) {
    require_table(s);
    int table = lua_gettop(s);
    uint64_t seen = 0;
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (!application || lua_type(s, -2) != LUA_TNUMBER || lua_type(s, -1) != LUA_TSTRING) fail();
        lua_Number n = lua_tonumber(s, -2);
        if (!(n >= 1 && n <= ARG_COUNT_LIMIT)) fail();
        unsigned index = (unsigned)n;
        if ((lua_Number)index != n || (seen & (UINT64_C(1) << (index - 1U)))) fail();
        seen |= UINT64_C(1) << (index - 1U);
        ++count;
        lua_pop(s, 1);
    }
    uint64_t expected = (count == 0U) ? UINT64_C(0)
        : ((count == 64U) ? ~UINT64_C(0) : ((UINT64_C(1) << count) - UINT64_C(1)));
    if (seen != expected) fail();
    if (!application) return;
    st->arg_count = count;
    st->header[OFF_TR_FLAGS] |= (1U << 3);
    for (unsigned i = 1; i <= count; ++i) {
        lua_rawgeti(s, table, (int)i);
        size_t length = 0;
        const char *value = lua_tolstring(s, -1, &length);
        if (!length || length > ARG_LIMIT || (length == 2 && !memcmp(value, "--", 2))) fail();
        for (size_t j = 0; j < length; ++j)
            if ((unsigned char)value[j] < 32U || (unsigned char)value[j] == 127U) fail();
        if (!valid_utf8((const unsigned char *)value, length)) fail();
        st->args[i - 1U].length = (uint16_t)length;
        memcpy(st->args[i - 1U].text, value, length);
        st->args[i - 1U].text[length] = '\0';
        lua_pop(s, 1);
    }
}

static void parse_transient(lua_State *s, pref_state *st, int application) {
    require_table(s);
    int table = lua_gettop(s);
    unsigned count = 0;
    lua_pushnil(s);
    while (lua_next(s, table)) {
        if (++count > 8U) fail();
        if (equals(s, -2, "arguments")) {
            parse_transient_arguments(s, st, application);
        } else if (equals(s, -2, "cpu_weight")) {
            if (equals(s, -1, "default")) put16(st->header + OFF_TR_CPU_WEIGHT, 0);
            else put16(st->header + OFF_TR_CPU_WEIGHT, bounded_integer(s, 1, 10000));
            st->header[OFF_TR_FLAGS] |= (1U << 4);
        } else if (equals(s, -2, "io_weight")) {
            if (equals(s, -1, "default")) put16(st->header + OFF_TR_IO_WEIGHT, 0);
            else put16(st->header + OFF_TR_IO_WEIGHT, bounded_integer(s, 1, 10000));
            st->header[OFF_TR_FLAGS] |= (1U << 5);
        } else if (equals(s, -2, "nice")) {
            if (equals(s, -1, "default")) put16(st->header + OFF_TR_NICE, 0);
            else put16(st->header + OFF_TR_NICE, bounded_integer(s, 0, 19) + 1U);
            st->header[OFF_TR_FLAGS] |= (1U << 6);
        } else if (equals(s, -2, "memory_max_bytes")) {
            uint64_t val = bounded_u64(s, 0, MEM_MAX_BYTES);
            if (val != 0 && val < MEM_MIN_BYTES) fail();
            put64(st->header + OFF_TR_MEM_MAX, val);
            st->header[OFF_TR_FLAGS] |= (1U << 1);
        } else if (equals(s, -2, "tasks_max")) {
            uint64_t val = bounded_u64(s, 0, 65535U);
            put32(st->header + OFF_TR_TASKS_MAX, (uint32_t)val);
            st->header[OFF_TR_FLAGS] |= (1U << 2);
        } else if (equals(s, -2, "timeout_start_sec")) {
            put16(st->header + OFF_TR_TIMEOUT_START, bounded_integer(s, 1, 120));
        } else if (equals(s, -2, "timeout_stop_sec")) {
            put16(st->header + OFF_TR_TIMEOUT_STOP, bounded_integer(s, 1, 20));
        } else fail();
        lua_pop(s, 1);
    }
}

static void parse_group_table(lua_State *state, int table_idx, pref_state *st,
                              int application, int allow_schema) {
    static const char *const modes[] = {
        "auto", "launch", "intel", "nvidia", "pure-privacy", "temporary"
    };
    static const char *const actions[] = {
        "Launch", "IntelAccelerated", "NvidiaAccelerated", "PurePrivacy", "TemporaryProfile"
    };
    unsigned count = 0;
    lua_pushnil(state);
    while (lua_next(state, table_idx)) {
        if (++count > (allow_schema ? 11U : 10U)) fail();
        if (allow_schema && equals(state, -2, "schema")) {
            /* Already validated by caller. */
        } else if (equals(state, -2, "mode")) {
            unsigned i;
            for (i = 0; i < sizeof modes / sizeof modes[0]; ++i)
                if (equals(state, -1, modes[i])) break;
            if (i == sizeof modes / sizeof modes[0]) fail();
            st->header[OFF_MODE] = (unsigned char)i;
            st->header[OFF_MODE_SET] = application ? 2U : 1U;
        } else if (equals(state, -2, "actions")) {
            require_table(state);
            int table = lua_gettop(state);
            unsigned acount = 0;
            lua_pushnil(state);
            while (lua_next(state, table)) {
                if (++acount > 6U) fail();
                if (equals(state, -2, "Normal")) {
                    st->header[OFF_ACTION_NORMAL] = parse_gate(state);
                } else {
                    unsigned i;
                    for (i = 0; i < 5U; ++i)
                        if (equals(state, -2, actions[i])) break;
                    if (i == 5U) fail();
                    st->header[OFF_ACTIONS + i] = parse_gate(state);
                }
                lua_pop(state, 1);
            }
        } else if (equals(state, -2, "display")) {
            parse_display(state, st, application);
        } else if (equals(state, -2, "graphics")) {
            parse_graphics(state, st, application);
        } else if (equals(state, -2, "storage")) {
            parse_storage(state, st, application);
        } else if (equals(state, -2, "network")) {
            parse_network(state, st, application);
        } else if (equals(state, -2, "resources")) {
            parse_resources(state, st, application);
        } else if (equals(state, -2, "dbus")) {
            parse_dbus(state, st, application);
        } else if (equals(state, -2, "diagnostics")) {
            parse_diagnostics(state, st);
        } else if (equals(state, -2, "transient")) {
            parse_transient(state, st, application);
        } else fail();
        lua_pop(state, 1);
    }
}

static void raw_field(lua_State *state, int index, const char *key) {
    int table = index < 0 ? lua_gettop(state) + index + 1 : index;
    lua_pushlstring(state, key, strlen(key));
    lua_rawget(state, table);
}

static void defaults_file(lua_State *state, const char *source, size_t size,
                          pref_state *st, const char *scope_name) {
    static const char *const scopes[4] = { "common", "named", "generic", "service" };
    evaluate_table(state, source, size, 1);
    raw_field(state, 1, "schema");
    if (bounded_integer(state, 2, 2) != 2U) fail();
    lua_pop(state, 1);

    unsigned count = 0;
    lua_pushnil(state);
    while (lua_next(state, 1)) {
        if (++count > 5U) fail();
        if (equals(state, -2, "schema")) {
            /* Validated above. */
        } else {
            unsigned i;
            for (i = 0; i < 4U; ++i)
                if (equals(state, -2, scopes[i])) break;
            if (i == 4U) fail();
            require_table(state);
            /* Validate every scope table even when another scope is selected so
             * malformed sibling defaults fail closed. */
            if (!equals(state, -2, "common") && !equals(state, -2, scope_name)) {
                static pref_state scratch;
                memset(&scratch, 0, sizeof scratch);
                parse_group_table(state, lua_gettop(state), &scratch, 0, 0);
            }
        }
        lua_pop(state, 1);
    }

    raw_field(state, 1, "common");
    if (!lua_isnil(state, -1)) {
        require_table(state);
        parse_group_table(state, lua_gettop(state), st, 0, 0);
    }
    lua_pop(state, 1);

    raw_field(state, 1, scope_name);
    if (!lua_isnil(state, -1)) {
        require_table(state);
        parse_group_table(state, lua_gettop(state), st, 0, 0);
    }
    lua_pop(state, 1);
}

static void overlay_file(lua_State *state, const char *source, size_t size,
                         pref_state *st) {
    evaluate_table(state, source, size, 1);
    raw_field(state, 1, "schema");
    if (bounded_integer(state, 2, 2) != 2U) fail();
    lua_pop(state, 1);
    parse_group_table(state, 1, st, 1, 1);
}

static void serialize_map(unsigned char *result, size_t *cursor,
                          map_entry *entries, unsigned count) {
    sort_entries(entries, count);
    if (*cursor + 2U > PREF_FRAME_SIZE) fail();
    put16(result + *cursor, count);
    *cursor += 2U;
    for (unsigned i = 0; i < count; ++i) {
        size_t need = 3U + entries[i].length;
        if (*cursor + need > PREF_FRAME_SIZE) fail();
        result[(*cursor)++] = entries[i].value;
        put16(result + *cursor, entries[i].length);
        *cursor += 2U;
        memcpy(result + *cursor, entries[i].key, entries[i].length);
        *cursor += entries[i].length;
    }
}

static void serialize_preferences(pref_state *st, unsigned char result[PREF_FRAME_SIZE]) {
    st->header[OFF_MAGIC + 0] = 'M';
    st->header[OFF_MAGIC + 1] = 'A';
    st->header[OFF_MAGIC + 2] = 'P';
    st->header[OFF_MAGIC + 3] = PREF_ABI_VERSION;
    size_t cursor = PREF_VAR_OFFSET;
    if (cursor + 1U > PREF_FRAME_SIZE) fail();
    result[cursor++] = (unsigned char)st->arg_count;
    for (unsigned i = 0; i < st->arg_count; ++i) {
        size_t need = 2U + st->args[i].length;
        if (cursor + need > PREF_FRAME_SIZE) fail();
        put16(result + cursor, st->args[i].length);
        cursor += 2U;
        memcpy(result + cursor, st->args[i].text, st->args[i].length);
        cursor += st->args[i].length;
    }
    serialize_map(result, &cursor, st->home, st->home_count);
    serialize_map(result, &cursor, st->persist, st->persist_count);
    serialize_map(result, &cursor, st->runtime, st->runtime_count);
    serialize_map(result, &cursor, st->absolute, st->absolute_count);
    serialize_map(result, &cursor, st->integration, st->integration_count);
    if (cursor + 1U > PREF_FRAME_SIZE) fail();
    result[cursor++] = (unsigned char)st->allowed_profile_count;
    for (unsigned i = 0; i < st->allowed_profile_count; ++i) {
        size_t len = strlen(st->allowed_profiles[i]);
        if (!len || len >= PROFILE_SIZE || cursor + 1U + len > PREF_FRAME_SIZE) fail();
        result[cursor++] = (unsigned char)len;
        memcpy(result + cursor, st->allowed_profiles[i], len);
        cursor += len;
    }
    put32(st->header + OFF_USED_BYTES, (uint32_t)cursor);
    memcpy(result, st->header, PREF_VAR_OFFSET);
}

static int ascii_letter(unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}
static int ascii_digit(unsigned char ch) { return ch >= '0' && ch <= '9'; }
static int valid_app(const char *id, size_t size) {
    if (!size || size > APP_ID_LIMIT || id[0] < 'a' || id[0] > 'z') return 0;
    for (size_t i = 0; i < size; ++i)
        if (!((id[i] >= 'a' && id[i] <= 'z') || ascii_digit((unsigned char)id[i]) || id[i] == '-')) return 0;
    return 1;
}
/* This closed vendor alias map cannot confer a dynamic WPE identity. */
static int reserved_webapp_desktop(const char *id, size_t size) {
    static const char prefix[] = "local.webapp.";
    if (size < sizeof prefix - 1U) return 0;
    for (size_t i = 0; i < sizeof prefix - 1U; ++i) {
        unsigned char c = (unsigned char)id[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        if (c != (unsigned char)prefix[i]) return 0;
    }
    return 1;
}
static int valid_desktop(const char *id, size_t size) {
    if (reserved_webapp_desktop(id, size)) return 0;
    if (size < 9 || size > DESKTOP_ID_LIMIT ||
        !(ascii_letter((unsigned char)id[0]) || ascii_digit((unsigned char)id[0]) || id[0] == '_') ||
        memcmp(id + size - 8, ".desktop", 8)) return 0;
    for (size_t i = 0; i < size; ++i)
        if (!(ascii_letter((unsigned char)id[i]) || ascii_digit((unsigned char)id[i]) ||
              id[i] == '.' || id[i] == '_' || id[i] == '-')) return 0;
    return 1;
}

static int admitted_map(lua_State *state, const char *source, size_t size) {
    evaluate_table(state, source, size, 1);
    raw_field(state, 1, "schema");
    if (bounded_integer(state, 2, 2) != 2U) fail();
    lua_pop(state, 1);

    int entries_seen = 0;
    unsigned top_count = 0;
    lua_pushnil(state);
    while (lua_next(state, 1)) {
        if (++top_count > 2U) fail();
        if (equals(state, -2, "schema")) {
            /* Validated above. */
        } else if (equals(state, -2, "desktop_entries")) {
            require_table(state);
            entries_seen = 1;
        } else fail();
        lua_pop(state, 1);
    }
    if (!entries_seen) fail();

    raw_field(state, 1, "desktop_entries");
    int table = lua_gettop(state);
    unsigned count = 0;
    lua_pushnil(state);
    while (lua_next(state, table)) {
        if (++count > DESKTOP_MAP_LIMIT || lua_type(state, -2) != LUA_TSTRING ||
            lua_type(state, -1) != LUA_TSTRING) fail();
        size_t desktop_size, app_size;
        const char *desktop = lua_tolstring(state, -2, &desktop_size);
        const char *app = lua_tolstring(state, -1, &app_size);
        if (!valid_desktop(desktop, desktop_size) || !valid_app(app, app_size)) fail();
        lua_pop(state, 1);
    }
    if (!count) fail();
    return table;
}
static void finish_map(lua_State *state) {
    lua_pop(state, 1);
}
static void lookup(lua_State *state, const char *source, size_t size,
                   const char *desktop, size_t desktop_size,
                   unsigned char result[MAP_OUTPUT_SIZE], int allow_missing) {
    if (!valid_desktop(desktop, desktop_size)) fail();
    int table = admitted_map(state, source, size);
    lua_pushlstring(state, desktop, desktop_size);
    lua_rawget(state, table);
    if (allow_missing && lua_isnil(state, -1)) {
        lua_pop(state, 1);
        finish_map(state);
        return;
    }
    if (lua_type(state, -1) != LUA_TSTRING) fail();
    size_t app_size;
    const char *app = lua_tolstring(state, -1, &app_size);
    if (!valid_app(app, app_size)) fail();
    memcpy(result, app, app_size);
    lua_pop(state, 1);
    finish_map(state);
}
static void reverse_lookup(lua_State *state, const char *source, size_t size,
                           const char *app, size_t app_size,
                           unsigned char result[MAP_OUTPUT_SIZE]) {
    if (!valid_app(app, app_size)) fail();
    int table = admitted_map(state, source, size);
    lua_pushnil(state);
    while (lua_next(state, table)) {
        size_t desktop_size, id_size;
        const char *desktop = lua_tolstring(state, -2, &desktop_size);
        const char *id = lua_tolstring(state, -1, &id_size);
        if (id_size == app_size && !memcmp(id, app, app_size) &&
            (!result[0] || strcmp(desktop, (const char *)result) < 0)) {
            memset(result, 0, MAP_OUTPUT_SIZE);
            memcpy(result, desktop, desktop_size);
        }
        lua_pop(state, 1);
    }
    if (!result[0]) fail();
    finish_map(state);
}

static void aliases(lua_State *state, const char *source, size_t size,
                    const char *app, size_t app_size, unsigned char *result) {
    if (!valid_app(app, app_size)) fail();
    int table = admitted_map(state, source, size);
    size_t cursor = 1U;
    lua_pushnil(state);
    while (lua_next(state, table)) {
        size_t desktop_size, id_size;
        const char *desktop = lua_tolstring(state, -2, &desktop_size);
        const char *id = lua_tolstring(state, -1, &id_size);
        if (id_size == app_size && !memcmp(id, app, app_size)) {
            if (result[0] >= ALIAS_COUNT_LIMIT || cursor + desktop_size + 1U > ALIAS_OUTPUT_SIZE) fail();
            ++result[0];
            memcpy(result + cursor, desktop, desktop_size);
            cursor += desktop_size + 1U;
        }
        lua_pop(state, 1);
    }
    if (!result[0]) fail();
    finish_map(state);
}

static void verify_mappings(lua_State *state, const char *source, size_t size,
                            const char *expected, size_t expected_size,
                            unsigned char result[MAP_OUTPUT_SIZE]) {
    int table = admitted_map(state, source, size);
    const char *cursor = expected, *end = expected + expected_size;
    unsigned count = 0;
    while (cursor < end) {
        const char *newline = memchr(cursor, '\n', (size_t)(end - cursor));
        if (!newline || ++count > DESKTOP_MAP_LIMIT) fail();
        const char *tab = memchr(cursor, '\t', (size_t)(newline - cursor));
        if (!tab || !valid_desktop(cursor, (size_t)(tab - cursor)) ||
            !valid_app(tab + 1, (size_t)(newline - tab - 1))) fail();
        lua_pushlstring(state, cursor, (size_t)(tab - cursor));
        lua_rawget(state, table);
        if (lua_type(state, -1) != LUA_TSTRING) fail();
        size_t app_size;
        const char *app = lua_tolstring(state, -1, &app_size);
        if (app_size != (size_t)(newline - tab - 1) ||
            memcmp(app, tab + 1, app_size)) fail();
        lua_pop(state, 1);
        cursor = newline + 1;
    }
    if (!count) fail();
    finish_map(state);
    result[0] = 1;
}

static size_t result_length(int mapping) {
    if (mapping == 0 || mapping == 8 || mapping == 9) return PREF_FRAME_SIZE;
    if (mapping == 4) return ALIAS_OUTPUT_SIZE;
    return MAP_OUTPUT_SIZE;
}

static void worker(pid_t parent, int output, int mapping,
                   const char *first, size_t first_size,
                   const char *second, size_t second_size) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent ||
        dup2(output, STDOUT_FILENO) < 0 ||
        syscall(SYS_close_range, 3U, UINT_MAX, 0U) ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) ||
        !limit_resource(RLIMIT_CORE, 0) ||
        !limit_resource(RLIMIT_AS, MEMORY_LIMIT) ||
        !limit_resource(RLIMIT_CPU, 5)) worker_failure();
    (void)close(STDIN_FILENO);
    (void)close(STDERR_FILENO);
    struct sigaction action = {0};
    sigset_t mask;
    action.sa_handler = SIG_DFL;
    if (sigemptyset(&action.sa_mask) || sigaction(SIGALRM, &action, NULL) ||
        sigemptyset(&mask) || sigaddset(&mask, SIGALRM) ||
        sigprocmask(SIG_UNBLOCK, &mask, NULL)) worker_failure();
    alarm(7);
    lua_State *state = luaL_newstate();
    if (!state) worker_failure();
    lua_atpanic(state, panic_exit);
    if (!lua_checkstack(state, 16)) worker_failure();
    if (!luaJIT_setmode(state, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF) ||
        !prepare_error_path(state) || !restrict_syscalls()) worker_failure();
    static unsigned char result[PREF_FRAME_SIZE];
    static pref_state prefs;
    size_t length = result_length(mapping);
    memset(result, 0, length);
    if (mapping == 1 || mapping == 7) lookup(state, first, first_size, second, second_size, result, mapping == 7);
    else if (mapping == 2) reverse_lookup(state, first, first_size, second, second_size, result);
    else if (mapping == 3) verify_mappings(state, first, first_size, second, second_size, result);
    else if (mapping == 4) aliases(state, first, first_size, second, second_size, result);
    else if (mapping == 0 || mapping == 8 || mapping == 9) {
        const char *scope = (mapping == 8) ? "generic" : (mapping == 9) ? "service" : "named";
        memset(&prefs, 0, sizeof prefs);
        defaults_file(state, first, first_size, &prefs, scope);
        overlay_file(state, second, second_size, &prefs);
        serialize_preferences(&prefs, result);
    } else {
        fail();
    }
    size_t written = 0;
    while (written < length) {
        ssize_t n = write(STDOUT_FILENO, result + written, length - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) worker_failure();
        written += (size_t)n;
    }
    _exit(0);
}

static int64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int wait_ready(int fd, int64_t deadline) {
    struct pollfd descriptor = { .fd = fd, .events = POLLIN };
    for (;;) {
        int64_t now = monotonic_ms();
        if (now < 0 || now >= deadline) return 0;
        int64_t remaining = deadline - now;
        int ready = poll(&descriptor, 1, remaining > INT_MAX ? INT_MAX : (int)remaining);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || descriptor.revents & (POLLERR | POLLNVAL)) return 0;
        return (descriptor.revents & (POLLIN | POLLHUP)) != 0;
    }
}

static int reap_child(pid_t child, int *status) {
    pid_t waited;
    do { waited = waitpid(child, status, WNOHANG); }
    while (waited < 0 && errno == EINTR);
    return waited == child;
}

int managed_preferences_evaluate(int mapping, const char *first, size_t first_size,
                                 const char *second, size_t second_size,
                                 unsigned char *result, size_t result_size) {
    int descriptors[2], status = 0;
    struct sigaction child_action;
    int64_t started = monotonic_ms();
    if (started < 0 || !first || !second || !result || !first_size || !second_size ||
        first_size > INPUT_LIMIT || second_size > INPUT_LIMIT ||
        (mapping < 0 || mapping > 9 || mapping == 5 || mapping == 6) ||
        result_size != result_length(mapping) ||
        sigaction(SIGCHLD, NULL, &child_action) ||
        child_action.sa_handler != SIG_DFL ||
        (child_action.sa_flags & SA_NOCLDWAIT) ||
        pipe2(descriptors, O_CLOEXEC)) return -1;
    int64_t deadline = started + PARENT_TIMEOUT_MS;
    pid_t parent = getpid(), child = fork();
    if (child == 0) {
        close(descriptors[0]);
        worker(parent, descriptors[1], mapping, first, first_size, second, second_size);
        worker_failure();
    }
    close(descriptors[1]);
    if (child < 0) { close(descriptors[0]); return -1; }
    int pidfd = (int)syscall(SYS_pidfd_open, child, 0U);
    if (pidfd < 0) {
        close(descriptors[0]);
        pid_t waited;
        do { waited = waitpid(child, &status, WNOHANG); }
        while (waited < 0 && errno == EINTR);
        if (waited == 0) {
            (void)kill(child, SIGKILL);
            do { waited = waitpid(child, &status, 0); }
            while (waited < 0 && errno == EINTR);
        }
        return -1;
    }
    unsigned char frame[PREF_FRAME_SIZE + 1U];
    size_t used = 0;
    int eof = 0;
    while (used < result_size + 1U && wait_ready(descriptors[0], deadline)) {
        ssize_t n = read(descriptors[0], frame + used, result_size + 1U - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (n == 0) { eof = 1; break; }
        used += (size_t)n;
    }
    close(descriptors[0]);
    int reaped = wait_ready(pidfd, deadline) && reap_child(child, &status);
    if (!reaped) {
        (void)syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0U);
        int64_t now = monotonic_ms();
        if (now >= 0) {
            int64_t reap_deadline = now + REAP_TIMEOUT_MS;
            while (!reaped && wait_ready(pidfd, reap_deadline)) {
                reaped = reap_child(child, &status);
            }
            if (!reaped) (void)reap_child(child, &status);
        }
    }
    close(pidfd);
    if (!reaped || !WIFEXITED(status) || !eof) return -1;
    if (WEXITSTATUS(status) == 1 && used == 0) return 1;
    if (WEXITSTATUS(status) != 0 || used != result_size) return -1;
    memcpy(result, frame, result_size);
    return 0;
}

int managed_preferences_directory(const char *path, uint32_t owner, int publication) {
    if (!path || path[0] != '/' ||
        (publication != 0 && publication != 1) ||
        (owner == (uint32_t)getuid() &&
         !(publication && owner == 0 && geteuid() == 0))) return -1;
    int fd = open("/", (path[1] ? O_PATH : O_RDONLY) | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat s;
    const char *cursor = path + 1;
    for (;;) {
        if (fstat(fd, &s) || !S_ISDIR(s.st_mode) || s.st_uid != (uid_t)owner ||
            (s.st_mode & 0022)) break;
        if (!*cursor) { close(fd); return 0; }
        const char *slash = strchr(cursor, '/');
        size_t length = slash ? (size_t)(slash - cursor) : strlen(cursor);
        if (!length || length > NAME_MAX ||
            (length == 1 && cursor[0] == '.') ||
            (length == 2 && cursor[0] == '.' && cursor[1] == '.')) break;
        char leaf[NAME_MAX + 1];
        memcpy(leaf, cursor, length);
        leaf[length] = '\0';
        int next = openat(fd, leaf, ((slash && slash[1]) ? O_PATH : O_RDONLY) | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) break;
        close(fd);
        fd = next;
        cursor += length + (slash != NULL);
    }
    close(fd);
    return -1;
}

/* User-side WPE registry and separately trusted administrator text use this
 * literal decoder. Keep the existing managed preferences worker contract
 * unchanged. No standard library, environment callbacks or arbitrary Lua
 * enters this state. All potentially allocating Lua operations run inside
 * lua_cpcall. The caller must enforce the field/scope and file ownership. */
#define WEB_LITERAL_LIMIT (64U * 1024U)
#define WEB_LITERAL_MEMORY (8U * 1024U * 1024U)
#define WEB_LITERAL_STRING 4096U

typedef struct {
    const char *source;
    size_t source_size, allocated, used, capacity;
    unsigned char *output;
    int64_t deadline;
} web_literal;

/* Retain the actual requested allocation capacity even if Lua shrinks it.
 * Lua's allocator contract forbids shrink failures; retaining capacity also
 * prevents shrink/regrow cycles from bypassing the memory ceiling. The
 * header preserves malloc alignment and counts against the ceiling. */
union web_literal_block { size_t capacity; max_align_t alignment; };
static void *web_literal_alloc(void *ud, void *ptr, size_t old, size_t size) {
    web_literal *w = ud;
    union web_literal_block *block = ptr ? (union web_literal_block *)ptr - 1 : NULL;
    size_t capacity = block ? block->capacity : 0;
    (void)old; /* actual retained capacity, not Lua's logical size, is charged */
    if (!size) {
        if (block) {
            w->allocated -= sizeof *block + capacity;
            free(block);
        }
        return NULL;
    }
    if (block && size <= capacity) return ptr;
    if (size > SIZE_MAX - sizeof(union web_literal_block)) return NULL;
    size_t overhead = block ? 0 : sizeof *block;
    if (overhead > WEB_LITERAL_MEMORY - w->allocated ||
        size - capacity > WEB_LITERAL_MEMORY - w->allocated - overhead)
        return NULL;
    union web_literal_block *next = realloc(block, sizeof *next + size);
    if (!next) return NULL;
    next->capacity = size;
    w->allocated += overhead + size - capacity;
    return next + 1;
}

static void web_literal_hook(lua_State *s, lua_Debug *debug) {
    (void)debug;
    luaL_error(s, "literal operation limit");
}

static void web_literal_put(lua_State *s, web_literal *w, const void *buf, size_t size) {
    if (size > w->capacity - w->used) luaL_error(s, "literal output limit");
    memcpy(w->output + w->used, buf, size);
    w->used += size;
}

static void web_literal_byte(lua_State *s, web_literal *w, unsigned char byte) {
    web_literal_put(s, w, &byte, 1);
}

static void web_literal_u32(lua_State *s, web_literal *w, uint32_t n) {
    unsigned char bytes[4] = { (unsigned char)(n >> 24), (unsigned char)(n >> 16),
                              (unsigned char)(n >> 8), (unsigned char)n };
    web_literal_put(s, w, bytes, sizeof bytes);
}

static void web_literal_text(lua_State *s, web_literal *w, int index, size_t max) {
    size_t len;
    const char *value = lua_tolstring(s, index, &len);
    if (!value || len > max || memchr(value, '\0', len) ||
        !valid_utf8((const unsigned char *)value, len)) luaL_error(s, "invalid literal string");
    web_literal_u32(s, w, (uint32_t)len);
    web_literal_put(s, w, value, len);
}

static void web_literal_value(lua_State *s, web_literal *w, int index, unsigned depth) {
    if (depth > SCAN_DEPTH_LIMIT || monotonic_ms() >= w->deadline)
        luaL_error(s, "literal depth or deadline");
    if (!lua_checkstack(s, 4)) luaL_error(s, "literal stack");
    if (index < 0) index = lua_gettop(s) + 1 + index;
    switch (lua_type(s, index)) {
    case LUA_TSTRING:
        web_literal_byte(s, w, 1);
        web_literal_text(s, w, index, WEB_LITERAL_STRING);
        return;
    case LUA_TBOOLEAN:
        web_literal_byte(s, w, 2);
        web_literal_byte(s, w, (unsigned char)(lua_toboolean(s, index) != 0));
        return;
    case LUA_TNUMBER: {
        lua_Number n = lua_tonumber(s, index);
        if (!(n >= 0 && n <= 9007199254740991.0))
            luaL_error(s, "invalid literal number");
        uint64_t value = (uint64_t)n;
        if ((lua_Number)value != n) luaL_error(s, "nonintegral literal");
        web_literal_byte(s, w, 3);
        web_literal_u32(s, w, (uint32_t)(value >> 32));
        web_literal_u32(s, w, (uint32_t)value);
        return;
    }
    case LUA_TTABLE: {
        if (lua_getmetatable(s, index)) luaL_error(s, "literal metatable");
        int kind = 0;
        uint32_t count = 0;
        size_t array_len = lua_objlen(s, index);
        lua_pushnil(s);
        while (lua_next(s, index)) {
            int key_type = lua_type(s, -2);
            int next_kind = key_type == LUA_TSTRING ? 4 : key_type == LUA_TNUMBER ? 5 : 0;
            if (!next_kind || (kind && kind != next_kind) || ++count > SCAN_ENTRY_LIMIT)
                luaL_error(s, "invalid literal table");
            if (next_kind == 5) {
                lua_Number n = lua_tonumber(s, -2);
                if (!(n >= 1 && n <= (lua_Number)array_len) || (lua_Number)(unsigned)n != n)
                    luaL_error(s, "invalid literal sequence");
            }
            kind = next_kind;
            lua_pop(s, 1);
        }
        if (!kind) kind = 4;
        web_literal_byte(s, w, (unsigned char)kind);
        web_literal_u32(s, w, count);
        if (kind == 5) {
            if (array_len != count) luaL_error(s, "sparse literal sequence");
            for (uint32_t i = 1; i <= count; ++i) {
                lua_rawgeti(s, index, (int)i);
                web_literal_value(s, w, -1, depth + 1);
                lua_pop(s, 1);
            }
        } else {
            lua_pushnil(s);
            while (lua_next(s, index)) {
                web_literal_text(s, w, -2, SCAN_KEY_LIMIT);
                web_literal_value(s, w, -1, depth + 1);
                lua_pop(s, 1);
            }
        }
        return;
    }
    default:
        luaL_error(s, "nonliteral value");
    }
}

static int web_literal_decode(lua_State *s) {
    web_literal *w = lua_touserdata(s, 1);
    lua_settop(s, 0);
    if (!w || !lua_checkstack(s, 64) || luaL_loadbufferx(s, w->source, w->source_size, "=webapp-literal", "t"))
        return luaL_error(s, "invalid declarative configuration");
    lua_newtable(s);
    if (!lua_setfenv(s, -2)) return luaL_error(s, "literal environment");
    lua_sethook(s, web_literal_hook, LUA_MASKCOUNT, INSTRUCTION_LIMIT);
    if (lua_pcall(s, 0, LUA_MULTRET, 0) || lua_gettop(s) != 1 || lua_type(s, 1) != LUA_TTABLE)
        return luaL_error(s, "invalid configuration table");
    lua_sethook(s, NULL, 0, 0);
    web_literal_value(s, w, 1, 0);
    return 0;
}

int managed_webapp_literal(const char *source, size_t size, unsigned char *output,
                           size_t capacity, size_t *used) {
    int64_t started = monotonic_ms();
    if (started < 0 || !output || !used || !capacity || capacity > WEB_LITERAL_LIMIT ||
        !scan_declarative_limit(source, size, SCAN_ENTRY_LIMIT, WEB_LITERAL_STRING)) return -1;
    web_literal w = { .source = source, .source_size = size, .capacity = capacity,
                      .output = output, .deadline = started + 1000 };
    lua_State *s = lua_newstate(web_literal_alloc, &w);
    if (!s) return -1;
    lua_atpanic(s, panic_exit);
    if (!luaJIT_setmode(s, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF)) {
        lua_close(s);
        return -1;
    }
    int rc = lua_cpcall(s, web_literal_decode, &w);
    lua_close(s);
    if (rc || monotonic_ms() < 0 || monotonic_ms() >= w.deadline || !w.used) return -1;
    *used = w.used;
    return 0;
}
