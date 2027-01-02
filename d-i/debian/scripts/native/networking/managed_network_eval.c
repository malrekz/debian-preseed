/* Bounded data-only LuaJIT evaluator for the administrator-owned managed
 * network policy.  The evaluator is intentionally independent of the target
 * filesystem and process environment.  Callers provide one already
 * authenticated source snapshot and receive either a closed canonical JSON
 * value or a rejection status.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <lua.h>
#include <lauxlib.h>
#include <luajit.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define INPUT_LIMIT (64U * 1024U)
#define INSTRUCTION_LIMIT 200000U
#define TABLE_LIMIT 256U
#define STRING_LIMIT 4096U
#define DEPTH_LIMIT 20U
#define KEY_ARENA_LIMIT 4096U
#define ALLOCATION_LIMIT (8U * 1024U * 1024U)
#define EVALUATION_DEADLINE_MS 250U

typedef struct { size_t start, length; } source_key;
typedef struct { const char *key; size_t length; } json_key;

typedef struct {
    size_t used, limit;
    uint64_t deadline, instructions;
    const char *source;
    size_t size;
    int schema;
    char *output;
    size_t capacity, written;
    source_key *source_keys;
    size_t source_key_used;
    json_key *json_keys;
    size_t json_key_used;
    int aborted;
} evaluation;

static uint64_t monotonic_millis(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return 0;
    return (uint64_t)value.tv_sec * 1000U + (uint64_t)value.tv_nsec / 1000000U;
}
static int expired(const evaluation *e) {
    uint64_t now = monotonic_millis();
    return !now || now >= e->deadline;
}
static evaluation *context(lua_State *state) {
    void *opaque = NULL;
    (void)lua_getallocf(state, &opaque);
    return opaque;
}
static void reject(lua_State *state) {
    (void)luaL_error(state, "managed policy rejected");
}
static int panic_exit(lua_State *state) {
    (void)state;
    _exit(2);
}

/* Retain the actual requested allocation capacity even if Lua shrinks it.
 * Lua's allocator contract forbids shrink failures; retaining capacity also
 * prevents shrink/regrow cycles from bypassing the memory ceiling. The
 * header preserves malloc alignment and counts against the ceiling. */
union mn_alloc_block { size_t capacity; max_align_t alignment; };
static void *bounded_allocator(void *opaque, void *old, size_t old_size, size_t new_size) {
    evaluation *budget = opaque;
    union mn_alloc_block *block = old ? (union mn_alloc_block *)old - 1 : NULL;
    size_t capacity = block ? block->capacity : 0;
    (void)old_size; /* actual retained capacity, not Lua's logical size, is charged */
    if (!new_size) {
        if (block) {
            budget->used -= sizeof *block + capacity;
            free(block);
        }
        return NULL;
    }
    if (block && new_size <= capacity) return old;
    if (budget->aborted) return NULL;
    if (new_size > SIZE_MAX - sizeof(union mn_alloc_block)) return NULL;
    size_t overhead = block ? 0 : sizeof *block;
    if (overhead > budget->limit - budget->used ||
        new_size - capacity > budget->limit - budget->used - overhead)
        return NULL;
    union mn_alloc_block *next = realloc(block, sizeof *next + new_size);
    if (!next) return NULL;
    next->capacity = new_size;
    budget->used += overhead + new_size - capacity;
    return next + 1;
}

static int finite_integer(lua_State *state, int index, long long *out) {
    if (lua_type(state, index) != LUA_TNUMBER) return 0;
    lua_Number value = lua_tonumber(state, index);
    if (!isfinite(value) || value < -9007199254740991.0 ||
        value > 9007199254740991.0 || (lua_Number)(long long)value != value)
        return 0;
    *out = (long long)value;
    return 1;
}

static int valid_utf8(const unsigned char *text, size_t size) {
    size_t i = 0;
    while (i < size) {
        unsigned char c = text[i++];
        if (c < 0x80) continue;
        unsigned need = c >= 0xC2 && c <= 0xDF ? 1U :
                        c >= 0xE0 && c <= 0xEF ? 2U :
                        c >= 0xF0 && c <= 0xF4 ? 3U : 0U;
        if (!need || i + need > size) return 0;
        unsigned char first = text[i];
        if ((c == 0xE0 && first < 0xA0) || (c == 0xED && first >= 0xA0) ||
            (c == 0xF0 && first < 0x90) || (c == 0xF4 && first >= 0x90)) return 0;
        for (unsigned j = 0; j < need; ++j)
            if ((text[i++] & 0xC0U) != 0x80U) return 0;
    }
    return 1;
}

static void validate_value(lua_State *state, int index, unsigned depth);

static void validate_table(lua_State *state, int index, unsigned depth) {
    if (expired(context(state)) || !lua_checkstack(state, 4) ||
        depth > DEPTH_LIMIT || lua_type(state, index) != LUA_TTABLE ||
        lua_getmetatable(state, index)) reject(state);
    unsigned count = 0;
    lua_pushnil(state);
    while (lua_next(state, index < 0 ? index - 1 : index)) {
        if (++count > TABLE_LIMIT) reject(state);
        int key_type = lua_type(state, -2);
        if (key_type == LUA_TSTRING) {
            size_t length = 0;
            const unsigned char *key = (const unsigned char *)lua_tolstring(state, -2, &length);
            if (!key || !length || length > STRING_LIMIT || memchr(key, '\0', length) ||
                !valid_utf8(key, length)) reject(state);
        } else if (key_type == LUA_TNUMBER) {
            long long key = 0;
            if (!finite_integer(state, -2, &key) || key < 1 || key > TABLE_LIMIT) reject(state);
        } else reject(state);
        validate_value(state, -1, depth + 1);
        lua_pop(state, 1);
    }
}

static void validate_value(lua_State *state, int index, unsigned depth) {
    switch (lua_type(state, index)) {
    case LUA_TBOOLEAN: return;
    case LUA_TSTRING: {
        size_t length = 0;
        const unsigned char *value = (const unsigned char *)lua_tolstring(state, index, &length);
        if (!value || !length ||
            length > STRING_LIMIT || memchr(value, '\0', length) ||
            !valid_utf8(value, length)) reject(state);
        return;
    }
    case LUA_TNUMBER: {
        long long integer = 0;
        if (!finite_integer(state, index, &integer)) reject(state);
        (void)integer;
        return;
    }
    case LUA_TTABLE: validate_table(state, index, depth); return;
    default: reject(state);
    }
}

/* Closed literal grammar. No assignments, expressions, computed keys,
 * explicit numeric keys or long-bracket syntax are admitted. Keys never
 * contain escapes, so duplicate detection is exact before Lua execution.
 * Schema 2 string values admit only escaped quote/backslash literals.
 * Arrays use implicit consecutive indexes; an empty table is disambiguated
 * by the typed category schema. Ordinary line comments are supported. */
typedef struct { evaluation *e; size_t at; unsigned entries; } parser;
static int identifier_start(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int identifier_continue(unsigned char c) {
    return identifier_start(c) || (c >= '0' && c <= '9');
}
static int peek(parser *p) {
    return p->at < p->e->size ? (unsigned char)p->e->source[p->at] : -1;
}
static void whitespace(parser *p) {
    for (;;) {
        int c = peek(p);
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { ++p->at; continue; }
        if (c == '-' && p->at + 1 < p->e->size && p->e->source[p->at+1] == '-') {
            /* Long-bracket comments have a different Lua lexical extent. */
            if (p->at+2<p->e->size && p->e->source[p->at+2]=='[') return;
            p->at += 2;
            while (peek(p) >= 0 && peek(p) != '\n' && peek(p) != '\r') ++p->at;
            continue;
        }
        return;
    }
}
static int take(parser *p, int c) {
    whitespace(p);
    if (peek(p) != c) return 0;
    ++p->at; return 1;
}
static int word(parser *p, const char *value) {
    whitespace(p);
    size_t length = strlen(value);
    if (length > p->e->size - p->at || memcmp(p->e->source+p->at,value,length)) return 0;
    if (p->at+length < p->e->size && identifier_continue((unsigned char)p->e->source[p->at+length])) return 0;
    p->at += length; return 1;
}
static int quoted(parser *p, source_key *key, int escaped_value) {
    whitespace(p);
    int quote = peek(p);
    if (quote != '\'' && quote != '"') return 0;
    key->start = ++p->at;
    size_t decoded = 0;
    while (peek(p) != quote) {
        int c = peek(p);
        if (c < 0x20 || decoded >= STRING_LIMIT) return 0;
        ++p->at;
        if (c == '\\') {
            if (!escaped_value) return 0;
            c = peek(p);
            if (c != '\\' && c != '"' && c != '\'') return 0;
            ++p->at;
        }
        ++decoded;
    }
    key->length = p->at++ - key->start;
    return decoded > 0;
}
static int literal(parser *p, unsigned depth);
static int table_literal(parser *p, unsigned depth) {
    if (depth > DEPTH_LIMIT || !take(p,'{')) return 0;
    evaluation *e = p->e;
    size_t key_base = e->source_key_used;
    unsigned count = 0;
    int mode = 0, ok = 0;
    if (take(p,'}')) { ok = 1; goto done; }
    for (;;) {
        if (++p->entries > 4096U || count >= TABLE_LIMIT || expired(e)) goto done;
        whitespace(p);
        size_t start = p->at;
        source_key key = {0,0};
        int keyed = 0;
        if (take(p,'[')) {
            if (!quoted(p,&key,0) || !take(p,']') || !take(p,'=')) goto done;
            keyed = 1;
        } else if (identifier_start((unsigned char)peek(p))) {
            key.start = p->at++;
            while (identifier_continue((unsigned char)peek(p))) ++p->at;
            key.length = p->at - key.start;
            if (take(p,'=')) keyed = 1;
            else p->at = start;
        }
        if (mode && mode != (keyed ? 1 : 2)) goto done;
        mode = keyed ? 1 : 2;
        if (keyed) {
            if (!key.length || key.length > STRING_LIMIT ||
                e->source_key_used >= KEY_ARENA_LIMIT) goto done;
            source_key *keys = e->source_keys + key_base;
            for (unsigned i = 0; i < count; ++i)
                if (keys[i].length == key.length &&
                    !memcmp(e->source + keys[i].start, e->source + key.start, key.length)) goto done;
            keys[count] = key;
            ++e->source_key_used;
        }
        ++count;
        if (!literal(p, depth + 1)) goto done;
        if (take(p,'}')) { ok = 1; goto done; }
        if (!take(p,',') && !take(p,';')) goto done;
        if (take(p,'}')) { ok = 1; goto done; }
    }
done:
    e->source_key_used = key_base;
    return ok;
}
static int literal(parser *p, unsigned depth) {
    whitespace(p);
    if (expired(p->e)) return 0;
    int c=peek(p);
    if (c=='{') return table_literal(p,depth);
    if (c=='\'' || c=='"') {
        source_key value;
        return quoted(p,&value,1);
    }
    if (word(p,"true") || word(p,"false")) return 1;
    if (c=='-') ++p->at;
    size_t start=p->at;
    uint64_t number=0;
    while (peek(p)>='0' && peek(p)<='9') {
        unsigned digit=(unsigned)(peek(p)-'0');
        if (number>(UINT64_C(9007199254740991)-digit)/10) return 0;
        number=number*10+digit; ++p->at;
    }
    return p->at>start && (p->at-start==1 || p->e->source[start]!='0');
}
static int duplicate_key_scan(evaluation *e) {
    parser p={e,0,0};
    if (!valid_utf8((const unsigned char *)e->source,e->size) ||
        !word(&p,"return") || !table_literal(&p,0)) return 1;
    whitespace(&p);
    (void)take(&p,';');
    whitespace(&p);
    return p.at!=e->size || expired(e);
}

static void instruction_guard(lua_State *state, lua_Debug *debug) {
    (void)debug;
    evaluation *e=context(state);
    e->instructions += 1000U;
    if (e->instructions > INSTRUCTION_LIMIT || expired(e)) {
        e->aborted = 1;
        reject(state);
    }
}

static void require_schema(lua_State *state, int expected) {
    lua_pushlstring(state, "schema", 6);
    lua_rawget(state, 1);
    long long schema = 0;
    if (!finite_integer(state, -1, &schema) || schema != expected) reject(state);
    lua_pop(state, 1);
}

static int evaluate_table(lua_State *state, const char *source, size_t size, int schema) {
    if (!source || size == 0 || size > INPUT_LIMIT || memchr(source, '\0', size) ||
        duplicate_key_scan(context(state))) return 1;
    if (luaL_loadbufferx(state, source, size, "=managed-network-policy", "t")) return 1;
    lua_newtable(state);
    if (!lua_setfenv(state, -2) || lua_pcall(state, 0, 1, 0) ||
        lua_gettop(state) != 1 || lua_type(state, 1) != LUA_TTABLE ||
        lua_getmetatable(state, 1)) return 1;
    validate_table(state, 1, 0);
    if (schema != 0) require_schema(state, schema);
    return 0;
}

static int json_put(char *out, size_t cap, size_t *used, const char *text, size_t length) {
    if (length > cap - *used) return 0;
    memcpy(out + *used, text, length);
    *used += length;
    return 1;
}
static int json_char(char *out, size_t cap, size_t *used, char value) {
    return json_put(out, cap, used, &value, 1U);
}
static int json_string(char *out, size_t cap, size_t *used,
                       const unsigned char *value, size_t length) {
    if (!json_char(out, cap, used, '"')) return 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = value[i];
        if (c == '"' || c == '\\') {
            if (!json_char(out, cap, used, '\\') || !json_char(out, cap, used, (char)c)) return 0;
        } else if (c == '\n') {
            if (!json_put(out, cap, used, "\\n", 2)) return 0;
        } else if (c == '\r') {
            if (!json_put(out, cap, used, "\\r", 2)) return 0;
        } else if (c == '\t') {
            if (!json_put(out, cap, used, "\\t", 2)) return 0;
        } else if (c < 0x20U) {
            char escape[7];
            int count = snprintf(escape, sizeof escape, "\\u%04x", c);
            if (count != 6 || !json_put(out, cap, used, escape, (size_t)count)) return 0;
        } else if (!json_char(out, cap, used, (char)c)) return 0;
    }
    return json_char(out, cap, used, '"');
}

static int json_key_compare(const void *left, const void *right) {
    const json_key *a = (const json_key *)left, *b = (const json_key *)right;
    size_t common = a->length < b->length ? a->length : b->length;
    int result = memcmp(a->key, b->key, common);
    return result ? result : (a->length > b->length) - (a->length < b->length);
}

static int write_value(lua_State *state, int index, char *out, size_t cap,
                       size_t *used, unsigned depth);

static int write_table(lua_State *state, int index, char *out, size_t cap,
                       size_t *used, unsigned depth) {
    evaluation *e = context(state);
    if (depth > DEPTH_LIMIT || expired(e) || e->aborted || !lua_checkstack(state, 4)) return 0;
    size_t key_base = e->json_key_used;
    int ok = 0;
    unsigned count = 0, numeric = 0, strings = 0, highest = 0;
    /* lua_next pops the last key. Keep the table index valid both during
     * iteration and when reading back its children for serialization. */
    int table = index < 0 ? lua_gettop(state) + index + 1 : index;
    lua_pushnil(state);
    while (lua_next(state, table)) {
        if (++count > TABLE_LIMIT) { lua_pop(state, 2); goto done; }
        if (lua_type(state, -2) == LUA_TNUMBER) {
            long long key = 0;
            if (!finite_integer(state, -2, &key) || key < 1 || key > TABLE_LIMIT) {
                lua_pop(state, 2); goto done;
            }
            ++numeric;
            if ((unsigned)key > highest) highest = (unsigned)key;
        } else if (lua_type(state, -2) == LUA_TSTRING) {
            size_t length = 0;
            const char *key = lua_tolstring(state, -2, &length);
            if (!key || !length || length > STRING_LIMIT ||
                e->json_key_used >= KEY_ARENA_LIMIT) {
                lua_pop(state, 2); goto done;
            }
            e->json_keys[e->json_key_used].key = key;
            e->json_keys[e->json_key_used].length = length;
            ++e->json_key_used;
            ++strings;
        } else { lua_pop(state, 2); goto done; }
        lua_pop(state, 1);
    }
    /* Lua keys are unique and the numeric lane accepts only positive
     * integers. Count equal to the highest key proves a dense array. */
    if (numeric && (strings || highest != numeric)) goto done;
    if (!numeric) {
        json_key *keys = e->json_keys + key_base;
        if (strings > 1) qsort(keys, strings, sizeof keys[0], json_key_compare);
        if (!json_char(out, cap, used, '{')) goto done;
        for (unsigned n = 0; n < strings; ++n) {
            if (n && !json_char(out, cap, used, ',')) goto done;
            if (!json_string(out, cap, used, (const unsigned char *)keys[n].key, keys[n].length) ||
                !json_char(out, cap, used, ':')) goto done;
            lua_pushlstring(state, keys[n].key, keys[n].length);
            lua_rawget(state, table);
            if (!write_value(state, -1, out, cap, used, depth + 1)) {
                lua_pop(state, 1);
                goto done;
            }
            lua_pop(state, 1);
        }
        ok = json_char(out, cap, used, '}');
        goto done;
    }
    if (!json_char(out, cap, used, '[')) goto done;
    for (unsigned n = 1; n <= highest; ++n) {
        if (n > 1 && !json_char(out, cap, used, ',')) goto done;
        lua_rawgeti(state, table, (int)n);
        if (!write_value(state, -1, out, cap, used, depth + 1)) {
            lua_pop(state, 1);
            goto done;
        }
        lua_pop(state, 1);
    }
    ok = json_char(out, cap, used, ']');
done:
    e->json_key_used = key_base;
    return ok;
}

static int write_value(lua_State *state, int index, char *out, size_t cap,
                       size_t *used, unsigned depth) {
    switch (lua_type(state, index)) {
    case LUA_TBOOLEAN:
        return json_put(out, cap, used, lua_toboolean(state, index) ? "true" : "false",
                        lua_toboolean(state, index) ? 4 : 5);
    case LUA_TSTRING: {
        size_t length = 0;
        const unsigned char *value = (const unsigned char *)lua_tolstring(state, index, &length);
        return value && json_string(out, cap, used, value, length);
    }
    case LUA_TNUMBER: {
        long long value = 0;
        char number[32];
        if (!finite_integer(state, index, &value)) return 0;
        int length = snprintf(number, sizeof number, "%lld", value);
        return length > 0 && json_put(out, cap, used, number, (size_t)length);
    }
    case LUA_TTABLE:
        return write_table(state, index, out, cap, used, depth);
    default:
        return 0;
    }
}

/* All allocating Lua API operations and serialization run inside one
 * protected call. No process-global jump target or unsafe panic unwind. */
static int evaluate_protected(lua_State *state) {
    evaluation *e=context(state);
    lua_settop(state,0);
    lua_sethook(state,instruction_guard,LUA_MASKCOUNT,1000);
    if (evaluate_table(state,e->source,e->size,e->schema) ||
        e->aborted ||
        !write_value(state,1,e->output,e->capacity,&e->written,0) ||
        e->written>=e->capacity || e->aborted || expired(e)) return luaL_error(state,"managed policy rejected");
    e->output[e->written]='\0';
    return 0;
}
static int evaluate_json_internal(const char *source, size_t size,
                                  char *out, size_t cap) {
    uint64_t now=monotonic_millis();
    if (!now || !source || !size || size>INPUT_LIMIT) return -2;
    evaluation e={.limit=ALLOCATION_LIMIT,.deadline=now+EVALUATION_DEADLINE_MS,
                   .source=source,.size=size,.schema=2,.output=out,.capacity=cap};
    e.source_keys = malloc(KEY_ARENA_LIMIT * sizeof(source_key));
    e.json_keys = malloc(KEY_ARENA_LIMIT * sizeof(json_key));
    if (!e.source_keys || !e.json_keys) {
        free(e.source_keys);
        free(e.json_keys);
        return -1;
    }
    lua_State *state=lua_newstate(bounded_allocator,&e);
    if (!state) {
        free(e.source_keys);
        free(e.json_keys);
        return -1;
    }
    lua_atpanic(state, panic_exit);
    if (!luaJIT_setmode(state,0,LUAJIT_MODE_ENGINE|LUAJIT_MODE_OFF)) {
        lua_close(state);
        free(e.source_keys);
        free(e.json_keys);
        return -1;
    }
    int status=lua_cpcall(state,evaluate_protected,&e);
    lua_close(state);
    free(e.source_keys);
    free(e.json_keys);
    return status==0 && !e.aborted ? (int)e.written : -2;
}

/* Strict Schema 2 evaluator: unconditionally requires integer schema = 2. */
int managed_network_evaluate_v2_json(const char *source, size_t size,
                                    char *output, size_t output_size) {
    if (!output || output_size < 2U) return -1;
    int status = evaluate_json_internal(source, size, output, output_size);
    return status > 0 ? status : -1;
}

/* Pin a complete root-owned policy tree. No component is followed through a
 * symlink; each file is read once and all identities are checked again after
 * category validation. The caller must discard the entire candidate on error. */
#define SCHEMA2_SNAPSHOT_LIMIT 8U
#define OVERLAY_SNAPSHOT_LIMIT 64U
#define LEAF_LIMIT 80U

static const char *const schema2_leaves[SCHEMA2_SNAPSHOT_LIMIT] = {
    "defaults.lua", "profiles.lua", "backends.lua", "proxies.lua",
    "firewall.lua", "dns.lua", "veth.lua", "limits.lua"
};
struct policy_member {
    char leaf[LEAF_LIMIT];
    struct stat identity;
};
struct policy_snapshot {
    int root, identity_parent;
    int identity_read;
    struct stat root_identity, identity;
    unsigned count, expected_count;
    const char *const *expected_leaves;
    struct policy_member members[OVERLAY_SNAPSHOT_LIMIT];
};
static int trusted_directory(int fd, struct stat *value) {
    return fd >= 0 && !fstat(fd,value) && S_ISDIR(value->st_mode) &&
        value->st_uid==0 && value->st_gid==0 && !(value->st_mode&0022);
}
static int same_identity(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino &&
        a->st_mode==b->st_mode && a->st_uid==b->st_uid && a->st_gid==b->st_gid &&
        a->st_nlink==b->st_nlink && a->st_size==b->st_size &&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec &&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
static int open_tree_directory(const char *path) {
    if (!path || path[0]!='/' || strlen(path)>4096) return -1;
    /* Traverse intermediate ancestors with O_PATH|O_DIRECTORY so fstat()
     * verifies every root-owned non-symlink directory without requesting
     * directory listings on unrelated parents such as /etc/. */
    int fd=open("/",(path[1]?O_PATH:O_RDONLY)|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    struct stat identity;
    if (!trusted_directory(fd,&identity)) { if(fd>=0)close(fd); return -1; }
    const char *part=path+1;
    while (*part) {
        const char *slash=strchr(part,'/');
        size_t length=slash?(size_t)(slash-part):strlen(part);
        char leaf[256];
        if (!length || length>=sizeof leaf || (length==1&&part[0]=='.') ||
            (length==2&&part[0]=='.'&&part[1]=='.')) { close(fd); return -1; }
        memcpy(leaf,part,length);leaf[length]='\0';
        int next=openat(fd,leaf,((slash&&slash[1])?O_PATH:O_RDONLY)|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        close(fd);fd=next;
        if(!trusted_directory(fd,&identity)){if(fd>=0)close(fd);return -1;}
        part=slash?slash+1:part+length;
    }
    return fd;
}
void managed_network_snapshot_close(void *opaque) {
    struct policy_snapshot *s=opaque;
    if(!s)return;
    if(s->identity_parent>=0)close(s->identity_parent);
    if(s->root>=0)close(s->root);
    free(s);
}
static void *snapshot_open(const char *path, const char *const *leaves, unsigned count) {
    struct policy_snapshot *s=calloc(1,sizeof *s);
    if(!s)return NULL;
    s->root=-1;s->identity_parent=-1;
    s->expected_count=count;s->expected_leaves=leaves;
    s->root=open_tree_directory(path);
    if(!trusted_directory(s->root,&s->root_identity))goto fail;
    return s;
fail:
    managed_network_snapshot_close(s);return NULL;
}
void *managed_network_snapshot_open_v2(const char *path) {
    return snapshot_open(path, schema2_leaves, SCHEMA2_SNAPSHOT_LIMIT);
}
/* The trusted native owner supplies canonical application leaves, not
 * a directory-wide wildcard. Generic desktop-ID files are not enrolled. */
void *managed_network_overlay_snapshot_open(const char *path) {
    return snapshot_open(path,NULL,OVERLAY_SNAPSHOT_LIMIT);
}
int managed_network_snapshot_read(void *opaque,const char *leaf,char *out,size_t cap) {
    struct policy_snapshot *s=opaque;
    if(!s||!leaf||!out||cap<2||cap>INPUT_LIMIT+1||s->count>=s->expected_count)return -1;
    if(s->expected_leaves) {
        unsigned allowed=0;
        for(unsigned i=0;i<s->expected_count;++i)
            if(!strcmp(leaf,s->expected_leaves[i])){allowed=1;break;}
        if(!allowed)return -1;
    }
    size_t length=strlen(leaf);
    if(length<5||length>=LEAF_LIMIT||strcmp(leaf+length-4,".lua")||leaf[0]=='.')return -1;
    for(size_t i=0;i<length-4;++i) {
        unsigned char ch=(unsigned char)leaf[i];
        if(!identifier_continue(ch)&&ch!='-'&&(s->expected_leaves||ch!='.'))return -1;
        if(ch=='.'&&i>0&&leaf[i-1]=='.')return -1;
    }
    for(unsigned i=0;i<s->count;++i)
        if(!strcmp(s->members[i].leaf,leaf))return -1;
    int directory=s->root;
    int fd=openat(directory,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return -1;
    struct stat before,after,current;
    size_t used=0;int result=-1;
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid||before.st_gid||
       before.st_nlink!=1||(before.st_mode&07022)||before.st_size<=0||
       (uint64_t)before.st_size>=cap)goto done;
    while(used<cap){
        ssize_t n=read(fd,out+used,cap-used);
        if(n<0&&errno==EINTR)continue;
        if(n<0)goto done;
        if(n==0)break;
        used+=(size_t)n;
    }
    if(used!=(size_t)before.st_size||fstat(fd,&after)||
       fstatat(directory,leaf,&current,AT_SYMLINK_NOFOLLOW)||
       !same_identity(&before,&after)||!same_identity(&before,&current))goto done;
    struct policy_member *member=&s->members[s->count++];
    memcpy(member->leaf,leaf,length+1);member->identity=before;
    out[used]='\0';result=(int)used;
done:
    close(fd);return result;
}
static int check_members(struct policy_snapshot *s) {
    int dir=s->root;
    /* dup() would share the directory offset with the pinned descriptor.
     * Each revalidation must enumerate the complete inventory from offset 0. */
    int copy=openat(dir,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(copy<0)return 0;
    DIR *stream=fdopendir(copy);
    if(!stream){close(copy);return 0;}
    unsigned count=0;int ok=1;
    for(;;){
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){if(errno)ok=0;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        unsigned i;
        for(i=0;i<s->count;++i)
            if(!strcmp(s->members[i].leaf,entry->d_name))break;
        struct stat identity;
        if(i==s->count||fstatat(dir,entry->d_name,&identity,AT_SYMLINK_NOFOLLOW)||
           !same_identity(&identity,&s->members[i].identity)){ok=0;break;}
        ++count;
    }
    if(closedir(stream))ok=0;
    return ok&&count==s->count;
}
static int snapshot_tree_current(struct policy_snapshot *s,const char *path) {
    if(!s)return 0;
    int current=open_tree_directory(path);
    if(current<0)return 0;
    struct stat root,pinned_root;
    /* Check both directory identities after the member walk. In-place
     * replacement must not leave the retained descriptor authorizing an
     * obsolete tree. Compare the original metadata, not just its pathname. */
    int ok=s->count==s->expected_count&&check_members(s)&&
        trusted_directory(s->root,&pinned_root)&&same_identity(&pinned_root,&s->root_identity)&&
        trusted_directory(current,&root)&&same_identity(&root,&s->root_identity);
    close(current);
    return ok;
}
/* Recheck only selected canonical members; generic overlays are not an
 * enrollment registry. Recheck both directory pins after the member walk. */
int managed_network_overlay_snapshot_finish(void *opaque,const char *path) {
    struct policy_snapshot *s=opaque;
    if(!s||s->expected_leaves||!s->count||s->identity_read)return -1;
    int current=open_tree_directory(path);
    if(current<0)return -1;
    int ok=1;
    for(unsigned i=0;i<s->count;++i) {
        struct stat member;
        if(fstatat(s->root,s->members[i].leaf,&member,AT_SYMLINK_NOFOLLOW)||
           !same_identity(&member,&s->members[i].identity)){ok=0;break;}
    }
    struct stat root,pinned;
    ok=ok&&trusted_directory(s->root,&pinned)&&same_identity(&pinned,&s->root_identity)&&
        trusted_directory(current,&root)&&same_identity(&root,&s->root_identity);
    close(current);
    return ok?0:-1;
}
/* Schema 2 owns settings exclusively in the eight files. Do not bind
 * the obsolete installer policy JSON into that configuration digest.
 * Identity/owner authentication is an independent admission boundary. */
int managed_network_snapshot_finish_v2(void *opaque,const char *path) {
    struct policy_snapshot *s=opaque;
    return s && s->expected_leaves==schema2_leaves &&
        !s->identity_read && snapshot_tree_current(s,path) ? 0 : -1;
}

