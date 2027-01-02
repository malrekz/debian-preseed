/* Exact LuaJIT ABI adapter: evaluate only embedded installer-owned text.
 * No libraries are opened, JIT is disabled and the result is range-checked. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <lua.h>
#include <lauxlib.h>
#include <luajit.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define POLICY_MEMORY_LIMIT (4U * 1024U * 1024U)
struct policy_memory { size_t used; int aborted; };
struct policy_input {
    const char *text;
    size_t size;
    int values[6];
    int accepted;
};
/* Retain the actual requested allocation capacity even if Lua shrinks it.
 * Lua's allocator contract forbids shrink failures; retaining capacity also
 * prevents shrink/regrow cycles from bypassing the memory ceiling. The
 * header preserves malloc alignment and counts against the ceiling. */
union policy_block { size_t capacity; max_align_t alignment; };
static void *policy_alloc(void *ud, void *ptr, size_t old, size_t size) {
    struct policy_memory *mem=ud;
    union policy_block *block=ptr ? (union policy_block *)ptr-1 : NULL;
    size_t capacity=block ? block->capacity : 0;
    (void)old; /* actual retained capacity, not Lua's logical size, is charged */
    if (!size) {
        if (block) {
            mem->used-=sizeof *block+capacity;
            free(block);
        }
        return NULL;
    }
    if (block && size<=capacity) return ptr;
    if (mem->aborted) return NULL;
    if (size > SIZE_MAX - sizeof(union policy_block)) return NULL;
    size_t overhead=block ? 0 : sizeof *block;
    if (overhead>POLICY_MEMORY_LIMIT-mem->used ||
        size-capacity>POLICY_MEMORY_LIMIT-mem->used-overhead) return NULL;
    union policy_block *next=realloc(block,sizeof *next+size);
    if (!next) return NULL;
    next->capacity=size;
    mem->used+=overhead+size-capacity;
    return next+1;
}

static int policy_panic(lua_State *s) {
    (void)s;
    _exit(2);
}

static void budget(lua_State *s,lua_Debug *d) {
    (void)d;
    void *ud=NULL;
    (void)lua_getallocf(s,&ud);
    if (ud) ((struct policy_memory *)ud)->aborted=1;
    luaL_error(s,"policy instruction budget exceeded");
}

/* Protect setup, execution and validation, not just the Lua chunk. Allocation
 * failures must return an error rather than escape into an unprotected panic. */
static int evaluate(lua_State *s) {
    static const char *const keys[]={"connections","split","retries","timeout","connect_timeout","retry_wait"};
    static const int min[]={1,1,1,5,1,1},max[]={16,16,20,600,120,60};
    struct policy_input *input=lua_touserdata(s,1);
    lua_settop(s,0);
    if (!lua_checkstack(s,8)) return 0;
    if (!luaJIT_setmode(s,0,LUAJIT_MODE_ENGINE|LUAJIT_MODE_OFF)) return 0;
    if (luaL_loadbufferx(s,input->text,input->size,"=download-policy","t")) return 0;
    lua_newtable(s);
    if (!lua_setfenv(s,-2)) return 0;
    lua_sethook(s,budget,LUA_MASKCOUNT,10000);
    lua_call(s,0,LUA_MULTRET);
    lua_sethook(s,NULL,0,0);
    if (lua_gettop(s)!=1 || lua_type(s,1)!=LUA_TTABLE || lua_getmetatable(s,1)) return 0;
    for (int i=0;i<6;++i) {
        lua_pushstring(s,keys[i]);
        lua_rawget(s,1);
        if (lua_type(s,-1)!=LUA_TNUMBER) return 0;
        lua_Number n=lua_tonumber(s,-1);
        if (!(n>=min[i]&&n<=max[i]) || n!=(int)n) return 0;
        input->values[i]=(int)n;
        lua_pop(s,1);
    }
    lua_pushnil(s);
    int count=0;
    while (lua_next(s,1)) {
        if (++count>6) return 0;
        lua_pop(s,1);
    }
    input->accepted=count==6;
    return 0;
}

int transfer_policy(const char *text,size_t size,int values[6]) {
    if (!text || !values || !size || size>4096 || memchr(text,0,size)) return -1;
    struct policy_memory memory={0};
    struct policy_input input={.text=text,.size=size};
    lua_State *s=lua_newstate(policy_alloc,&memory);
    if (!s) return -1;
    lua_atpanic(s,policy_panic);
    int status=lua_cpcall(s,evaluate,&input);
    lua_close(s);
    if (status || memory.aborted || !input.accepted) return -1;
    memcpy(values,input.values,sizeof input.values);
    return 0;
}
