/* Standalone generic-ccall + direct-bridge test (build/run recipe in README.md). */
#include <stdio.h>
#include <string.h>
#include <math.h>
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include "luajit.h"

static int g_c_calls = 0;

static int my_add(lua_State *L)
{
  double a = luaL_checknumber(L, 1);
  double b = luaL_checknumber(L, 2);
  g_c_calls++;
  lua_pushnumber(L, a + b);
  return 1;
}

static int my_pred(lua_State *L)
{
  double a = luaL_checknumber(L, 1);
  g_c_calls++;
  if (a < 0) lua_pushboolean(L, 1);
  else if (a == 0) lua_pushboolean(L, 0);
  else lua_pushnil(L);
  return 1;
}

static int my_multi(lua_State *L)
{
  double a = luaL_checknumber(L, 1);
  g_c_calls++;
  if (a == 1) {
    lua_pushnumber(L, a);
    return 1;
  } else if (a == 2) {
    lua_pushnumber(L, a);
    lua_pushnumber(L, a*2);
    return 2;
  } else {
    lua_pushstring(L, "str");
    lua_pushboolean(L, 1);
    return 2;
  }
}

static int my_reentrant(lua_State *L)
{
  double a = luaL_checknumber(L, 1);
  g_c_calls++;
  lua_getglobal(L, "helper");
  lua_pushnumber(L, a);
  lua_call(L, 1, 1);
  double r = lua_tonumber(L, -1);
  lua_pop(L, 1);
  lua_pushnumber(L, r + 1);
  return 1;
}

/* ---- Direct bridge test ------------------------------------------------ */

typedef struct TestObj {
  double value;
  double scale;
} TestObj;

static TestObj g_obj = { 42.0, 3.0 };
static int g_thunk_calls = 0;
static int g_native_calls = 0;

static double native_obj_scale(void *self, double x)
{
  TestObj *o = (TestObj *)self;
  g_native_calls++;
  return o->value * x + o->scale;
}

/* Lua-visible wrapper (what the direct bridge replaces in traces). */
static int obj_scale_thunk(lua_State *L)
{
  g_thunk_calls++;
  luaL_checkudata(L, 1, "TestMT");
  double x = luaL_checknumber(L, 2);
  /* payload[0] is the C++ this pointer */
  void *payload = lua_touserdata(L, 1);
  void *self = *(void **)payload;
  lua_pushnumber(L, native_obj_scale(self, x));
  return 1;
}

static int trace_count(lua_State *L)
{
  /* Ask jit.util via Lua: count traces. */
  lua_getglobal(L, "trace_count_lua");
  lua_call(L, 0, 1);
  int n = lua_tointeger(L, -1);
  lua_pop(L, 1);
  return n;
}

int main(void)
{
  lua_State *L = luaL_newstate();
  luaL_openlibs(L);

  /* Generic C-call JIT-ification tests */
  lua_pushcfunction(L, my_add); lua_setglobal(L, "my_add");
  lua_pushcfunction(L, my_pred); lua_setglobal(L, "my_pred");
  lua_pushcfunction(L, my_multi); lua_setglobal(L, "my_multi");
  lua_pushcfunction(L, my_reentrant); lua_setglobal(L, "my_reentrant");

  const char *setup =
    "jit.opt.start('hotloop=10','hotexit=2')\n"
    "local ju = require('jit.util')\n"
    "function helper(x) return x * 2 end\n"
    "function trace_count_lua()\n"
    "  local n = 0\n"
    "  for i = 1, 1000 do if ju.traceinfo(i) then n = i end end\n"
    "  return n\n"
    "end\n";
  if (luaL_dostring(L, setup) != 0) {
    fprintf(stderr, "setup failed: %s\n", lua_tostring(L, -1));
    return 1;
  }

  /* 1) Hot loop with generic C call: must compile trace and be correct. */
  g_c_calls = 0;
  const char *t1 =
    "local s = 0\n"
    "for i = 1, 200000 do s = my_add(s, i) end\n"
    "assert(s == 200000*200001/2, 'sum mismatch: '..tostring(s))\n";
  if (luaL_dostring(L, t1) != 0) {
    fprintf(stderr, "t1 failed: %s\n", lua_tostring(L, -1));
    return 1;
  }
  int traces1 = trace_count(L);
  printf("generic-ccall: c_calls=%d traces=%d\n", g_c_calls, traces1);
  if (traces1 == 0) { fprintf(stderr, "FAIL: no trace compiled for generic C call\n"); return 1; }
  if (g_c_calls != 200000) { fprintf(stderr, "FAIL: wrong c call count %d\n", g_c_calls); return 1; }

  /* 2) Boolean/nil alt-result predicate loop. */
  g_c_calls = 0;
  const char *t2 =
    "local n = 0\n"
    "for i = 1, 100000 do\n"
    "  local v = i % 3\n"
    "  if v == 0 then v = -1 elseif v == 1 then v = 0 else v = 1 end\n"
    "  local r = my_pred(v)\n"
    "  if r == true then n = n + 1 elseif r == false then n = n + 10 else n = n + 100 end\n"
    "end\n"
    "assert(n == 3699973, 'pred mismatch '..tostring(n))\n";
  if (luaL_dostring(L, t2) != 0) {
    fprintf(stderr, "t2 failed: %s\n", lua_tostring(L, -1));
    return 1;
  }
  int traces2 = trace_count(L);
  printf("generic-ccall-alt: c_calls=%d traces=%d\n", g_c_calls, traces2);
  if (g_c_calls != 100000) { fprintf(stderr, "FAIL: pred call count %d\n", g_c_calls); return 1; }

  /* 3) Multi-result / polymorphic C function: must be correct. */
  g_c_calls = 0;
  const char *t3 =
    "local n = 0\n"
    "for i = 1, 60000 do\n"
    "  local k = (i % 3) + 1\n"
    "  local a, b = my_multi(k)\n"
    "  if k == 1 then n = n + a\n"
    "  elseif k == 2 then n = n + a + b\n"
    "  else n = n + (a == 'str' and 1 or 0) + (b == true and 2 or 0) end\n"
    "end\n"
    "assert(n == 200000, 'multi mismatch '..tostring(n))\n";
  if (luaL_dostring(L, t3) != 0) {
    fprintf(stderr, "t3 failed: %s\n", lua_tostring(L, -1));
    return 1;
  }
  printf("generic-ccall-multi: c_calls=%d traces=%d\n", g_c_calls, trace_count(L));
  if (g_c_calls != 60000) { fprintf(stderr, "FAIL: multi call count %d\n", g_c_calls); return 1; }

  /* 4) Reentrant C function: must not corrupt the VM and results must be right. */
  g_c_calls = 0;
  const char *t4 =
    "local s = 0\n"
    "for i = 1, 20000 do s = s + my_reentrant(i) end\n"
    "assert(s == 20000*20001 + 20000, 'reentrant mismatch '..tostring(s))\n";
  if (luaL_dostring(L, t4) != 0) {
    fprintf(stderr, "t4 failed: %s\n", lua_tostring(L, -1));
    return 1;
  }
  printf("generic-ccall-reentrant: c_calls=%d traces=%d\n", g_c_calls, trace_count(L));
  if (g_c_calls != 20000) { fprintf(stderr, "FAIL: reentrant call count %d\n", g_c_calls); return 1; }

  /* ---- Direct bridge test --------------------------------------------- */
  /* Create TestMT with __index table containing obj_scale (C closure with
  ** upvalue[0] = lightuserdata of a registration table). */
  lua_newtable(L);                    /* reg table at -1 */
  lua_pushlightuserdata(L, (void *)&g_obj); /* dummy uv0 value (must match desc) */
  lua_pushcclosure(L, obj_scale_thunk, 1);
  lua_setfield(L, -2, "scale");       /* reg.scale = closure */
  lua_setglobal(L, "reg");
  luaL_newmetatable(L, "TestMT");
  lua_getglobal(L, "reg");
  lua_setfield(L, -2, "__index");
  lua_pop(L, 1);

  SJDirectCFuncDesc desc;
  memset(&desc, 0, sizeof(desc));
  desc.lua_cfunc = obj_scale_thunk;
  desc.match_uv0_lud = 1;
  desc.expected_uv0_lud = (void *)&g_obj;
  desc.native_fn = (void *)native_obj_scale;
  desc.nlua_args = 2;
  desc.nnative_args = 2;
  desc.arg_kinds[0] = SJ_DARG_SELF_THIS;
  desc.arg_kinds[1] = SJ_DARG_NUM;
  desc.ret_kind = SJ_DRET_NUM;
  desc.flags = SJ_DCALL_PURE_READ;
  desc.ud_mt_name = "TestMT";
  desc.min_ud_len = 16;
  desc.tag_ofs = 8;
  desc.this_ofs = 0;
  desc.expected_tag = NULL;
  desc.str_hash_fn = NULL;
  desc.min_lua_args = 2;
  int rc = starvejit_register_direct_cfunc(L, &desc);
  printf("register_direct rc=%d\n", rc);
  if (rc != 0) { fprintf(stderr, "FAIL: register direct\n"); return 1; }

  /* Push a TestMT userdata whose payload[0] = &g_obj. */
  {
    void *p = lua_newuserdata(L, 24);
    memset(p, 0, 24);
    *(void **)p = (void *)&g_obj;
    luaL_getmetatable(L, "TestMT");
    lua_setmetatable(L, -2);
    lua_setglobal(L, "ud");
  }

  g_thunk_calls = 0; g_native_calls = 0;
  const char *t6 =
    "local s = 0\n"
    "for i = 1, 200000 do s = s + ud:scale(i) end\n"
    "local expect = 0\n"
    "assert(s == 42*200000*200001/2 + 3*200000, 'scale mismatch '..tostring(s))\n";
  if (luaL_dostring(L, t6) != 0) {
    fprintf(stderr, "t6 failed: %s\n", lua_tostring(L, -1));
    return 1;
  }
  printf("direct-bridge: thunk_calls=%d native_calls=%d traces=%d\n",
         g_thunk_calls, g_native_calls, trace_count(L));
  if (g_native_calls == 0) { fprintf(stderr, "FAIL: native not called\n"); return 1; }
  if (g_thunk_calls > 100) { fprintf(stderr, "FAIL: thunk called %d times (direct bridge not active)\n", g_thunk_calls); return 1; }

  lua_close(L);
  printf("ALL OK\n");
  return 0;
}
