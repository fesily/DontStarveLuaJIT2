#include "injector/ExternalPackLuaExports.hpp"

#include "core/ExternalPluginAdmission.hpp"
#include "core/ExternalPluginDiscovery.hpp"
#include "util/PathText.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <doctest/doctest.h>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

extern "C" {
#include <lua.h>
#include <lauxlib.h>
}

namespace fs = std::filesystem;
using namespace ds::plugin;

namespace {

#if defined(_WIN32)
constexpr const char *kExt = ".dll";
#elif defined(__APPLE__)
constexpr const char *kExt = ".dylib";
#else
constexpr const char *kExt = ".so";
#endif

void set_env(const char *k, const char *v) {
#if defined(_WIN32)
    _putenv_s(k, v ? v : "");
#else
    if (v) {
        setenv(k, v, 1);
    } else {
        unsetenv(k);
    }
#endif
}

class EnvGuard {
public:
    explicit EnvGuard(std::initializer_list<const char *> names) {
        for (const char *n : names) {
            Entry e;
            e.name = n;
            if (const char *prev = std::getenv(n)) {
                e.had = true;
                e.value = prev;
            }
            saved_.push_back(std::move(e));
        }
    }
    ~EnvGuard() {
        for (const auto &e : saved_) {
            set_env(e.name.c_str(), e.had ? e.value.c_str() : nullptr);
        }
    }
    EnvGuard(const EnvGuard &) = delete;
    EnvGuard &operator=(const EnvGuard &) = delete;

private:
    struct Entry {
        std::string name;
        bool had = false;
        std::string value;
    };
    std::vector<Entry> saved_;
};

const char *const kSeams[] = {"DS_LUAJIT_TEST_GAME_INSTALL", "DS_LUAJIT_TEST_WORKSHOP_CONTENT"};

EnvGuard guard_seams() {
    return EnvGuard({kSeams[0], kSeams[1]});
}

void clear_seams() {
    for (const char *name : kSeams) {
        set_env(name, nullptr);
    }
}

fs::path make_temp_dir(const char *name) {
    auto d = fs::temp_directory_path() / name;
    std::error_code ec;
    fs::remove_all(d, ec);
    fs::create_directories(d);
    return d;
}

void write_file(const fs::path &p, const std::string &body) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary);
    out << body;
}

struct Sandbox {
    fs::path install;
    fs::path mods;
};

Sandbox make_sandbox(const char *name) {
    Sandbox box;
    auto root = make_temp_dir(name);
    box.install = root / "game";
    box.mods = box.install / "mods";
    fs::create_directories(box.mods);
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", box.install.string().c_str());
    return box;
}

fs::path make_lua_pack(const Sandbox &box, const std::string &modname, const std::string &plugin_id,
                       bool with_lua_face) {
    auto mod = box.mods / modname;
    fs::create_directories(mod);
    // Every package declares the shared identity and, when it ships a module, the
    // native face — the manifest is the module's only identity.
    write_file(mod / "modinfo.lua",
               "luajit_plugin_pack = true\nplugin_id = \"" + plugin_id +
                   "\"\nversion = \"1.0.0\"\nnative = { phases = \"EarlyNative\", priority = 10 }\n"
                   "name = \"x\"\n");
    if (with_lua_face) {
        write_file(mod / "plugin_main.lua", "return { id = \"" + plugin_id + "\" }\n");
    }
    return mod;
}

// Calls one export and returns how many values it left on the stack (args popped).
int call_export(lua_State *L, lua_CFunction fn, std::initializer_list<const char *> args) {
    lua_settop(L, 0);
    lua_pushcfunction(L, fn);
    for (const char *arg : args) {
        lua_pushstring(L, arg);
    }
    const int status = lua_pcall(L, static_cast<int>(args.size()), LUA_MULTRET, 0);
    REQUIRE_EQ(status, 0);
    return lua_gettop(L);
}

std::string stack_string(lua_State *L, int index) {
    REQUIRE_EQ(lua_type(L, index), LUA_TSTRING);
    std::size_t len = 0;
    const char *text = lua_tolstring(L, index, &len);
    return std::string(text, len);
}

struct LuaVm {
    lua_State *L = nullptr;
    LuaVm() { L = luaL_newstate(); }
    ~LuaVm() {
        if (L != nullptr) {
            lua_close(L);
        }
    }
    LuaVm(const LuaVm &) = delete;
    LuaVm &operator=(const LuaVm &) = delete;
};

struct BindOutcome {
    ExternalPackStateToken token = 0;
    ExternalBindReport report;
};

// Mirrors what the private-root builder does: allocate one token, store it in the
// state's registry (the exports resolve the table through it), then bind.
BindOutcome bind_vm(LuaVm &vm, const std::vector<std::string> &names) {
    BindOutcome out;
    out.token = allocate_external_pack_state_token();
    lua_pushinteger(vm.L, static_cast<lua_Integer>(out.token));
    lua_setfield(vm.L, LUA_REGISTRYINDEX, ds::core_vm::detail::kExternalPackStateTokenKey);
    out.report = bind_external_pack_state(out.token, names);
    return out;
}

} // namespace

TEST_CASE("test_external_pack_lua_io/fresh_state_is_refused") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    LuaVm vm;

    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"mod"}), 2);
    REQUIRE_EQ(lua_type(vm.L, 1), LUA_TNIL);
    REQUIRE_EQ(stack_string(vm.L, 2), "no_state");

    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::pack_readfile_export, {"mod", "a.lua"}), 2);
    REQUIRE_EQ(lua_type(vm.L, 1), LUA_TNIL);
    REQUIRE_EQ(stack_string(vm.L, 2), "no_state");
}

TEST_CASE("test_external_pack_lua_io/lua_only_tuple_and_reads") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_lua_io_luaonly");
    auto mod = make_lua_pack(box, "lua_pack", "vendor.lua", true);
    write_file(mod / "scripts" / "nested.lua", "return 1\n");
    set_external_admission_role(true);
    LuaVm vm;
    LuaVm other; // a second state must stay clean
    const auto bound = bind_vm(vm, {"lua_pack"});
    REQUIRE_EQ(bound.report.bound_mods, 1);
    REQUIRE_EQ(bound.report.plugins_lua_only, 1);

    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"lua_pack"}), 4);
    REQUIRE_EQ(fs::weakly_canonical(fs::path(stack_string(vm.L, 1))),
               fs::weakly_canonical(mod));
    REQUIRE_EQ(stack_string(vm.L, 2), "vendor.lua");
    REQUIRE_EQ(stack_string(vm.L, 3), "vendor_lua");
    REQUIRE_EQ(lua_toboolean(vm.L, 4), 1);

    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::pack_readfile_export,
                           {"lua_pack", "modinfo.lua"}),
               1);
    REQUIRE_EQ(stack_string(vm.L, 1),
               "luajit_plugin_pack = true\nplugin_id = \"vendor.lua\"\nversion = \"1.0.0\"\n"
               "native = { phases = \"EarlyNative\", priority = 10 }\nname = \"x\"\n");

    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::pack_readfile_export,
                           {"lua_pack", "scripts/nested.lua"}),
               1);
    REQUIRE_EQ(stack_string(vm.L, 1), "return 1\n");

    // Escapes and missing files keep distinct reasons.
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::pack_readfile_export,
                           {"lua_pack", "../escape.lua"}),
               2);
    REQUIRE_EQ(lua_type(vm.L, 1), LUA_TNIL);
    REQUIRE_EQ(stack_string(vm.L, 2), "rejected_path");

    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::pack_readfile_export,
                           {"lua_pack", "missing.lua"}),
               2);
    REQUIRE_EQ(stack_string(vm.L, 2), "not_found");

    // Another state never sees this admission round.
    REQUIRE_EQ(call_export(other.L, &ds::core_vm::detail::external_pack_root_export, {"lua_pack"}),
               2);
    REQUIRE_EQ(stack_string(other.L, 2), "no_state");
}

TEST_CASE("test_external_pack_lua_io/native_admission_required_for_module") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_lua_io_native");
    auto mod = make_lua_pack(box, "native_pack", "vendor.native", false);
    const auto module = mod / (std::string("plugin_native") + kExt);
    write_file(module, "x");
    set_external_admission_role(true);
    LuaVm vm;

    // Not admitted at startup: the Lua side must not fall back to Lua-only.
    auto bound = bind_vm(vm, {"native_pack"});
    REQUIRE_EQ(bound.report.bound_mods, 0);
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"native_pack"}),
               2);
    REQUIRE_EQ(stack_string(vm.L, 2), "not_admitted");

    record_external_startup_admission(ExternalStartupAdmission{
        "native_pack", ds::util::path_to_utf8_generic(fs::weakly_canonical(mod)), "vendor.native",
        "vendor_native", ds::util::path_to_utf8_generic(fs::weakly_canonical(module))});
    bound = bind_vm(vm, {"native_pack"});
    REQUIRE_EQ(bound.report.bound_mods, 1);
    REQUIRE_EQ(bound.report.plugins_native, 1);
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"native_pack"}),
               4);
    REQUIRE_EQ(stack_string(vm.L, 2), "vendor.native");
    REQUIRE_EQ(lua_toboolean(vm.L, 4), 0); // native only, no plugin_main.lua
}

TEST_CASE("test_external_pack_lua_io/native_pack_never_becomes_lua_only") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_lua_io_native_missing");
    auto mod = make_lua_pack(box, "native_pack", "vendor.native", true);
    const auto module = mod / (std::string("plugin_native") + kExt);
    write_file(module, "x");
    set_external_admission_role(true);
    record_external_startup_admission(ExternalStartupAdmission{
        "native_pack", ds::util::path_to_utf8_generic(fs::weakly_canonical(mod)),
        "vendor.native", "vendor_native",
        ds::util::path_to_utf8_generic(fs::weakly_canonical(module))});
    REQUIRE_EQ(bind_external_pack_state(0, {"native_pack"}).bound_mods, 0);

    // The module disappears after admission: the pack must not fall back to its
    // Lua face, or the startup profile gate would be bypassed at runtime.
    std::error_code ec;
    fs::remove(module, ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    LuaVm vm;
    REQUIRE_EQ(bind_vm(vm, {"native_pack"}).report.bound_mods, 0);
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"native_pack"}),
               2);
    REQUIRE_EQ(stack_string(vm.L, 2), "not_admitted");

    // A manifest change after admission is also refused (identity drift).
    write_file(module, "x");
    write_file(mod / "modinfo.lua",
               "luajit_plugin_pack = true\nplugin_id = \"vendor.changed\"\nversion = \"1.0.0\"\n"
               "native = { phases = \"EarlyNative\", priority = 10 }\n");
    LuaVm vm2;
    REQUIRE_EQ(bind_vm(vm2, {"native_pack"}).report.bound_mods, 0);
}

TEST_CASE("test_external_pack_lua_io/rebind_replaces_permissions") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_lua_io_rebind");
    make_lua_pack(box, "lua_pack", "vendor.lua", true);
    set_external_admission_role(true);
    LuaVm vm;
    const auto first = bind_vm(vm, {"lua_pack"});
    REQUIRE_EQ(first.report.bound_mods, 1);
    const auto second = bind_vm(vm, {});
    REQUIRE_EQ(second.report.bound_mods, 0);
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"lua_pack"}),
               2);
    REQUIRE_EQ(stack_string(vm.L, 2), "not_admitted");
    REQUIRE(external_pack_state_clear(second.token));
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"lua_pack"}),
               2);
    REQUIRE_EQ(stack_string(vm.L, 2), "no_state");
}

TEST_CASE("test_external_pack_lua_io/modinfo_read_uses_reviewed_bytes") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_lua_io_cache");
    auto mod = make_lua_pack(box, "lua_pack", "vendor.lua", true);
    set_external_admission_role(true);
    LuaVm vm;
    REQUIRE_EQ(bind_vm(vm, {"lua_pack"}).report.bound_mods, 1);

    // Change the manifest on disk after admission: the read API returns the bytes
    // that were reviewed, never a re-execution of the new file.
    write_file(mod / "modinfo.lua",
               "luajit_plugin_pack = true\nplugin_id = \"vendor.changed\"\nversion = \"1.0.0\"\n"
               "native = { phases = \"EarlyNative\", priority = 10 }\n");
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::pack_readfile_export,
                           {"lua_pack", "modinfo.lua"}),
               1);
    REQUIRE_EQ(stack_string(vm.L, 1),
               "luajit_plugin_pack = true\nplugin_id = \"vendor.lua\"\nversion = \"1.0.0\"\n"
               "native = { phases = \"EarlyNative\", priority = 10 }\nname = \"x\"\n");
}

TEST_CASE("test_external_pack_lua_io/ambiguous_and_builtin_conflicts_refused") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_lua_io_refuse");
    auto amb = make_lua_pack(box, "amb_pack", "vendor.amb", true);
    write_file(amb / (std::string("plugin_a") + kExt), "x");
    write_file(amb / (std::string("plugin_b") + kExt), "x");
    auto builtin = make_lua_pack(box, "dummy_pack", "debug.dummy", true);
    (void)builtin;
    set_external_admission_role(true);
    LuaVm vm;
    const auto bound = bind_vm(vm, {"amb_pack", "dummy_pack"});
    REQUIRE_EQ(bound.report.bound_mods, 0);
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"amb_pack"}),
               2);
    REQUIRE_EQ(stack_string(vm.L, 2), "not_admitted");
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"dummy_pack"}),
               2);
    REQUIRE_EQ(stack_string(vm.L, 2), "not_admitted");
}

TEST_CASE("test_external_pack_lua_io/bad_arguments") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    LuaVm vm;
    lua_settop(vm.L, 0);
    lua_pushcfunction(vm.L, &ds::core_vm::detail::external_pack_root_export);
    lua_pushinteger(vm.L, 7);
    REQUIRE_EQ(lua_pcall(vm.L, 1, LUA_MULTRET, 0), 0);
    REQUIRE_EQ(stack_string(vm.L, 2), "bad_args");

    lua_settop(vm.L, 0);
    lua_pushcfunction(vm.L, &ds::core_vm::detail::pack_readfile_export);
    lua_pushstring(vm.L, "mod");
    REQUIRE_EQ(lua_pcall(vm.L, 1, LUA_MULTRET, 0), 0);
    REQUIRE_EQ(stack_string(vm.L, 2), "bad_args");
}

#if !defined(_WIN32)
TEST_CASE("test_external_pack_lua_io/symlinked_candidate_rejects_pack") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_lua_io_rejected_module");
    auto mod = make_lua_pack(box, "link_pack", "vendor.link", true);
    const auto target = mod / (std::string("real_module") + kExt);
    write_file(target, "x");
    std::error_code ec;
    fs::create_symlink(target, mod / (std::string("plugin_link") + kExt), ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    set_external_admission_role(true);
    LuaVm vm;

    // The rejected native candidate invalidates the pack; the Lua face must not be
    // admitted in its place.
    const auto bound = bind_vm(vm, {"link_pack"});
    REQUIRE_EQ(bound.report.bound_mods, 0);
    REQUIRE_EQ(bound.report.skipped.size(), 1);
    REQUIRE(bound.report.skipped.front().find("module_rejected:") != std::string::npos);
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"link_pack"}),
               2);
    REQUIRE_EQ(stack_string(vm.L, 2), "not_admitted");
}

TEST_CASE("test_external_pack_lua_io/fifo_manifest_rejected_without_blocking") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_lua_io_fifo");
    auto mod = box.mods / "fifo_pack";
    fs::create_directories(mod);
    REQUIRE_EQ(::mkfifo((mod / "modinfo.lua").c_str(), 0600), 0);
    set_external_admission_role(true);
    LuaVm vm;
    const auto bound = bind_vm(vm, {"fifo_pack"});
    REQUIRE_EQ(bound.report.bound_mods, 0);
    REQUIRE(bound.report.skipped.front().find("modinfo:") != std::string::npos);
}
#endif

TEST_CASE("test_external_pack_lua_io/root_replacement_refused_after_bind") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_lua_io_root_swap");
    auto mod = make_lua_pack(box, "lua_pack", "vendor.lua", true);
    write_file(mod / "scripts" / "ok.lua", "return 1\n");
    set_external_admission_role(true);
    LuaVm vm;
    REQUIRE_EQ(bind_vm(vm, {"lua_pack"}).report.bound_mods, 1);

    // Replace the admitted root with another directory holding an attacker file.
    const auto moved = mod.parent_path() / "lua_pack_moved";
    std::error_code ec;
    fs::rename(mod, moved, ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    fs::create_directories(mod / "scripts");
    write_file(mod / "scripts" / "ok.lua", "return 2\n");
#if !defined(_WIN32)
    fs::remove_all(mod, ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    fs::create_directory_symlink(moved, mod, ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
#endif
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::pack_readfile_export,
                           {"lua_pack", "scripts/ok.lua"}),
               2);
    REQUIRE_EQ(lua_type(vm.L, 1), LUA_TNIL);
    const auto reason = stack_string(vm.L, 2);
    REQUIRE((reason == "root_replaced" || reason == "symlink_rejected"));
}

TEST_CASE("test_external_pack_lua_io/sandbox_budget_errors_are_reported") {
    auto guard = guard_seams();
    clear_seams();
    clear_external_admission_state_for_test();
    auto box = make_sandbox("ds_ext_lua_io_budget");
    auto mod = box.mods / "slow_pack";
    fs::create_directories(mod);
    // The manifest sandbox is the only place a pack's Lua runs on the C side.
    write_file(mod / "modinfo.lua",
               "luajit_plugin_pack = true\nplugin_id = \"vendor.slow\"\nversion = \"1.0.0\"\n"
               "native = { phases = \"EarlyNative\", priority = 10 }\nwhile true do end\n");
    set_external_admission_role(true);
    LuaVm vm;
    const auto bound = bind_vm(vm, {"slow_pack"});
    REQUIRE_EQ(bound.report.bound_mods, 0);
    REQUIRE_EQ(bound.report.skipped.size(), 1);
    REQUIRE(bound.report.skipped.front().find("instruction budget exceeded") !=
            std::string::npos);
    REQUIRE_EQ(call_export(vm.L, &ds::core_vm::detail::external_pack_root_export, {"slow_pack"}),
               2);
    REQUIRE_EQ(stack_string(vm.L, 2), "not_admitted");

    write_file(mod / "modinfo.lua",
               "luajit_plugin_pack = true\nplugin_id = \"vendor.slow\"\nversion = \"1.0.0\"\n"
               "native = { phases = \"EarlyNative\", priority = 10 }\n"
               "local x = string.rep('x', 32 * 1024 * 1024)\n");
    clear_external_admission_state_for_test();
    const auto bound2 = bind_vm(vm, {"slow_pack"});
    REQUIRE_EQ(bound2.report.bound_mods, 0);
    REQUIRE_EQ(bound2.report.skipped.size(), 1);
    REQUIRE(bound2.report.skipped.front().find("not enough memory") != std::string::npos);
}
