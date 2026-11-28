#include "injector/ExternalPackLuaExports.hpp"

#include "core/ExternalPluginAdmission.hpp"
#include "core/PluginHost.hpp"
#include "injector/PluginHostRef.hpp"
#include "injector/ExternalPackLuaExports.hpp"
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
    fs::path root;
    fs::path mods;
};

Sandbox make_sandbox(const char *name) {
    Sandbox box;
    box.root = make_temp_dir(name);
    box.mods = box.root / "mods";
    fs::create_directories(box.mods);
    return box;
}

fs::path make_lua_pack(const Sandbox &box, const std::string &modname, const std::string &plugin_id,
                       bool with_lua_face) {
    auto mod = box.mods / modname;
    fs::create_directories(mod);
    // A Lua-only pack declares a state phase and ships plugin_main.lua; a pack with a
    // module declares its native face (the manifest is the module's only identity).
    std::string manifest = "luajit_plugin_pack = true\nplugin_id = \"" + plugin_id +
                           "\"\nversion = \"1.0.0\"\nname = \"x\"\n";
    if (with_lua_face) {
        manifest += "phases = { \"AfterLuaBridge\" }\n";
        write_file(mod / "plugin_main.lua", "return { id = \"" + plugin_id + "\" }\n");
    } else {
        manifest += "phases = { \"EarlyNative\" }\nnative = {}\n";
    }
    write_file(mod / "modinfo.lua", manifest);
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

// One pack in the process plan: exactly what the Injector registers after discovery.
struct PlannedPack {
    PluginHost host;
    std::string modname;
};

bool plan_pack(PlannedPack &pack, const fs::path &root, const std::string &modname,
               const std::string &plugin_id, bool has_lua_face) {
    const auto review = review_external_pack(root);
    if (!review.root_ok || !review.info.ok) {
        return false;
    }
    PluginModinfo info = review.info;
    // No current-platform module in this fixture: the Lua face is all this pack has.
    if (!resolve_phase_plan(&info, has_lua_face, /*has_module=*/false)) {
        return false;
    }
    PluginPackageSpec spec;
    spec.info = std::move(info);
    spec.root = root;
    spec.stem = external_pack_stem(plugin_id);
    spec.owner_modname = modname;
    spec.external = true;
    spec.root_id = review.root_id;
    spec.modinfo_bytes = review.modinfo_bytes;
    if (has_lua_face) {
        spec.lua_entry = root / "plugin_main.lua";
    }
    // The plan always has a native phase for a pack that ships one; a Lua-only pack
    // declares its state phase in its own manifest.
    if (!pack.host.register_package(std::move(spec))) {
        return false;
    }
    pack.modname = modname;
    ds::core_vm::detail::set_plugin_host(&pack.host);
    return true;
}

struct PlannedFixture {
    PlannedPack pack;
    ~PlannedFixture() { ds::core_vm::detail::set_plugin_host(nullptr); }
};

std::vector<const char *> pack_read_args(const std::string &modname, const std::string &rel) {
    // keeps the strings alive at the call site
    (void)modname;
    return {rel.c_str()};
}

} // namespace

TEST_CASE("test_external_pack_lua_io/unknown_pack_is_refused") {
    PlannedFixture fx;
    LuaVm vm;
    REQUIRE_EQ(call_export(vm.L, ds::core_vm::detail::pack_readfile_export,
                           {"mods/unknown", "plugin_main.lua"}),
               2);
    REQUIRE_EQ(lua_type(vm.L, 1), LUA_TNIL);
    REQUIRE_EQ(stack_string(vm.L, 2), "not_admitted");
}

TEST_CASE("test_external_pack_lua_io/tuple_and_reads_from_the_plan") {
    auto box = make_sandbox("ds_pack_io_plan");
    auto mod = make_lua_pack(box, "lua_mod", "vendor.lua", true);
    write_file(mod / "scripts" / "hello.lua", "return 42\n");
    PlannedFixture fx;
    REQUIRE(plan_pack(fx.pack, mod, "lua_mod", "vendor.lua", true));

    LuaVm vm;
    REQUIRE_EQ(call_export(vm.L, ds::core_vm::detail::external_pack_root_export, {"lua_mod"}), 4);
    REQUIRE_EQ(stack_string(vm.L, 1), ds::util::path_to_utf8_generic(fs::weakly_canonical(mod)));
    REQUIRE_EQ(stack_string(vm.L, 2), "vendor.lua");
    REQUIRE_EQ(stack_string(vm.L, 3), "vendor_lua");
    REQUIRE_EQ(lua_toboolean(vm.L, 4), 1);

    REQUIRE_EQ(call_export(vm.L, ds::core_vm::detail::pack_readfile_export,
                           {"lua_mod", "scripts/hello.lua"}),
               1);
    REQUIRE_EQ(stack_string(vm.L, 1), "return 42\n");
}

TEST_CASE("test_external_pack_lua_io/modinfo_read_uses_reviewed_bytes") {
    auto box = make_sandbox("ds_pack_io_snapshot");
    auto mod = make_lua_pack(box, "snap_mod", "vendor.snap", true);
    PlannedFixture fx;
    REQUIRE(plan_pack(fx.pack, mod, "snap_mod", "vendor.snap", true));
    const auto planned = fx.pack.host.package_for_owner("snap_mod");
    REQUIRE(planned.has_value());
    const auto reviewed = planned->modinfo_bytes;
    REQUIRE(reviewed.find("vendor.snap") != std::string::npos);

    // A later on-disk change is not what this startup reviewed.
    write_file(mod / "modinfo.lua", "luajit_plugin_pack = true\nplugin_id = \"vendor.later\"\n");
    LuaVm vm;
    REQUIRE_EQ(call_export(vm.L, ds::core_vm::detail::pack_readfile_export,
                           {"snap_mod", "modinfo.lua"}),
               1);
    REQUIRE_EQ(stack_string(vm.L, 1), reviewed);
}

TEST_CASE("test_external_pack_lua_io/root_replacement_refused_after_plan") {
    auto box = make_sandbox("ds_pack_io_swap");
    auto mod = make_lua_pack(box, "swap_mod", "vendor.swap", true);
    write_file(mod / "scripts" / "hello.lua", "ok\n");
    PlannedFixture fx;
    REQUIRE(plan_pack(fx.pack, mod, "swap_mod", "vendor.swap", true));

    // Replace the admitted root with a symlink to another directory: the identity the
    // plan reviewed is gone, and the strict reader refuses the new object (an in-place
    // directory swap can reuse the inode, a symlink cannot).
    auto other = box.mods / "swap_other";
    write_file(other / "scripts" / "hello.lua", "evil\n");
    std::error_code ec;
    fs::remove_all(mod, ec);
    fs::create_symlink(other, mod, ec);
    REQUIRE_FALSE(static_cast<bool>(ec));

    LuaVm vm;
    const int count = call_export(vm.L, ds::core_vm::detail::pack_readfile_export,
                                 {"swap_mod", "scripts/hello.lua"});
    REQUIRE_EQ(count, 2);
    REQUIRE_EQ(lua_type(vm.L, 1), LUA_TNIL);
    REQUIRE_FALSE(stack_string(vm.L, 2).empty());
}

TEST_CASE("test_external_pack_lua_io/bad_arguments") {
    PlannedFixture fx;
    LuaVm vm;
    lua_settop(vm.L, 0);
    lua_pushcfunction(vm.L, ds::core_vm::detail::pack_readfile_export);
    lua_pushinteger(vm.L, 7);
    lua_pushstring(vm.L, "x");
    REQUIRE_EQ(lua_pcall(vm.L, 2, LUA_MULTRET, 0), 0);
    REQUIRE_EQ(lua_type(vm.L, 1), LUA_TNIL);
    REQUIRE_EQ(stack_string(vm.L, 2), "bad_args");
}

#if !defined(_WIN32)
TEST_CASE("test_external_pack_lua_io/symlinked_file_rejected") {
    auto box = make_sandbox("ds_pack_io_symlink");
    auto mod = make_lua_pack(box, "link_mod", "vendor.link", true);
    write_file(mod / "outside.lua", "outside\n");
    std::error_code ec;
    fs::create_symlink(mod / "outside.lua", mod / "link.lua", ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    PlannedFixture fx;
    REQUIRE(plan_pack(fx.pack, mod, "link_mod", "vendor.link", true));

    LuaVm vm;
    REQUIRE_EQ(call_export(vm.L, ds::core_vm::detail::pack_readfile_export,
                           {"link_mod", "link.lua"}),
               2);
    REQUIRE_EQ(lua_type(vm.L, 1), LUA_TNIL);
}

TEST_CASE("test_external_pack_lua_io/fifo_manifest_rejected_without_blocking") {
    auto box = make_sandbox("ds_pack_io_fifo");
    auto mod = box.mods / "fifo_mod";
    fs::create_directories(mod);
    REQUIRE_EQ(mkfifo((mod / "modinfo.lua").c_str(), 0600), 0);
    const auto review = review_external_pack(mod);
    REQUIRE_FALSE(review.info.ok);
}
#endif
