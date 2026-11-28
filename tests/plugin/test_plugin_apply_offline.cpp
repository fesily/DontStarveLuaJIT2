// Offline apply pipeline tests with injected HTTP (no network).
#include "plugins/plugin_manager/PluginApply.hpp"
#include "plugins/plugin_manager/PluginHash.hpp"
#include "plugins/plugin_manager/PluginHttp.hpp"
#include "plugins/plugin_manager/PluginPinConfig.hpp"
#include "plugins/plugin_manager/PluginZipExtract.hpp"

#include "core/PluginModuleAbi.hpp"

#include <nlohmann/json.hpp>

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include <zip.h>
#include <doctest/doctest.h>

namespace fs = std::filesystem;
using namespace ds::plugin_manager;
using ds::plugin::PlanAction;
using ds::plugin::PluginPinConfig;
using ds::plugin::defaults;

static std::unordered_map<std::string, std::string> g_http_map;
static int g_http_hits = 0;

static bool mock_http_get(std::string_view url, int /*timeout_ms*/, std::string *body,
                          std::string *err) {
    ++g_http_hits;
    const std::string key(url);
    auto it = g_http_map.find(key);
    if (it == g_http_map.end()) {
        // Also try matching by suffix for proxy-wrapped URLs.
        for (const auto &kv : g_http_map) {
            if (key.size() >= kv.first.size() &&
                key.compare(key.size() - kv.first.size(), kv.first.size(), kv.first) == 0) {
                if (body) {
                    *body = kv.second;
                }
                return true;
            }
        }
        if (err) {
            *err = "mock_http: not found: " + key;
        }
        return false;
    }
    if (body) {
        *body = it->second;
    }
    return true;
}

// Installs the mock transport together with its URL map and hit counter for one
// case, and removes them again on scope exit. A failing REQUIRE used to leave the
// override installed for every later case in the process.
class ScopedMockHttp {
public:
    ScopedMockHttp() {
        g_http_map.clear();
        g_http_hits = 0;
        set_http_get_override(&mock_http_get);
    }
    ~ScopedMockHttp() {
        set_http_get_override(nullptr);
        g_http_map.clear();
        g_http_hits = 0;
    }
    ScopedMockHttp(const ScopedMockHttp &) = delete;
    ScopedMockHttp &operator=(const ScopedMockHttp &) = delete;
};

// Removes a case's scratch tree on scope exit (the tail remove_all was skipped
// once an assertion threw).
class TempDirGuard {
public:
    explicit TempDirGuard(const fs::path &dir) : dir_(dir) {}
    ~TempDirGuard() {
        std::error_code ec;
        fs::remove_all(dir_, ec);
    }
    TempDirGuard(const TempDirGuard &) = delete;
    TempDirGuard &operator=(const TempDirGuard &) = delete;

private:
    fs::path dir_;
};

static fs::path make_temp_dir(const char *tag) {
    std::error_code ec;
    auto base = fs::temp_directory_path(ec) / (std::string("ds_t8_apply_") + tag);
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);
    return base;
}

static std::string read_bytes(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    REQUIRE(in.is_open());
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

static std::string build_zip_bytes(const std::vector<std::pair<std::string, std::string>> &entries) {
    const auto dir = make_temp_dir("zipbuild");
    const auto zip_path = dir / "a.zip";
    int zerr = 0;
    // Discard the archive if an assertion aborts the builder before zip_close().
    struct ZipDiscard {
        void operator()(zip_t *za) const { zip_discard(za); }
    };
    std::unique_ptr<zip_t, ZipDiscard> za(
        zip_open(zip_path.string().c_str(), ZIP_CREATE | ZIP_TRUNCATE, &zerr));
    REQUIRE(za);
    for (const auto &e : entries) {
        void *copy = malloc(e.second.size() ? e.second.size() : 1);
        REQUIRE(copy);
        if (!e.second.empty()) {
            memcpy(copy, e.second.data(), e.second.size());
        }
        zip_source_t *src = zip_source_buffer(za.get(), copy, e.second.size(), 1);
        if (!src) {
            free(copy); // the archive did not take ownership
        }
        REQUIRE(src);
        REQUIRE_GE(zip_file_add(za.get(), e.first.c_str(), src, ZIP_FL_ENC_UTF_8), 0);
    }
    REQUIRE_EQ(zip_close(za.release()), 0);
    auto bytes = read_bytes(zip_path);
    std::error_code ec;
    fs::remove_all(dir, ec);
    return bytes;
}

// The catalogue this build accepts: schema 2 (identity lives in modinfo.lua) and
// this module ABI. Anything else is refused before a single byte is downloaded.
static nlohmann::json catalogue_root(const std::string &release_tag) {
    nlohmann::json manifest;
    manifest["schema_version"] = 2;
    manifest["abi_version"] = DS_PLUGIN_ABI_VERSION;
    manifest["repo"] = "fesily/DontStarveLuaJIT2";
    manifest["release_tag"] = release_tag;
    return manifest;
}

// The package manifest inside the zip: the only identity a downloaded package has.
static std::string modinfo_lua(const std::string &plugin_id, const std::string &version,
                              const std::string &stamp) {
    std::string text = "plugin_id = \"" + plugin_id + "\"\n";
    text += "version = \"" + version + "\"\n";
    text += "phases = { \"EarlyNative\" }\n";
    text += "native = {}\n";
    if (!stamp.empty()) {
        text += "plugin_build_config = \"" + stamp + "\"\n";
    }
    return text;
}

static std::string module_file_name() {
#if defined(_WIN32)
    return "plugin_dummy.dll";
#else
    return "plugin_dummy.so";
#endif
}

TEST_CASE("test_plugin_apply_offline/channel_cache_and_lookup") {
    nlohmann::json manifest = catalogue_root("v9.9.9");
    manifest["plugins"] = nlohmann::json::array();
    nlohmann::json plug;
    plug["id"] = "debug.dummy";
    plug["version"] = "1.2.3";
    nlohmann::json win;
    win["available"] = true;
    win["asset"] = "plugin_dummy-1.2.3-windows.zip";
    win["sha256"] = "deadbeef";
    win["module"] = "plugin_dummy.dll";
    win["files"] = nlohmann::json::array({"plugin_dummy.dll", "modinfo.lua"});
    win["package"] = "plugin_dummy";
    win["build_config"] = kBuildConfigAny;
    nlohmann::json linux_slot;
    linux_slot["available"] = true;
    linux_slot["asset"] = "plugin_dummy-1.2.3-linux.zip";
    linux_slot["sha256"] = "cafebabe";
    linux_slot["module"] = "plugin_dummy.so";
    linux_slot["files"] = nlohmann::json::array({"plugin_dummy.so", "modinfo.lua"});
    linux_slot["package"] = "plugin_dummy";
    linux_slot["build_config"] = kBuildConfigAny;
    plug["platforms"]["windows"] = win;
    plug["platforms"]["linux"] = linux_slot;
    manifest["plugins"].push_back(plug);

    auto cache = channel_cache_from_manifest(manifest);
    REQUIRE_EQ(cache.size(), 1);
    REQUIRE_EQ(cache["debug.dummy"], "1.2.3");

    std::string err;
    auto asset = lookup_manifest_asset(manifest, "debug.dummy", current_platform_key(), &err);
    REQUIRE(asset.has_value());
    REQUIRE(asset->id == "debug.dummy");
    REQUIRE(asset->version == "1.2.3");
    REQUIRE_FALSE(asset->asset.empty());
    REQUIRE_FALSE(asset->module.empty());
    REQUIRE_EQ(asset->package, "plugin_dummy");
    REQUIRE_EQ(asset->build_config, kBuildConfigAny);
    printf("PASS: channel_cache_and_lookup (platform=%s module=%s)\n",
           current_platform_key().c_str(), asset->module.c_str());
}

TEST_CASE("test_plugin_apply_offline/incompatible_catalogue_refused") {
    // Schema 1 is the pre-switch catalogue (identity sidecars); a different ABI means
    // modules this build cannot load. Both are refused with one message.
    for (const char *variant : {"schema", "abi"}) {
        nlohmann::json manifest = catalogue_root("v1");
        if (std::strcmp(variant, "schema") == 0) {
            manifest["schema_version"] = 1;
        } else {
            manifest["abi_version"] = "1";
        }
        manifest["plugins"] = nlohmann::json::array();
        std::string err;
        auto asset = lookup_manifest_asset(manifest, "debug.dummy", current_platform_key(), &err);
        REQUIRE_FALSE(asset.has_value());
        REQUIRE_NE(err.find("incompatible plugin catalog"), std::string::npos);
    }
}

TEST_CASE("test_plugin_apply_offline/apply_plan_with_mock_http") {
    ScopedMockHttp mock;
    g_http_map.clear();
    g_http_hits = 0;

    const std::string module_name = module_file_name();
    const std::string module_bytes = "MZ-PLUGIN-BYTES-v2";
    const std::string digest = sha256_hex(module_bytes);
    const std::string zip_bytes = build_zip_bytes(
        {{module_name, module_bytes},
         {"modinfo.lua", modinfo_lua("debug.dummy", "2.0.0", DS_PLUGIN_BUILD_CONFIG)}});

    const std::string platform = current_platform_key();
    const std::string asset_name = "plugin_dummy-2.0.0-" + platform + ".zip";
    const std::string tag = "v2.0.0";
    const std::string direct_asset =
        "https://github.com/fesily/DontStarveLuaJIT2/releases/download/" + tag + "/" + asset_name;
    g_http_map[direct_asset] = zip_bytes;

    nlohmann::json manifest = catalogue_root(tag);
    manifest["plugins"] = nlohmann::json::array();
    nlohmann::json plug;
    plug["id"] = "debug.dummy";
    plug["version"] = "2.0.0";
    plug["platforms"] = nlohmann::json::object();
    nlohmann::json slot;
    slot["available"] = true;
    slot["asset"] = asset_name;
    slot["sha256"] = digest;
    slot["module"] = module_name;
    slot["files"] = nlohmann::json::array({module_name, "modinfo.lua"});
    slot["package"] = "plugin_dummy";
    slot["build_config"] = DS_PLUGIN_BUILD_CONFIG;
    plug["platforms"][platform] = slot;
    manifest["plugins"].push_back(plug);

    PluginPinConfig cfg = defaults();
    cfg.release_tag = tag;
    cfg.prefer_proxy = "never";

    const auto plugins_dir = make_temp_dir("plugins");
    TempDirGuard plugins_cleanup(plugins_dir);
    PlanAction action;
    action.id = "debug.dummy";
    action.from = "1.0.0";
    action.to = "2.0.0";
    action.reason = "version_mismatch";

    auto result = apply_plan(cfg, manifest, {action}, plugins_dir, "");
    REQUIRE_EQ(result.succeeded, 1);
    REQUIRE_EQ(result.attempted, 1);
    // Package layout is the only supported install target.
    const auto pkg_dir = plugins_dir / "plugin_dummy";
    REQUIRE(fs::exists(pkg_dir / module_name));
    REQUIRE_EQ(read_bytes(pkg_dir / module_name), module_bytes);
    REQUIRE(fs::exists(pkg_dir / "modinfo.lua"));
    REQUIRE_FALSE(fs::exists(pkg_dir / "plugin_dummy.meta.json"));
    REQUIRE_FALSE(fs::exists(plugins_dir / module_name));
    REQUIRE_GE(g_http_hits, 1);

    // Bad sha256 fails and leaves no package behind.
    g_http_map.clear();
    g_http_hits = 0;
    g_http_map[direct_asset] = zip_bytes;
    slot["sha256"] = std::string(64, '0');
    plug["platforms"][platform] = slot;
    manifest["plugins"] = nlohmann::json::array({plug});
    std::error_code ec;
    fs::remove_all(plugins_dir, ec);
    fs::create_directories(plugins_dir, ec);
    result = apply_plan(cfg, manifest, {action}, plugins_dir, "");
    REQUIRE_EQ(result.succeeded, 0);
    REQUIRE_FALSE(result.last_error.empty());
    REQUIRE_NE(result.last_error.find("sha256"), std::string::npos);
}

TEST_CASE("test_plugin_apply_offline/modinfo_mismatch_leaves_target_untouched") {
    // The zip's own manifest disagrees with the catalogue: nothing is installed, and an
    // already-installed package keeps its module AND its manifest bytes.
    ScopedMockHttp mock;
    g_http_map.clear();
    g_http_hits = 0;
    const std::string module_name = module_file_name();
    const std::string module_bytes = "MZ-NEW-BYTES";
    const std::string digest = sha256_hex(module_bytes);
    const std::string platform = current_platform_key();
    const std::string tag = "v2.0.0";
    const std::string asset_name = "plugin_dummy-2.0.0-" + platform + ".zip";
    // Declares a different version than the catalogue slot.
    const std::string zip_bytes = build_zip_bytes(
        {{module_name, module_bytes},
         {"modinfo.lua", modinfo_lua("debug.dummy", "2.0.1", DS_PLUGIN_BUILD_CONFIG)}});
    g_http_map["https://github.com/fesily/DontStarveLuaJIT2/releases/download/" + tag + "/" +
               asset_name] = zip_bytes;

    nlohmann::json manifest = catalogue_root(tag);
    nlohmann::json plug;
    plug["id"] = "debug.dummy";
    plug["version"] = "2.0.0";
    nlohmann::json slot;
    slot["available"] = true;
    slot["asset"] = asset_name;
    slot["sha256"] = digest;
    slot["module"] = module_name;
    slot["files"] = nlohmann::json::array({module_name, "modinfo.lua"});
    slot["package"] = "plugin_dummy";
    slot["build_config"] = DS_PLUGIN_BUILD_CONFIG;
    plug["platforms"][platform] = slot;
    manifest["plugins"] = nlohmann::json::array({plug});

    PluginPinConfig cfg = defaults();
    cfg.release_tag = tag;
    cfg.prefer_proxy = "never";
    PlanAction action;
    action.id = "debug.dummy";
    action.from = "1.0.0";
    action.to = "2.0.0";
    action.reason = "version_mismatch";

    const auto plugins_dir = make_temp_dir("plugins_mismatch");
    TempDirGuard plugins_cleanup(plugins_dir);
    const std::string installed_manifest =
        modinfo_lua("debug.dummy", "1.0.0", DS_PLUGIN_BUILD_CONFIG);
    fs::create_directories(plugins_dir / "plugin_dummy");
    std::ofstream(plugins_dir / "plugin_dummy" / module_name, std::ios::binary) << "OLD-BYTES";
    std::ofstream(plugins_dir / "plugin_dummy" / "modinfo.lua", std::ios::binary)
        << installed_manifest;

    const auto result = apply_plan(cfg, manifest, {action}, plugins_dir, "");
    REQUIRE_EQ(result.succeeded, 0);
    REQUIRE_EQ(result.attempted, 1);
    REQUIRE_NE(result.last_error.find("modinfo mismatch for debug.dummy"), std::string::npos);
    REQUIRE_EQ(read_bytes(plugins_dir / "plugin_dummy" / module_name), "OLD-BYTES");
    REQUIRE_EQ(read_bytes(plugins_dir / "plugin_dummy" / "modinfo.lua"), installed_manifest);
}

TEST_CASE("test_plugin_apply_offline/fetch_manifest_mock") {
    ScopedMockHttp mock;
    g_http_map.clear();
    const std::string tag = "v3.1.4";
    const std::string manifest_url =
        "https://github.com/fesily/DontStarveLuaJIT2/releases/download/" + tag +
        "/plugin-assets.json";
    const std::string body = "{\"schema_version\":2,\"abi_version\":\"" +
                             std::string(DS_PLUGIN_ABI_VERSION) +
                             "\",\"release_tag\":\"v3.1.4\",\"plugins\":[{\"id\":\"a\","
                             "\"version\":\"1\"}]}";
    g_http_map[manifest_url] = body;

    PluginPinConfig cfg = defaults();
    cfg.release_tag = tag;
    cfg.prefer_proxy = "never";
    std::string err;
    auto man = fetch_plugins_manifest(cfg, tag, &err);
    REQUIRE(man.has_value());
    REQUIRE_EQ((*man)["release_tag"], "v3.1.4");
    auto cache = channel_cache_from_manifest(*man);
    REQUIRE_EQ(cache["a"], "1");

    // resolve uses explicit arg
    auto t = resolve_release_tag(cfg, "v9", &err);
    REQUIRE(t.has_value());
    REQUIRE_EQ(*t, "v9");
}

TEST_CASE("test_plugin_apply_offline/install_package_only") {
    // Installs are always package-relative: <plugins>/<package>/<member>.
    const auto staging = make_temp_dir("stage");
    TempDirGuard staging_cleanup(staging);
    const auto plugins = make_temp_dir("plug");
    TempDirGuard plugins_cleanup(plugins);
    std::ofstream(staging / "script_face.lua", std::ios::binary) << "LUA";
    {
        std::ofstream out(staging / "plugin_x.dll", std::ios::binary);
        out << "DATA";
    }
    bool pending = false;
    std::string err;
    REQUIRE(install_extracted_files(staging, plugins, "plugin_x", {"plugin_x.dll"}, &pending, &err));
    REQUIRE_FALSE(pending);
    REQUIRE_EQ(read_bytes(plugins / "plugin_x" / "plugin_x.dll"), "DATA");
    REQUIRE_FALSE(fs::exists(plugins / "plugin_x.dll")); // never flat

    // Safe replace: existing live content is not wiped before new bytes land.
    {
        std::ofstream out(staging / "plugin_x.dll", std::ios::binary | std::ios::trunc);
        out << "NEWDATA";
    }
    REQUIRE(install_extracted_files(staging, plugins, "plugin_x", {"plugin_x.dll"}, &pending, &err));
    REQUIRE_EQ(read_bytes(plugins / "plugin_x" / "plugin_x.dll"), "NEWDATA");

    // Unsafe package dir / members rejected at install.
    REQUIRE_FALSE(install_extracted_files(staging, plugins, "../evil", {"plugin_x.dll"}, &pending, &err));
    REQUIRE_NE(err.find("unsafe package"), std::string::npos);
    REQUIRE_FALSE(install_extracted_files(staging, plugins, "plugin_x", {"../evil.dll"}, &pending, &err));
    REQUIRE_NE(err.find("unsafe"), std::string::npos);
    REQUIRE_FALSE(install_extracted_files(staging, plugins, "plugin_x", {"/abs.lua"}, &pending, &err));
}

TEST_CASE("test_plugin_apply_offline/reject_pathlike_module_and_files") {
    const nlohmann::json manifest = nlohmann::json::parse(R"({
      "schema_version": 2,
      "abi_version": "3",
      "plugins": [
        {
          "id": "evil.path",
          "version": "1.0.0",
          "platforms": {
            "windows": {
              "available": true,
              "asset": "x.zip",
              "sha256": "00",
              "module": "../evil.dll",
              "files": ["plugin_ok.dll"],
              "package": "plugin_ok",
              "build_config": "Debug"
            },
            "linux": {
              "available": true,
              "asset": "x.zip",
              "sha256": "00",
              "module": "../evil.so",
              "files": ["plugin_ok.so"],
              "package": "plugin_ok",
              "build_config": "Debug"
            },
            "macos": {
              "available": true,
              "asset": "x.zip",
              "sha256": "00",
              "module": "../evil.dylib",
              "files": ["plugin_ok.dylib"],
              "package": "plugin_ok",
              "build_config": "Debug"
            }
          }
        }
      ]
    })");
    std::string err;
    auto asset = lookup_manifest_asset(manifest, "evil.path", current_platform_key(), &err);
    REQUIRE_FALSE(asset.has_value());
    // Path-like module: rejected (package inferred from the stem fails the segment check,
    // or the module fails the relative-member check).
    REQUIRE_NE(err.find("unsafe"), std::string::npos);

    // Nested files[] without a package field: the release is clearly packaged, so the
    // module stem is used as the package dir (see test_package_layout_install).
    nlohmann::json man2 = nlohmann::json::parse(R"({
      "schema_version": 2,
      "abi_version": "3",
      "plugins": [{
        "id": "evil.files",
        "version": "1.0.0",
        "platforms": {
          "windows": {
            "available": true,
            "asset": "x.zip",
            "sha256": "00",
            "module": "plugin_ok.dll",
            "files": ["plugin_ok.dll", "modinfo.lua", "subdir/nested.dll"],
            "package": "plugin_ok",
            "build_config": "Debug"
          },
          "linux": {
            "available": true,
            "asset": "x.zip",
            "sha256": "00",
            "module": "plugin_ok.so",
            "files": ["plugin_ok.so", "modinfo.lua", "subdir/nested.so"],
            "package": "plugin_ok",
            "build_config": "Debug"
          },
          "macos": {
            "available": true,
            "asset": "x.zip",
            "sha256": "00",
            "module": "plugin_ok.dylib",
            "files": ["plugin_ok.dylib", "modinfo.lua", "subdir/nested.dylib"],
            "package": "plugin_ok",
            "build_config": "Debug"
          }
        }
      }]
    })");
    err.clear();
    asset = lookup_manifest_asset(man2, "evil.files", current_platform_key(), &err);
    REQUIRE(asset.has_value());
    REQUIRE(asset->package == "plugin_ok"); // explicit package dir, nested member kept
    REQUIRE(asset->files.size() == 3);

    // Traversal attempts are still rejected (absolute members / escaping package dirs).
    nlohmann::json man3 = nlohmann::json::parse(R"({
      "schema_version": 2,
      "abi_version": "3",
      "plugins": [{
        "id": "evil.escape",
        "version": "1.0.0",
        "platforms": {
          "windows": {"available": true, "asset": "x.zip", "sha256": "00",
                      "module": "plugin_ok.dll", "files": ["../../escape.dll"],
                      "package": "plugin_ok", "build_config": "Debug"},
          "linux": {"available": true, "asset": "x.zip", "sha256": "00",
                    "module": "plugin_ok.so", "files": ["../../escape.so"],
                    "package": "plugin_ok", "build_config": "Debug"},
          "macos": {"available": true, "asset": "x.zip", "sha256": "00",
                    "module": "plugin_ok.dylib", "files": ["../../escape.dylib"],
                    "package": "plugin_ok", "build_config": "Debug"}
        }
      }]
    })");
    err.clear();
    asset = lookup_manifest_asset(man3, "evil.escape", current_platform_key(), &err);
    REQUIRE_FALSE(asset.has_value());
    REQUIRE_NE(err.find("unsafe files"), std::string::npos);

    nlohmann::json man4 = nlohmann::json::parse(R"({
      "schema_version": 2,
      "abi_version": "3",
      "plugins": [{
        "id": "evil.pkg",
        "version": "1.0.0",
        "platforms": {
          "windows": {"available": true, "asset": "x.zip", "sha256": "00",
                      "module": "plugin_ok.dll", "files": ["plugin_ok.dll"],
                      "package": "../evil", "build_config": "Debug"},
          "linux": {"available": true, "asset": "x.zip", "sha256": "00",
                    "module": "plugin_ok.so", "files": ["plugin_ok.so"],
                    "package": "../evil", "build_config": "Debug"},
          "macos": {"available": true, "asset": "x.zip", "sha256": "00",
                    "module": "plugin_ok.dylib", "files": ["plugin_ok.dylib"],
                    "package": "../evil", "build_config": "Debug"}
        }
      }]
    })");
    err.clear();
    asset = lookup_manifest_asset(man4, "evil.pkg", current_platform_key(), &err);
    REQUIRE_FALSE(asset.has_value());
    REQUIRE_NE(err.find("unsafe package"), std::string::npos);

    // Module must be <package><ext> — the loader only looks for plugins/<pkg>/<pkg>.<ext>.
    nlohmann::json man5 = nlohmann::json::parse(R"({
      "schema_version": 2,
      "abi_version": "3",
      "plugins": [{
        "id": "evil.mismatch",
        "version": "1.0.0",
        "platforms": {
          "windows": {"available": true, "asset": "x.zip", "sha256": "00",
                      "module": "other.dll", "files": ["other.dll"], "package": "plugin_ok",
                      "build_config": "Debug"},
          "linux": {"available": true, "asset": "x.zip", "sha256": "00",
                    "module": "other.so", "files": ["other.so"], "package": "plugin_ok",
                    "build_config": "Debug"},
          "macos": {"available": true, "asset": "x.zip", "sha256": "00",
                    "module": "other.dylib", "files": ["other.dylib"], "package": "plugin_ok",
                    "build_config": "Debug"}
        }
      }]
    })");
    err.clear();
    asset = lookup_manifest_asset(man5, "evil.mismatch", current_platform_key(), &err);
    REQUIRE_FALSE(asset.has_value());
    REQUIRE_NE(err.find("must be <package><ext>"), std::string::npos);
}

TEST_CASE("test_plugin_apply_offline/reject_foreign_platform") {
    // Manifest only has a different platform than current → fail, no fallback.
    const std::string foreign =
#if defined(_WIN32)
        "linux";
#elif defined(__APPLE__)
        "windows";
#else
        "windows";
#endif
    nlohmann::json manifest = catalogue_root("v1.0.0");
    manifest["plugins"] = nlohmann::json::array();
    nlohmann::json plug;
    plug["id"] = "only.foreign";
    plug["version"] = "1.0.0";
    plug["platforms"] = nlohmann::json::object();
    nlohmann::json slot;
    slot["available"] = true;
    slot["asset"] = "plugin_x.zip";
    slot["sha256"] = "00";
    slot["module"] = "plugin_x.so";
    slot["files"] = nlohmann::json::array({"plugin_x.so", "modinfo.lua"});
    slot["package"] = "plugin_x";
    slot["build_config"] = DS_PLUGIN_BUILD_CONFIG;
    plug["platforms"][foreign] = slot;
    manifest["plugins"].push_back(plug);

    std::string err;
    auto asset = lookup_manifest_asset(manifest, "only.foreign", current_platform_key(), &err);
    REQUIRE_FALSE(asset.has_value());
    REQUIRE_NE(err.find("platform"), std::string::npos);
    REQUIRE_NE(err.find("missing"), std::string::npos);

    // available:false for current platform also fails.
    plug["platforms"] = nlohmann::json::object();
    slot["module"] = "plugin_x.dll";
    slot["files"] = nlohmann::json::array({"plugin_x.dll", "modinfo.lua"});
    slot["available"] = false;
    plug["platforms"][current_platform_key()] = slot;
    manifest["plugins"] = nlohmann::json::array({plug});
    err.clear();
    asset = lookup_manifest_asset(manifest, "only.foreign", current_platform_key(), &err);
    REQUIRE_FALSE(asset.has_value());
    REQUIRE_NE(err.find("unavailable"), std::string::npos);
}

TEST_CASE("test_plugin_apply_offline/http_body_size_cap_constant") {
    // Cap is exposed for transport paths; mock override bypasses platform GET.
    REQUIRE_EQ(kMaxHttpBodyBytes, 64ull * 1024ull * 1024ull);
    // Document expected error substring used by WinHTTP/curl bound paths.
    const std::string sample_err =
        "http_get: response exceeds " + std::to_string(kMaxHttpBodyBytes) + " bytes";
    REQUIRE_NE(sample_err.find("exceeds"), std::string::npos);
}

TEST_CASE("test_plugin_apply_offline/apply_requires_nonempty_files") {
    ScopedMockHttp mock;
    g_http_map.clear();
    g_http_hits = 0;

    const std::string module_name =
#if defined(_WIN32)
        "plugin_dummy.dll";
#else
        "plugin_dummy.so";
#endif
    const std::string module_bytes = "MZ-PLUGIN-BYTES-nofiles";
    const std::string digest = sha256_hex(module_bytes);
    const std::string zip_bytes = build_zip_bytes({{module_name, module_bytes}});

    const std::string platform = current_platform_key();
    const std::string asset_name = "plugin_dummy-9.0.0-" + platform + ".zip";
    const std::string tag = "v9.0.0";
    const std::string direct_asset =
        "https://github.com/fesily/DontStarveLuaJIT2/releases/download/" + tag + "/" + asset_name;
    g_http_map[direct_asset] = zip_bytes;

    nlohmann::json manifest = catalogue_root(tag);
    nlohmann::json plug;
    plug["id"] = "debug.dummy";
    plug["version"] = "9.0.0";
    nlohmann::json slot;
    slot["available"] = true;
    slot["asset"] = asset_name;
    slot["sha256"] = digest;
    slot["module"] = module_name;
    slot["package"] = "plugin_dummy";
    slot["build_config"] = DS_PLUGIN_BUILD_CONFIG;
    // Intentionally omit files[] — the catalogue must list the module + modinfo.lua.
    plug["platforms"] = nlohmann::json::object();
    plug["platforms"][platform] = slot;
    manifest["plugins"] = nlohmann::json::array({plug});

    PluginPinConfig cfg = defaults();
    cfg.release_tag = tag;
    cfg.prefer_proxy = "never";

    const auto plugins_dir = make_temp_dir("plugins_nofiles");
    TempDirGuard plugins_cleanup(plugins_dir);
    PlanAction action;
    action.id = "debug.dummy";
    action.from = "1.0.0";
    action.to = "9.0.0";
    action.reason = "version_mismatch";

    auto result = apply_plan(cfg, manifest, {action}, plugins_dir, "");
    REQUIRE_EQ(result.succeeded, 0);
    REQUIRE_EQ(result.attempted, 1);
    REQUIRE_FALSE(result.last_error.empty());
    REQUIRE_NE(result.last_error.find("files[]"), std::string::npos);
    REQUIRE_FALSE(fs::exists(plugins_dir / module_name));
}

// Compatibility classes (not exact names): Debug is isolated on MSVC, the Release
// family is interchangeable, POSIX has no such split. This is the predicate the
// install gate uses, so a Release asset is NOT refused in a RelWithDebInfo tree.
TEST_CASE("test_plugin_apply_offline/build_config_compatibility_classes") {
    using ds::plugin_manager::build_config_compatible;
    // Unconstrained sides always pass (legacy manifests / ad-hoc builds).
    REQUIRE(build_config_compatible("", "Debug"));
    REQUIRE(build_config_compatible("Release", ""));
    REQUIRE(build_config_compatible("any", "Debug"));
    REQUIRE(build_config_compatible("Debug", "any"));
    // Release family is mutually compatible on every platform.
    REQUIRE(build_config_compatible("Release", "RelWithDebInfo"));
    REQUIRE(build_config_compatible("MinSizeRel", "Release"));
    REQUIRE(build_config_compatible("RelWithDebInfo", "RelWithDebInfo"));
#if defined(_WIN32)
    // MSVC: debug CRT + iterator-debug level make Debug a separate ABI.
    REQUIRE_FALSE(build_config_compatible("Debug", "RelWithDebInfo"));
    REQUIRE_FALSE(build_config_compatible("Release", "Debug"));
    REQUIRE_EQ(!build_config_compatible("Debug", "Debug"), false);
    REQUIRE(build_config_compatible("Debug", "Debug"));
#else
    // POSIX: one libstdc++/libc++ ABI — the axis does not exist.
    REQUIRE(build_config_compatible("Debug", "Release"));
    REQUIRE(build_config_compatible("RelWithDebInfo", "Debug"));
#endif
}

// Build-configuration stamp: assets stamped with another configuration must be refused
// before any download; matching/absent/"any" stamps stay installable.
TEST_CASE("test_plugin_apply_offline/build_config_stamp_matrix") {
    ScopedMockHttp mock;

    const std::string module_name = module_file_name();
    const std::string module_bytes = "MZ-PLUGIN-STAMP";
    const std::string digest = sha256_hex(module_bytes);
    const std::string platform = current_platform_key();
    const std::string tag = "v2.0.0";
    const std::string asset_name = "plugin_dummy-2.0.0-" + platform + ".zip";
    const std::string direct_asset =
        "https://github.com/fesily/DontStarveLuaJIT2/releases/download/" + tag + "/" + asset_name;

    // The catalogue slot and the package's own manifest carry the same stamp; the
    // test varies that stamp per case.
    auto make_manifest_and_zip = [&](const std::string &stamp, bool include_stamp) {
        const std::string zip = build_zip_bytes(
            {{module_name, module_bytes},
             {"modinfo.lua", modinfo_lua("debug.dummy", "2.0.0", include_stamp ? stamp : "")}});
        nlohmann::json manifest = catalogue_root(tag);
        nlohmann::json plug;
        plug["id"] = "debug.dummy";
        plug["version"] = "2.0.0";
        nlohmann::json slot;
        slot["available"] = true;
        slot["asset"] = asset_name;
        slot["sha256"] = digest;
        slot["module"] = module_name;
        slot["files"] = nlohmann::json::array({module_name, "modinfo.lua"});
        slot["package"] = "plugin_dummy";
        if (include_stamp) {
            slot["build_config"] = stamp;
        }
        plug["platforms"][platform] = slot;
        manifest["plugins"] = nlohmann::json::array({plug});
        return std::pair<nlohmann::json, std::string>{manifest, zip};
    };

    PlanAction action;
    action.id = "debug.dummy";
    action.from = "1.0.0";
    action.to = "2.0.0";
    action.reason = "version_mismatch";

    PluginPinConfig cfg = defaults();
    cfg.release_tag = tag;
    cfg.prefer_proxy = "never";

    struct Case {
        const char *name;
        bool include_stamp;
        const char *stamp;
        bool expect_install;
    };
    // This test binary is stamped with Debug (see tests/CMakeLists.txt). The refusal
    // only exists where build_config_compatible has an ABI split (MSVC debug CRT):
    // on POSIX any stamp pair is compatible (see test_build_config_compatibility_classes).
    const Case cases[] = {
        {"matching", true, DS_PLUGIN_BUILD_CONFIG, true},
        {"any", true, kBuildConfigAny, true},
#if defined(_WIN32)
        {"mismatch", true, "RelWithDebInfo", false},
#else
        {"mismatch", true, "RelWithDebInfo", true},
#endif
    };

    for (const auto &c : cases) {
        g_http_map.clear();
        g_http_hits = 0;
        auto [manifest, zip] = make_manifest_and_zip(c.stamp, c.include_stamp);
        g_http_map[direct_asset] = zip;
        const auto plugins_dir = make_temp_dir("stamp");

        const auto result = apply_plan(cfg, manifest, {action}, plugins_dir, "");
        if (c.expect_install) {
            REQUIRE_EQ(result.succeeded, 1);
            REQUIRE_EQ(result.refused, 0);
            REQUIRE(fs::exists(plugins_dir / "plugin_dummy" / module_name));
            REQUIRE_EQ(read_bytes(plugins_dir / "plugin_dummy" / module_name), module_bytes);
            REQUIRE_GE(g_http_hits, 1);
        } else {
            REQUIRE_EQ(result.succeeded, 0);
            REQUIRE_EQ(result.refused, 1);
            REQUIRE_EQ(result.attempted, 1);
            REQUIRE(result.last_error.empty()); // refusal is not an error
            REQUIRE_FALSE(fs::exists(plugins_dir / "plugin_dummy" / module_name)); // nothing installed
            REQUIRE_EQ(g_http_hits, 0);                      // refused before the download
        }
        printf("PASS: build_config_%s\n", c.name);
    }

    // A catalogue slot without the stamp is malformed: identity/ABI is not guessable.
    {
        auto [manifest, zip] = make_manifest_and_zip(DS_PLUGIN_BUILD_CONFIG, false);
        std::string err;
        auto asset = lookup_manifest_asset(manifest, "debug.dummy", platform, &err);
        REQUIRE_FALSE(asset.has_value());
        REQUIRE_NE(err.find("build_config"), std::string::npos);
    }

    // Mixed plan accounting: attempted == succeeded + refused for a stamped asset.
    g_http_map.clear();
    g_http_hits = 0;
    {
        auto [manifest, zip] = make_manifest_and_zip("RelWithDebInfo", true);
        g_http_map[direct_asset] = zip;
        const auto plugins_dir = make_temp_dir("stamp_mixed");
        const auto result = apply_plan(cfg, manifest, {action}, plugins_dir, "");
#if defined(_WIN32)
        REQUIRE_EQ(result.refused, 1);
        REQUIRE_EQ(result.succeeded, 0);
#else
        // POSIX: no debug-CRT ABI split, so the RelWithDebInfo stamp stays installable.
        REQUIRE_EQ(result.refused, 0);
        REQUIRE_EQ(result.succeeded, 1);
#endif
        REQUIRE_EQ(result.attempted, result.succeeded + result.refused);
    }
}

// --- package layout (plugins/<package>/<members>) --------------------------------

static nlohmann::json pkg_manifest(const std::string &direct_asset, const std::string &digest,
                                  const std::string &platform, const std::string &module,
                                  const std::vector<std::string> &files,
                                  const char *package = "plugin_dummy") {
    nlohmann::json manifest = catalogue_root("v2.0.0");
    nlohmann::json plug;
    plug["id"] = "debug.dummy";
    plug["version"] = "2.0.0";
    nlohmann::json slot;
    slot["available"] = true;
    slot["asset"] = direct_asset.substr(direct_asset.rfind('/') + 1);
    slot["sha256"] = digest;
    slot["module"] = module;
    slot["files"] = files;
    slot["package"] = package;
    slot["build_config"] = DS_PLUGIN_BUILD_CONFIG;
    plug["platforms"][platform] = slot;
    manifest["plugins"] = nlohmann::json::array({plug});
    return manifest;
}

// Cross-tag pin: the manifest slot is not the version the action asked for, so the apply
// must refuse before downloading (spec: "switch channel/tag first").
TEST_CASE("test_plugin_apply_offline/cross_tag_pin_refused") {
    ScopedMockHttp mock;
    const std::string platform = current_platform_key();
    const std::string module_name =
#if defined(_WIN32)
        "plugin_dummy.dll";
#else
        "plugin_dummy.so";
#endif
    const std::string module_bytes = "MZ-OFFTAG";
    const std::string digest = sha256_hex(module_bytes);
    const std::string asset_name = "plugin_dummy-2.0.0-" + platform + ".zip";
    g_http_map.clear();
    g_http_hits = 0;
    g_http_map["https://github.com/fesily/DontStarveLuaJIT2/releases/download/v2.0.0/" + asset_name] =
        build_zip_bytes({{module_name, module_bytes}});

    const auto manifest = pkg_manifest(asset_name, digest, platform, module_name,
                                      {module_name, "modinfo.lua"}); // slot version is 2.0.0

    PluginPinConfig cfg = defaults();
    cfg.release_tag = "v2.0.0";
    cfg.prefer_proxy = "never";

    PlanAction action;
    action.id = "debug.dummy";
    action.from = "1.0.0";
    action.to = "1.0.0"; // the pin the user asked for; the tag publishes 2.0.0
    action.reason = "pin_unavailable";

    const auto plugins_dir = make_temp_dir("offtag");
    const auto result = apply_plan(cfg, manifest, {action}, plugins_dir, "");
    REQUIRE_EQ(result.succeeded, 0);
    REQUIRE_EQ(result.attempted, 1);
    REQUIRE_NE(result.last_error.find("switch channel/tag first"), std::string::npos);
    REQUIRE_EQ(g_http_hits, 0); // refused before any download
    REQUIRE_FALSE(fs::exists(plugins_dir / "plugin_dummy" / module_name));
}

TEST_CASE("test_plugin_apply_offline/package_layout_install") {
    ScopedMockHttp mock;
    const std::string platform = current_platform_key();
    const std::string module_name = module_file_name();
    const std::string module_bytes = "MZ-PACKAGED";
    const std::string digest = sha256_hex(module_bytes);
    const std::vector<std::string> files = {module_name, "modinfo.lua", "scripts/extra.lua"};
    const std::string zip_bytes = build_zip_bytes(
        {{module_name, module_bytes},
         {"modinfo.lua", modinfo_lua("debug.dummy", "2.0.0", DS_PLUGIN_BUILD_CONFIG)},
         {"scripts/extra.lua", "return 1"}});
    const std::string asset_name = "plugin_dummy-2.0.0-" + platform + ".zip";
    g_http_map.clear();
    g_http_hits = 0;
    g_http_map["https://github.com/fesily/DontStarveLuaJIT2/releases/download/v2.0.0/" + asset_name] =
        zip_bytes;

    PluginPinConfig cfg = defaults();
    cfg.release_tag = "v2.0.0";
    cfg.prefer_proxy = "never";
    PlanAction action;
    action.id = "debug.dummy";
    action.from = "1.0.0";
    action.to = "2.0.0";
    action.reason = "version_mismatch";

    const auto plugins_dir = make_temp_dir("pkg_explicit");
    const auto manifest = pkg_manifest(asset_name, digest, platform, module_name, files);
    const auto result = apply_plan(cfg, manifest, {action}, plugins_dir, "");
    REQUIRE_EQ(result.succeeded, 1);
    REQUIRE_EQ(result.refused, 0);
    const auto pkg = plugins_dir / "plugin_dummy";
    REQUIRE(fs::exists(pkg / module_name));
    REQUIRE_EQ(read_bytes(pkg / module_name), module_bytes);
    REQUIRE(fs::exists(pkg / "modinfo.lua"));
    REQUIRE(fs::exists(pkg / "scripts" / "extra.lua"));
    REQUIRE_EQ(read_bytes(pkg / "scripts" / "extra.lua"), "return 1");
    // Nothing flat: the loader would otherwise see two copies of one plugin.
    REQUIRE_FALSE(fs::exists(plugins_dir / module_name));
    REQUIRE_FALSE(fs::exists(plugins_dir / "script")); // no stray dirs
}

TEST_CASE("test_plugin_apply_offline/package_layout_traversal_rejected") {
    ScopedMockHttp mock;
    const std::string platform = current_platform_key();
    const std::string module_name = "plugin_dummy.dll";
    const std::string module_bytes = "MZ-EVIL";
    const std::string digest = sha256_hex(module_bytes);
    const std::string zip_bytes = build_zip_bytes({{module_name, module_bytes}});
    const std::string asset_name = "plugin_dummy-2.0.0-" + platform + ".zip";
    g_http_map.clear();
    g_http_map["https://github.com/fesily/DontStarveLuaJIT2/releases/download/v2.0.0/" + asset_name] =
        zip_bytes;

    PluginPinConfig cfg = defaults();
    cfg.release_tag = "v2.0.0";
    cfg.prefer_proxy = "never";
    PlanAction action;
    action.id = "debug.dummy";
    action.to = "2.0.0";
    action.reason = "version_mismatch";

    struct Case {
        const char *name;
        const char *package;
        std::vector<std::string> files;
    };
    const Case cases[] = {
        {"package-dotdot", "../evil", {module_name}},
        {"package-absolute", "/evil", {module_name}},
        {"member-dotdot", "plugin_dummy", {module_name, "../../evil.dll"}},
        {"member-absolute", "plugin_dummy", {module_name, "/abs.lua"}},
    };
    for (const auto &c : cases) {
        const auto plugins_dir = make_temp_dir("pkg_evil");
        const auto manifest = pkg_manifest(asset_name, digest, platform, module_name, c.files,
                                          c.package);
        const auto result = apply_plan(cfg, manifest, {action}, plugins_dir, "");
        REQUIRE_EQ(result.succeeded, 0);
        REQUIRE_EQ(result.attempted, 1);
        REQUIRE_FALSE(result.last_error.empty());          // lookup rejected the asset
        REQUIRE_FALSE(fs::exists(plugins_dir / module_name));
        REQUIRE_FALSE(fs::exists(fs::temp_directory_path() / "evil.dll"));
        printf("PASS: package_traversal_rejected_%s\n", c.name);
    }
}

TEST_CASE("test_plugin_apply_offline/package_layout_pending_mirror") {
    // A destination that cannot be written (a directory standing in for a locked/live
    // module) must fall back to update_pending/<package>/<member>, mirroring the mover.
    const auto staging = make_temp_dir("pkg_stage");
    const auto plugins = make_temp_dir("pkg_plug");
    // Staging mirrors the zip: members are package-RELATIVE (the package dir is applied
    // at install time), so they sit at the staging root here.
    fs::create_directories(staging / "scripts");
    std::ofstream(staging / "plugin_dummy.dll", std::ios::binary) << "NEW";
    std::ofstream(staging / "scripts" / "a.lua") << "LUA";
    // Unwritable target: a plain file where the package dir must be, so the direct
    // install cannot create <plugins>/plugin_dummy/... and must fall back to pending.
    std::ofstream(plugins / "plugin_dummy") << "blocker";

    bool pending = false;
    std::string err;
    REQUIRE(install_extracted_files(staging, plugins, "plugin_dummy",
                                   {"plugin_dummy.dll", "scripts/a.lua"}, &pending, &err));
    REQUIRE(pending);
    REQUIRE_EQ(read_bytes(plugins / "update_pending" / "plugin_dummy" / "plugin_dummy.dll"), "NEW");
    REQUIRE_EQ(read_bytes(plugins / "update_pending" / "plugin_dummy" / "scripts" / "a.lua"), "LUA");
}

TEST_CASE("test_plugin_apply_offline/install_prefers_packaged_twin") {
    // Workshop layout: when "<module>.pkg" exists it is the durable target (the canonical
    // file is a derivative the next boot regenerates from it); without a twin the canonical
    // name stays the target (release zip / source layout).
    {
        const auto staging = make_temp_dir("pkg_stage_twin");
        const auto plugins = make_temp_dir("pkg_plug_twin");
        fs::create_directories(plugins / "plugin_dummy");
        std::ofstream(staging / "plugin_dummy.dll", std::ios::binary) << "NEW";
        std::ofstream(plugins / "plugin_dummy" / "plugin_dummy.dll.pkg", std::ios::binary) << "OLD";
        std::ofstream(plugins / "plugin_dummy" / "plugin_dummy.dll", std::ios::binary) << "OLD";
        bool pending = false;
        std::string err;
        REQUIRE(install_extracted_files(staging, plugins, "plugin_dummy", {"plugin_dummy.dll"},
                                       &pending, &err));
        REQUIRE_FALSE(pending);
        REQUIRE_EQ(read_bytes(plugins / "plugin_dummy" / "plugin_dummy.dll.pkg"), "NEW");
        REQUIRE_EQ(read_bytes(plugins / "plugin_dummy" / "plugin_dummy.dll"), "OLD");
    }
    {
        const auto staging = make_temp_dir("pkg_stage_notwin");
        const auto plugins = make_temp_dir("pkg_plug_notwin");
        std::ofstream(staging / "plugin_dummy.dll", std::ios::binary) << "NEW";
        bool pending = false;
        std::string err;
        REQUIRE(install_extracted_files(staging, plugins, "plugin_dummy", {"plugin_dummy.dll"},
                                       &pending, &err));
        REQUIRE_EQ(read_bytes(plugins / "plugin_dummy" / "plugin_dummy.dll"), "NEW");
        REQUIRE_FALSE(fs::exists(plugins / "plugin_dummy" / "plugin_dummy.dll.pkg"));
    }
}
