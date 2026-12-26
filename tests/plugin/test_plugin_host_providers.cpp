// PluginHost provider discovery: providers declared through plugin.json
// native.providers are resolved beside their owning plugin, validated against
// path traversal / symlinks / missing files, and never discovered from a legacy
// Mod/sdk directory. Runs with a mock NativeSdkStarter on Windows and Linux.
#include "NativeModuleHost.hpp"
#include "PackagedModule.hpp"
#include "PluginHost.hpp"
#include "Resolution.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <set>
#include <string>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using namespace ds::plugin;

TEST_CASE("native SDK scans only readable runs and keeps image-relative offsets") {
    const std::uint8_t bytes[] = {0xaa, 0xbb, 0xaa, 0xbb, 0xaa, 0xbb};
    const native_sdk::BindingRule rule{"Run()", "linux", "fixture", 1,
        native_sdk::Locator{native_sdk::Pattern{"AA BB"}, {}}};
    native_sdk::Callbacks callbacks;
    CHECK(native_sdk::resolve(rule, bytes, callbacks).raw_hits == 3);
    auto &ranges = callbacks.scan_ranges.emplace();
    CHECK(native_sdk::resolve(rule, bytes, callbacks).raw_hits == 0);
    ranges = {{0, 1}, {4, 6}};
    const auto result = native_sdk::resolve(rule, bytes, callbacks);
    REQUIRE(result.target().has_value());
    CHECK(*result.target() == 4);
    ranges = {{0, 7}};
    CHECK(native_sdk::resolve(rule, bytes, callbacks).status == native_sdk::ResolutionStatus::OutOfRange);
}

// PluginHost's NativeModuleHost dependency is only consulted for runtime()
// / plan() / module_failed() / loaded_order() in the native SDK activation branch.
namespace ds::plugin {
    struct NativeModuleHost::Impl {};
    NativeModuleHost::NativeModuleHost() = default;
    NativeModuleHost::~NativeModuleHost() = default;
    const native_sdk::host::ModuleRuntime *NativeModuleHost::runtime() const { return nullptr; }
    const native_sdk::host::ModulePlan *NativeModuleHost::plan() const { return nullptr; }
    bool NativeModuleHost::module_failed(std::string_view) const { return false; }
    const std::vector<std::string> &NativeModuleHost::loaded_order() const {
        static const std::vector<std::string> empty;
        return empty;
    }
}// namespace ds::plugin

namespace {

    constexpr const char *module_ext() {
#if defined(_WIN32)
        return ".dll";
#elif defined(__APPLE__)
        return ".dylib";
#else
        return ".so";
#endif
    }

    struct TempDir {
        fs::path dir;
        explicit TempDir(const char *name) {
            std::error_code ec;
            dir = fs::temp_directory_path() / (std::string{"ds_provider_host_"} + name);
            fs::remove_all(dir, ec);
            fs::create_directories(dir, ec);
        }
        ~TempDir() {
            std::error_code ec;
            fs::remove_all(dir, ec);
        }
    };

    void write_bytes(const fs::path &path, const std::string &bytes) {
        fs::create_directories(path.parent_path());
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }

    std::string read_bytes(const fs::path &path) {
        std::ifstream in(path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }

    // Deterministic payload long enough for PackagedModule's ELF completeness probe
    // (a short non-ELF file is rejected as a torn copy on POSIX).
    const std::string kPayload(64, 'X');

    bool make_symlink(const fs::path &link, const fs::path &target) {
        std::error_code ec;
        fs::create_symlink(target, link, ec);
        if (ec) {
            std::fprintf(stderr, "[SKIP] symlink unavailable on this host: %s\n",
                         ec.message().c_str());
            return false;
        }
        return true;
    }

    // Directory link that works without privilege on Windows (junction) and on
    // POSIX (symlink). Junction tests are required, never skipped.
    bool make_dir_link(const fs::path &link, const fs::path &target) {
#if defined(_WIN32)
        std::wstring command = L"cmd.exe /c mklink /J \"" + link.wstring() + L"\" \"" +
                               target.wstring() + L"\"";
        STARTUPINFOW info{};
        info.cb = sizeof(info);
        PROCESS_INFORMATION process{};
        if (!CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                            nullptr, nullptr, &info, &process)) {
            return false;
        }
        WaitForSingleObject(process.hProcess, INFINITE);
        DWORD code = 1;
        GetExitCodeProcess(process.hProcess, &code);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return code == 0 && GetFileAttributesW(link.c_str()) != INVALID_FILE_ATTRIBUTES;
#else
        std::error_code ec;
        fs::create_directory_symlink(target, link, ec);
        return !ec;
#endif
    }

    void remove_link(const fs::path &link) {
        std::error_code ec;
        fs::remove(link, ec);
    }

    class StderrCapture {
    public:
        explicit StderrCapture(const fs::path &path) : path_(path) {
            std::fflush(stderr);
#if defined(_WIN32)
            saved_ = _dup(_fileno(stderr));
            const int fd = _wopen(path.wstring().c_str(),
                                  _O_WRONLY | _O_CREAT | _O_TRUNC | _O_TEXT, _S_IREAD | _S_IWRITE);
            if (fd >= 0) {
                _dup2(fd, _fileno(stderr));
                _close(fd);
            }
#else
            saved_ = dup(fileno(stderr));
            const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) {
                dup2(fd, fileno(stderr));
                close(fd);
            }
#endif
        }

        ~StderrCapture() { stop(); }

        std::string stop() {
            if (saved_ < 0) {
                return {};
            }
            std::fflush(stderr);
#if defined(_WIN32)
            _dup2(saved_, _fileno(stderr));
            _close(saved_);
#else
            dup2(saved_, fileno(stderr));
            close(saved_);
#endif
            saved_ = -1;
            return read_bytes(path_);
        }

    private:
        fs::path path_;
        int saved_ = -1;
    };

    struct Fixture {
        TempDir temp;
        fs::path plugins_root;
        NativeModuleHost stub_host;
        PluginHost host;
        std::vector<fs::path> files;
        std::set<std::string> roots;
        int starter_calls = 0;

        explicit Fixture(const char *name) : temp(name), plugins_root(temp.dir / "plugins") {
            fs::create_directories(plugins_root);
            host.set_native_sdk_host(&stub_host);
            host.set_native_sdk_starter(
                    [this](bool, const std::vector<fs::path> &candidate_files,
                           const std::set<std::string> &candidate_roots, std::string &) {
                        ++starter_calls;
                        files = candidate_files;
                        roots = candidate_roots;
                        return true;
                    });
        }

        fs::path package_dir(const std::string &package) const {
            return plugins_root / package;
        }

        PluginPackageSpec add_plugin(const std::string &id, const std::string &package,
                                     const std::vector<std::string> &providers = {},
                                     const std::string &module_stem = {}) {
            const auto dir = package_dir(package);
            fs::create_directories(dir);
            const std::string stem = module_stem.empty() ? package : module_stem;
            PluginPackageSpec spec;
            spec.info.ok = true;
            spec.info.plugin_id = id;
            spec.info.native.emplace();
            spec.info.native->providers = providers;
            spec.root = dir;
            spec.stem = stem;
            spec.module = dir / (stem + module_ext());
            write_bytes(spec.module, kPayload);
            REQUIRE(host.register_package(std::move(spec)));
            return *host.package(id);
        }

        std::string run_capture(std::string *out = nullptr) {
            const fs::path log = temp.dir / "stderr.log";
            StderrCapture capture(log);
            const auto result = host.activate_native(true, [](const PluginPackageSpec &, std::string &) {
                return false;
            });
            CHECK(result.ok);
            std::string text = capture.stop();
            if (out) {
                *out = text;
            }
            return text;
        }
    };

    bool has_file(const std::vector<fs::path> &files, const fs::path &path) {
        const auto wanted = fs::weakly_canonical(path);
        return std::any_of(files.begin(), files.end(), [&](const fs::path &candidate) {
            std::error_code ec;
            const auto resolved = fs::weakly_canonical(candidate, ec);
            return (ec ? candidate : resolved) == wanted;
        });
    }

    std::size_t count_file(const std::vector<fs::path> &files, const fs::path &path) {
        const auto wanted = fs::weakly_canonical(path);
        return static_cast<std::size_t>(std::count_if(
                files.begin(), files.end(), [&](const fs::path &candidate) {
                    std::error_code ec;
                    const auto resolved = fs::weakly_canonical(candidate, ec);
                    return (ec ? candidate : resolved) == wanted;
                }));
    }

}// namespace

TEST_CASE("plugin_host_providers/enabled_plugin_collects_declared_provider") {
    Fixture f("enabled");
    auto spec = f.add_plugin("example.a", "plugin_a", {"sdk_a"});
    const auto provider = f.package_dir("plugin_a") / (std::string{"sdk_a"} + module_ext());
    write_bytes(provider, kPayload);

    f.run_capture();
    CHECK_EQ(f.starter_calls, 1);
    CHECK(f.roots.contains("example.a"));
    CHECK(has_file(f.files, spec.module));
    CHECK(has_file(f.files, provider));
}

TEST_CASE("plugin_host_providers/disabled_plugin_collects_and_materializes_nothing") {
    Fixture f("disabled");
    const auto dir = f.package_dir("plugin_disabled");
    fs::create_directories(dir);

    PluginPackageSpec spec;
    spec.info.ok = true;
    spec.info.plugin_id = "example.disabled";
    spec.info.native.emplace();
    spec.info.native->providers = {"sdk_a"};
    spec.info.native->enabled_by = "EnableProbe";
    spec.config["EnableProbe"] = ConfigValue::boolean(false);
    spec.root = dir;
    spec.stem = "plugin_disabled";
    spec.module = dir / (std::string{"plugin_disabled"} + module_ext());
    write_bytes(ds::packaged::packaged_path(spec.module), kPayload);

    const auto provider = dir / (std::string{"sdk_a"} + module_ext());
    const auto provider_twin = ds::packaged::packaged_path(provider);
    write_bytes(provider_twin, kPayload);

    PluginHost host;
    host.set_native_sdk_host(&f.stub_host);
    std::vector<fs::path> seen;
    std::set<std::string> roots;
    host.set_native_sdk_starter([&](bool, const std::vector<fs::path> &files,
                                    const std::set<std::string> &r, std::string &) {
        seen = files;
        roots = r;
        return true;
    });
    REQUIRE(host.register_package(spec));
    const auto result = host.activate_native(true, [](const PluginPackageSpec &, std::string &) {
        return false;
    });
    CHECK(result.ok);
    CHECK(seen.empty());
    CHECK(roots.empty());
    CHECK(host.status("example.disabled") == PluginStatus::Disabled);
    CHECK_FALSE(fs::exists(spec.module));
    CHECK_FALSE(fs::exists(provider));
    CHECK(fs::exists(provider_twin));
    CHECK(fs::exists(ds::packaged::packaged_path(spec.module)));
}

TEST_CASE("plugin_host_providers/missing_provider_diagnostic_and_no_mod_sdk_fallback") {
    Fixture f("missing");
    auto spec = f.add_plugin("example.missing", "plugin_missing", {"sdk_missing"});
    const auto legacy = f.temp.dir / "sdk" / (std::string{"sdk_missing"} + module_ext());
    write_bytes(legacy, kPayload);
    const auto legacy_other = f.temp.dir / "sdk" / (std::string{"sdk_other"} + module_ext());
    write_bytes(legacy_other, kPayload);

    std::string log;
    f.run_capture(&log);
    CHECK(log.find("declared provider 'sdk_missing' missing in") != std::string::npos);
    CHECK(has_file(f.files, spec.module));
    CHECK_FALSE(has_file(f.files, legacy));
    CHECK_FALSE(has_file(f.files, legacy_other));
}

TEST_CASE("plugin_host_providers/undeclared_provider_is_ignored") {
    Fixture f("undeclared");
    auto spec = f.add_plugin("example.noproviders", "plugin_none");
    const auto beside = f.package_dir("plugin_none") / (std::string{"sdk_undeclared"} + module_ext());
    write_bytes(beside, kPayload);
    const auto legacy = f.temp.dir / "sdk" / (std::string{"sdk_legacy"} + module_ext());
    write_bytes(legacy, kPayload);

    f.run_capture();
    CHECK(has_file(f.files, spec.module));
    CHECK_FALSE(has_file(f.files, beside));
    CHECK_FALSE(has_file(f.files, legacy));
    CHECK_EQ(f.files.size(), 1);
}

TEST_CASE("plugin_host_providers/unsafe_provider_names_rejected") {
    Fixture f("unsafe");
    auto spec = f.add_plugin("example.unsafe", "plugin_unsafe",
                             {"../x", "/abs", "a/b", "a\\b", "C:x", "sdk.dll", "sdk.DLL",
                              "sdk.so", "sdk.dylib", "sdk.pkg", "", "sdk.", "plugin_unsafe"});
    std::string log;
    f.run_capture(&log);
    CHECK(has_file(f.files, spec.module));
    CHECK_EQ(f.files.size(), 1);
    CHECK(log.find("declared provider '../x' rejected (invalid_name)") != std::string::npos);
    CHECK(log.find("declared provider '/abs' rejected (invalid_name)") != std::string::npos);
    CHECK(log.find("declared provider 'a/b' rejected (invalid_name)") != std::string::npos);
    CHECK(log.find("declared provider 'a\\b' rejected (invalid_name)") != std::string::npos);
    CHECK(log.find("declared provider 'C:x' rejected (invalid_name)") != std::string::npos);
    CHECK(log.find("declared provider 'sdk.dll' rejected (invalid_name)") != std::string::npos);
    CHECK(log.find("declared provider 'sdk.DLL' rejected (invalid_name)") != std::string::npos);
    CHECK(log.find("declared provider 'sdk.' rejected (invalid_name)") != std::string::npos);
    CHECK(log.find("declared provider 'plugin_unsafe' rejected (entry_module)") !=
          std::string::npos);
}

TEST_CASE("plugin_host_providers/symlinked_provider_rejected") {
    Fixture f("symlink_file");
    auto spec = f.add_plugin("example.link", "plugin_link", {"sdk_link"});
    const auto target = f.temp.dir / "outside_provider.bin";
    write_bytes(target, kPayload);
    const auto link = f.package_dir("plugin_link") / (std::string{"sdk_link"} + module_ext());
    if (!make_symlink(link, target)) {
        return;
    }

    std::string log;
    f.run_capture(&log);
    CHECK(log.find("declared provider 'sdk_link' rejected (symlink_rejected)") !=
          std::string::npos);
    CHECK(has_file(f.files, spec.module));
    CHECK_FALSE(has_file(f.files, link));
}

TEST_CASE("plugin_host_providers/symlinked_pkg_twin_rejected") {
    Fixture f("symlink_twin");
    auto spec = f.add_plugin("example.linktwin", "plugin_linktwin", {"sdk_twin"});
    const auto target = f.temp.dir / "outside_twin.bin";
    write_bytes(target, kPayload);
    const auto canonical = f.package_dir("plugin_linktwin") / (std::string{"sdk_twin"} + module_ext());
    const auto twin = ds::packaged::packaged_path(canonical);
    if (!make_symlink(twin, target)) {
        return;
    }

    std::string log;
    f.run_capture(&log);
    CHECK(log.find("declared provider 'sdk_twin' rejected (symlink_rejected)") !=
          std::string::npos);
    CHECK(has_file(f.files, spec.module));
    CHECK_FALSE(has_file(f.files, canonical));
    CHECK_FALSE(fs::exists(canonical));
}

TEST_CASE("plugin_host_providers/symlinked_canonical_file_rejected_with_twin_present") {
    Fixture f("symlink_canonical");
    auto spec = f.add_plugin("example.linkcanon", "plugin_linkcanon", {"sdk_canon"});
    const auto target = f.temp.dir / "outside_canon.bin";
    write_bytes(target, "ORIGINAL-OUTSIDE-CONTENT-0123456789");
    const auto canonical = f.package_dir("plugin_linkcanon") / (std::string{"sdk_canon"} + module_ext());
    const auto twin = ds::packaged::packaged_path(canonical);
    write_bytes(twin, kPayload);
    if (!make_symlink(canonical, target)) {
        return;
    }

    std::string log;
    f.run_capture(&log);
    CHECK(log.find("declared provider 'sdk_canon' rejected (symlink_rejected)") !=
          std::string::npos);
    CHECK(has_file(f.files, spec.module));
    CHECK_FALSE(has_file(f.files, canonical));
    // Never materialize through the symlink or overwrite its target.
    CHECK(fs::is_symlink(canonical));
    CHECK_EQ(read_bytes(target), "ORIGINAL-OUTSIDE-CONTENT-0123456789");
}

TEST_CASE("plugin_host_providers/symlinked_package_dir_rejected") {
    Fixture f("symlink_dir");
    const auto real_dir = f.temp.dir / "real_package";
    fs::create_directories(real_dir);
    PluginPackageSpec spec;
    spec.info.ok = true;
    spec.info.plugin_id = "example.linkdir";
    spec.info.native.emplace();
    spec.info.native->providers = {"sdk_dir"};
    spec.root = real_dir;
    spec.stem = "plugin_linkdir";
    spec.module = real_dir / "plugin_linkdir.dll";
    write_bytes(spec.module, kPayload);
    write_bytes(real_dir / (std::string{"sdk_dir"} + module_ext()), kPayload);

    const auto link = f.plugins_root / "plugin_linkdir";
    if (!make_symlink(link, real_dir)) {
        return;
    }
    spec.root = link;
    REQUIRE(f.host.register_package(std::move(spec)));

    std::string log;
    f.run_capture(&log);
    CHECK(log.find("declared provider 'sdk_dir' rejected (symlink_rejected)") !=
          std::string::npos);
    CHECK_FALSE(has_file(f.files, link / (std::string{"sdk_dir"} + module_ext())));
}

TEST_CASE("plugin_host_providers/junctioned_package_dir_rejected_without_materialization") {
    Fixture f("junction_dir");
    const auto real_dir = f.temp.dir / "real_junction_package";
    fs::create_directories(real_dir);
    PluginPackageSpec spec;
    spec.info.ok = true;
    spec.info.plugin_id = "example.junction";
    spec.info.native.emplace();
    spec.info.native->providers = {"sdk_dir"};
    spec.root = real_dir;
    spec.stem = "plugin_junction";
    spec.module = real_dir / (std::string{"plugin_junction"} + module_ext());
    write_bytes(spec.module, kPayload);
    const auto twin = real_dir / (std::string{"sdk_dir"} + module_ext() + ".pkg");
    write_bytes(twin, kPayload);

    const auto link = f.plugins_root / "plugin_junction";
    REQUIRE(make_dir_link(link, real_dir));
    spec.root = link;
    REQUIRE(f.host.register_package(std::move(spec)));

    std::string log;
    f.run_capture(&log);
    CHECK(log.find("declared provider 'sdk_dir' rejected (symlink_rejected)") !=
          std::string::npos);
    // Never materialize the .pkg through the junction.
    CHECK_FALSE(fs::exists(real_dir / (std::string{"sdk_dir"} + module_ext())));
    CHECK(fs::exists(twin));
    remove_link(link);
}

TEST_CASE("plugin_host_providers/packaged_provider_is_materialized_and_passed") {
    Fixture f("packaged");
    auto spec = f.add_plugin("example.pkg", "plugin_pkg", {"sdk_pkg"});
    const auto canonical = f.package_dir("plugin_pkg") / (std::string{"sdk_pkg"} + module_ext());
    const auto twin = ds::packaged::packaged_path(canonical);
    write_bytes(twin, kPayload);

    f.run_capture();
    CHECK(has_file(f.files, spec.module));
    CHECK(has_file(f.files, canonical));
    CHECK(fs::is_regular_file(canonical));
    CHECK_EQ(read_bytes(canonical), kPayload);
    CHECK(fs::is_regular_file(twin));
}

TEST_CASE("plugin_host_providers/multi_provider_order") {
    Fixture f("multiprovider");
    auto spec = f.add_plugin("example.multi", "plugin_multi", {"sdk_a", "sdk_b"});
    const auto provider_a = f.package_dir("plugin_multi") / (std::string{"sdk_a"} + module_ext());
    const auto provider_b = f.package_dir("plugin_multi") / (std::string{"sdk_b"} + module_ext());
    write_bytes(provider_a, kPayload);
    write_bytes(provider_b, kPayload);

    f.run_capture();
    REQUIRE_EQ(f.files.size(), 3);
    CHECK(f.files[0] == spec.module);
    CHECK(f.files[1] == provider_a);
    CHECK(f.files[2] == provider_b);
}

TEST_CASE("plugin_host_providers/duplicate_provider_same_path_deduplicated") {
    Fixture f("dupsame");
    const auto dir = f.package_dir("plugin_shared");
    fs::create_directories(dir);
    write_bytes(dir / (std::string{"sdk_shared"} + module_ext()), kPayload);
    for (const auto &id: {"example.one", "example.two"}) {
        PluginPackageSpec spec;
        spec.info.ok = true;
        spec.info.plugin_id = id;
        spec.info.native.emplace();
        spec.info.native->providers = {"sdk_shared"};
        spec.root = dir;
        const std::string stem = std::string{"mod_"} + (id == std::string{"example.one"} ? "one" : "two");
        spec.stem = stem;
        spec.module = dir / (stem + module_ext());
        write_bytes(spec.module, kPayload);
        REQUIRE(f.host.register_package(std::move(spec)));
    }
    const auto provider = dir / (std::string{"sdk_shared"} + module_ext());

    f.run_capture();
    CHECK_EQ(count_file(f.files, provider), 1);
    CHECK_EQ(f.files.size(), 3);
}

TEST_CASE("plugin_host_providers/duplicate_provider_distinct_files_both_passed") {
    Fixture f("dupdistinct");
    f.add_plugin("example.one", "plugin_one", {"sdk_same"});
    f.add_plugin("example.two", "plugin_two", {"sdk_same"});
    const auto provider_one = f.package_dir("plugin_one") / (std::string{"sdk_same"} + module_ext());
    const auto provider_two = f.package_dir("plugin_two") / (std::string{"sdk_same"} + module_ext());
    write_bytes(provider_one, kPayload);
    write_bytes(provider_two, kPayload);

    f.run_capture();
    CHECK_EQ(count_file(f.files, provider_one), 1);
    CHECK_EQ(count_file(f.files, provider_two), 1);
    CHECK_EQ(f.files.size(), 4);
}

TEST_CASE("plugin_host_providers/no_provider_and_lua_only_plugins") {
    Fixture f("noprovider");
    auto native = f.add_plugin("example.native", "plugin_native");
    PluginPackageSpec lua_only;
    lua_only.info.ok = true;
    lua_only.info.plugin_id = "example.luaonly";
    lua_only.info.lua_services_provided = {"example.luaonly.fn"};
    lua_only.root = f.package_dir("plugin_luaonly");
    fs::create_directories(lua_only.root);
    REQUIRE(f.host.register_package(std::move(lua_only)));

    f.run_capture();
    CHECK(has_file(f.files, native.module));
    CHECK_EQ(f.files.size(), 1);
    CHECK(f.roots.contains("example.native"));
    CHECK_FALSE(f.roots.contains("example.luaonly"));
}
