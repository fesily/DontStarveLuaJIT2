// Workshop layout gate: modules are published as "<name>.pkg" so the mapped filename is
// never in the item manifest; the runtime materializes the canonical name before load.
#include "core/PackagedModule.hpp"

#include <atomic>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <vector>
#include <doctest/doctest.h>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <Windows.h>
#endif

namespace fs = std::filesystem;

static fs::path temp_dir(const char *name) {
    auto d = fs::temp_directory_path() / name;
    std::error_code ec;
    fs::remove_all(d, ec);
    fs::create_directories(d);
    return d;
}

// Removes the scratch tree even when an assertion unwinds the case.
struct TempDirGuard {
    fs::path dir;
    explicit TempDirGuard(const fs::path &d) : dir(d) {}
    ~TempDirGuard() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
};

static void write_file(const fs::path &p, const std::string &bytes) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

static std::string read_file(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// Platform-valid module payload: a minimal ELF64 header on POSIX (the completeness
// check needs a full header) and a non-PE payload on Windows (accepted as-is).
// Distinct tags produce distinct sizes so a replaced build differs on both platforms.
static std::string module_payload(const char *tag) {
#if defined(_WIN32)
    return std::string{"PAYLOAD-"} + tag;
#else
    std::string bytes(64, '\0');
    bytes[0] = '\x7f';
    bytes[1] = 'E';
    bytes[2] = 'L';
    bytes[3] = 'F';
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // ELFDATA2LSB
    bytes[6] = 1; // EV_CURRENT
    bytes += tag;
    return bytes;
#endif
}

// Directory link (junction on Windows: needs no privilege; symlink on POSIX).
static bool make_dir_link(const fs::path &link, const fs::path &target) {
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

static bool make_file_link(const fs::path &link, const fs::path &target) {
#if defined(_WIN32)
    std::error_code ec;
    fs::create_symlink(target, link, ec);
    if (!ec) {
        return true;
    }
    // Without symlink privilege a junction is still a reparse point; use it as a
    // directory link when the test only needs a rejected reparse-point path.
    return make_dir_link(link, target);
#else
    std::error_code ec;
    fs::create_symlink(target, link, ec);
    return !ec;
#endif
}

static void remove_link(const fs::path &link) {
    std::error_code ec;
    fs::remove(link, ec);
}

TEST_CASE("test_packaged_module/no_twin_is_a_noop") {
    const auto dir = temp_dir("ds_pkg_notwin");
    TempDirGuard guard{dir};
    const auto canonical = dir / "Injector.dll";
    const auto old = module_payload("BUILD");
    write_file(canonical, old);
    REQUIRE_FALSE(ds::packaged::materialize(canonical));
    REQUIRE_EQ(read_file(canonical), old);
    REQUIRE_FALSE(ds::packaged::exists_or_materialize(dir / "Missing.dll"));
}

TEST_CASE("test_packaged_module/materializes_from_twin") {
    const auto dir = temp_dir("ds_pkg_fresh");
    TempDirGuard guard{dir};
    const auto canonical = dir / "Injector.dll";
    const auto item = module_payload("ITEM");
    write_file(ds::packaged::packaged_path(canonical), item);
    REQUIRE(ds::packaged::exists_or_materialize(canonical));
    REQUIRE_EQ(read_file(canonical), item);
    // The twin stays: it is the durable published copy.
    REQUIRE_EQ(read_file(ds::packaged::packaged_path(canonical)), item);
    // No staging leftovers.
    REQUIRE_FALSE(fs::exists(ds::packaged::materialize_temp_path(canonical)));
}

TEST_CASE("test_packaged_module/replaces_stale_canonical") {
    const auto dir = temp_dir("ds_pkg_stale");
    TempDirGuard guard{dir};
    const auto canonical = dir / "lua51DS.dll";
    const auto fresh = module_payload("NEW-VM-BUILD");
    write_file(canonical, module_payload("OLD-VM"));
    write_file(ds::packaged::packaged_path(canonical), fresh);
    REQUIRE(ds::packaged::materialize(canonical));
    REQUIRE_EQ(read_file(canonical), fresh);
}

// A replaced twin must refresh the derivative the previous build left behind: the resolve
// and load entry points compare the twin even when the canonical name already exists, so a
// manual/Steam replacement of "<name>.pkg" alone is enough (no delete needed first).
TEST_CASE("test_packaged_module/exists_or_materialize_refreshes_stale_canonical") {
    const auto dir = temp_dir("ds_pkg_stale_entry");
    TempDirGuard guard{dir};
    const auto canonical = dir / "Injector.dll";
    const auto replaced = module_payload("NEW-BUILD-REPLACED");
    write_file(canonical, module_payload("OLD-BUILD"));
    write_file(ds::packaged::packaged_path(canonical), replaced);
    REQUIRE(ds::packaged::exists_or_materialize(canonical));
    REQUIRE_EQ(read_file(canonical), replaced);
    REQUIRE_EQ(read_file(ds::packaged::packaged_path(canonical)), replaced);
    // Same build again: still present, still no rewrite.
    const auto before = fs::last_write_time(canonical);
    REQUIRE(ds::packaged::exists_or_materialize(canonical));
    REQUIRE_EQ(fs::last_write_time(canonical), before);
}

TEST_CASE("test_packaged_module/identical_twin_does_not_rewrite") {
    const auto dir = temp_dir("ds_pkg_same");
    TempDirGuard guard{dir};
    const auto canonical = dir / "plugin_dummy.dll";
    const auto same = module_payload("SAME");
    write_file(canonical, same);
    write_file(ds::packaged::packaged_path(canonical), same);
    const auto before = fs::last_write_time(canonical);
    REQUIRE_FALSE(ds::packaged::materialize(canonical));
    REQUIRE_EQ(fs::last_write_time(canonical), before);
}

TEST_CASE("test_packaged_module/materialize_directory") {
    const auto dir = temp_dir("ds_pkg_deps");
    TempDirGuard guard{dir};
    const auto vm = module_payload("VM");
    const auto zlib = module_payload("ZLIB-PAYLOAD");
    write_file(ds::packaged::packaged_path(dir / "lua51DS.dll"), vm);
    write_file(ds::packaged::packaged_path(dir / "zlib1.dll"), zlib);
    write_file(dir / "notes.txt", "keep");
    REQUIRE_EQ(ds::packaged::materialize_directory(dir), 2);
    REQUIRE_EQ(read_file(dir / "lua51DS.dll"), vm);
    REQUIRE_EQ(read_file(dir / "zlib1.dll"), zlib);
    REQUIRE_EQ(read_file(dir / "notes.txt"), "keep");
    REQUIRE_EQ(ds::packaged::materialize_directory(dir / "no_such_dir"), 0);
}

static std::string platform_module_name(const char *stem) {
#if defined(_WIN32)
    return std::string{stem} + ".dll";
#elif defined(__APPLE__)
    return std::string{stem} + ".dylib";
#else
    return std::string{stem} + ".so";
#endif
}

TEST_CASE("test_packaged_module/tree_is_packaged_and_prune") {
    const auto plugins = temp_dir("ds_pkg_tree");
    TempDirGuard guard{plugins};
    // Dev tree: no twins anywhere -> never pruned.
    const auto dev = plugins / "plugin_dev" / platform_module_name("plugin_dev");
    write_file(dev, "DEV");
    REQUIRE_FALSE(ds::packaged::tree_is_packaged(plugins));
    REQUIRE_FALSE(ds::packaged::prune_unpackaged_module(plugins, dev));
    REQUIRE(fs::exists(dev));

    // Packaged tree: a member the item stopped shipping keeps only our derivative.
    write_file(ds::packaged::packaged_path(
                       plugins / "plugin_live" / platform_module_name("plugin_live")), "LIVE");
    REQUIRE(ds::packaged::tree_is_packaged(plugins));
    const auto live = plugins / "plugin_live" / platform_module_name("plugin_live");
    const auto dropped = plugins / "plugin_dropped" / platform_module_name("plugin_dropped");
    write_file(live, "LIVE");
    write_file(dropped, "DROPPED");
    REQUIRE_FALSE(ds::packaged::prune_unpackaged_module(plugins, live)); // twin present -> keep
    REQUIRE(fs::exists(live));
    REQUIRE(ds::packaged::prune_unpackaged_module(plugins, dropped)); // no twin -> dropped member
    REQUIRE_FALSE(fs::exists(dropped));
}

TEST_CASE("test_packaged_module/prune_stale_packaged_modules_in_plugin_packages") {
    const auto plugins = temp_dir("ds_pkg_packages");
    TempDirGuard guard{plugins};
    const auto entry = [] (const fs::path &pkg, const char *stem) {
        return pkg / platform_module_name(stem);
    };
    // Packaged tree marker: a shipped twin for the live entry.
    write_file(ds::packaged::packaged_path(entry(plugins / "plugin_live", "plugin_live")),
               "ENTRY");
    write_file(entry(plugins / "plugin_live", "plugin_live"), "ENTRY");
    // Co-located provider with its twin survives.
    write_file(ds::packaged::packaged_path(entry(plugins / "plugin_live", "sdk_live")), "PROV");
    write_file(entry(plugins / "plugin_live", "sdk_live"), "PROV");
    // Removed provider: materialized derivative left behind without a twin.
    write_file(entry(plugins / "plugin_live", "sdk_removed"), "STALE");
    // Private dependency with its twin survives.
    write_file(ds::packaged::packaged_path(entry(plugins / "plugin_jolt", "dj_backend")),
               "BACKEND");
    write_file(entry(plugins / "plugin_jolt", "dj_backend"), "BACKEND");
    // Removed private dependency: canonical without a twin.
    write_file(entry(plugins / "plugin_jolt", "Jolt"), "STALE-JOLT");
    // Non-module payload is never touched.
    write_file(plugins / "plugin_live" / "modinfo.lua", "x");

    REQUIRE_EQ(ds::packaged::prune_stale_packaged_modules(plugins), 2u);
    REQUIRE(fs::exists(entry(plugins / "plugin_live", "plugin_live")));
    REQUIRE(fs::exists(entry(plugins / "plugin_live", "sdk_live")));
    REQUIRE(fs::exists(entry(plugins / "plugin_jolt", "dj_backend")));
    REQUIRE(fs::exists(plugins / "plugin_live" / "modinfo.lua"));
    REQUIRE_FALSE(fs::exists(entry(plugins / "plugin_live", "sdk_removed")));
    REQUIRE_FALSE(fs::exists(entry(plugins / "plugin_jolt", "Jolt")));

    // A dev tree (no twins anywhere) is never pruned.
    const auto dev = temp_dir("ds_pkg_packages_dev");
    TempDirGuard dev_guard{dev};
    write_file(entry(dev / "plugin_live", "plugin_live"), "DEV");
    write_file(entry(dev / "plugin_live", "sdk_provider"), "DEV");
    REQUIRE_EQ(ds::packaged::prune_stale_packaged_modules(dev), 0u);
    REQUIRE(fs::exists(entry(dev / "plugin_live", "plugin_live")));
    REQUIRE(fs::exists(entry(dev / "plugin_live", "sdk_provider")));
}

TEST_CASE("test_packaged_module/linked_package_dir_is_never_pruned_through") {
    const auto base = temp_dir("ds_pkg_link");
    TempDirGuard guard{base};
    const auto plugins = base / "plugins";
    const auto outside = base / "outside";
    write_file(outside / platform_module_name("plugin_outside"), "OUTSIDE-KEEP");
    write_file(ds::packaged::packaged_path(plugins / "plugin_live" /
                                           platform_module_name("plugin_live")),
               "TWIN");
    REQUIRE(make_dir_link(plugins / "plugin_link", outside));
    REQUIRE(fs::is_directory(plugins / "plugin_link")); // junction/symlink resolved
    // A linked package directory is not part of the packaged tree and is never
    // traversed: the unrelated module outside plugins/ stays untouched.
    REQUIRE_EQ(ds::packaged::prune_stale_packaged_modules(plugins), 0u);
    REQUIRE(fs::exists(outside / platform_module_name("plugin_outside")));
    REQUIRE_FALSE(ds::packaged::prune_unpackaged_module(
            plugins, plugins / "plugin_link" / platform_module_name("plugin_outside")));
    REQUIRE(fs::exists(outside / platform_module_name("plugin_outside")));
    remove_link(plugins / "plugin_link");
}

TEST_CASE("test_packaged_module/tree_is_packaged_does_not_follow_links") {
    const auto base = temp_dir("ds_pkg_tree_link");
    TempDirGuard guard{base};
    const auto plugins = base / "plugins";
    const auto outside = base / "outside";
    write_file(ds::packaged::packaged_path(outside / platform_module_name("plugin_twin")), "T");
    fs::create_directories(plugins);
    REQUIRE(make_dir_link(plugins / "plugin_link", outside));
    REQUIRE_FALSE(ds::packaged::tree_is_packaged(plugins));
    remove_link(plugins / "plugin_link");
}

TEST_CASE("test_packaged_module/materialize_in_root_pins_directory") {
    const auto base = temp_dir("ds_pkg_in_root");
    TempDirGuard guard{base};
    const auto real = base / "real";
    const auto canonical = real / "sdk_a.dll";
    const auto twin = module_payload("TWIN");
    write_file(ds::packaged::packaged_path(canonical), twin);
    const auto identity = ds::packaged::pack_root_identity(real);
    REQUIRE(identity.valid);
    REQUIRE(ds::packaged::materialize_in_root(real, "sdk_a.dll", &identity));
    REQUIRE_EQ(read_file(canonical), twin);
    // No staging leftovers.
    for (const auto &entry : fs::directory_iterator(real)) {
        REQUIRE(entry.path().filename().string().find(ds::packaged::kMaterializeTempSuffix) ==
                std::string::npos);
    }
    // Wrong expected root identity is refused (path swap between admission and copy).
    const auto other = base / "other";
    write_file(ds::packaged::packaged_path(other / "sdk_b.dll"), module_payload("OTHER"));
    REQUIRE_FALSE(ds::packaged::materialize_in_root(other, "sdk_b.dll", &identity));
    REQUIRE_FALSE(fs::exists(other / "sdk_b.dll"));
    // Multi-component / traversal names are refused.
    REQUIRE_FALSE(ds::packaged::materialize_in_root(real, "a/b.dll", &identity));
    REQUIRE_FALSE(ds::packaged::materialize_in_root(real, "..", &identity));
    REQUIRE_FALSE(ds::packaged::materialize_in_root(real, "", &identity));
}

TEST_CASE("test_packaged_module/materialize_in_root_rejects_links") {
    const auto base = temp_dir("ds_pkg_in_root_link");
    TempDirGuard guard{base};
    const auto real = base / "real";
    const auto outside = base / "outside";
    write_file(ds::packaged::packaged_path(real / "sdk_ok.dll"), module_payload("OK"));
    write_file(outside / "sdk_ok.dll", module_payload("OUTSIDE"));
    fs::create_directories(real);
    REQUIRE(make_dir_link(base / "real_link", real));
    const auto identity = ds::packaged::pack_root_identity(real);
    REQUIRE(identity.valid);
    // A linked root is never opened, even with the real directory's identity.
    REQUIRE_FALSE(ds::packaged::materialize_in_root(base / "real_link", "sdk_ok.dll",
                                                    &identity));
    REQUIRE_FALSE(fs::exists(real / "sdk_ok.dll"));
    remove_link(base / "real_link");
    // A linked twin is rejected.
    const auto linked_dir = base / "linked";
    fs::create_directories(linked_dir);
    // A file symlink (when permitted) or a junction: both are reparse points.
    REQUIRE(make_file_link(ds::packaged::packaged_path(linked_dir / "sdk_x.dll"), outside));
    const auto linked_identity = ds::packaged::pack_root_identity(linked_dir);
    REQUIRE(linked_identity.valid);
    REQUIRE_FALSE(ds::packaged::materialize_in_root(linked_dir, "sdk_x.dll",
                                                    &linked_identity));
    REQUIRE_FALSE(fs::exists(linked_dir / "sdk_x.dll"));
    remove_link(ds::packaged::packaged_path(linked_dir / "sdk_x.dll"));
}

// A real, complete image (this test binary: PE on Windows, ELF elsewhere) so "torn
// copy" checks exercise the platform's validator.
static fs::path self_image() {
#if defined(_WIN32)
    wchar_t buf[MAX_PATH] = {};
    const DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    REQUIRE_NE(n, 0);
    REQUIRE_LT(n, MAX_PATH);
    return fs::path(buf);
#else
    return fs::path("/proc/self/exe");
#endif
}

#if defined(_WIN32)
// PE stamps: a rebuild that keeps the same file size must still be detected. TimeDateStamp
// lives at lfanew+8 (behind "PE\0\0" and the Machine/NumberOfSections half of the COFF
// header); read from the wrong offset it is just Machine|Sections<<16, i.e. constant for a
// given layout — every same-size rebuild then looks identical and a replaced ".pkg" is
// ignored in favour of the stale derivative.
TEST_CASE("test_packaged_module/pe_time_stamp_detects_same_size_rebuild") {
    const auto dir = temp_dir("ds_pkg_stamp");
    TempDirGuard guard{dir};
    const auto canonical = dir / "Injector.dll";
    const auto twin = ds::packaged::packaged_path(canonical);
    fs::copy_file(self_image(), canonical);
    fs::copy_file(self_image(), twin);
    // Identical build: present, never rewritten.
    const auto before = fs::last_write_time(canonical);
    REQUIRE(ds::packaged::exists_or_materialize(canonical));
    REQUIRE_EQ(fs::last_write_time(canonical), before);

    std::uint32_t lfanew = 0;
    {
        std::ifstream in(twin, std::ios::binary);
        in.seekg(0x3C);
        in.read(reinterpret_cast<char *>(&lfanew), sizeof(lfanew));
        REQUIRE(in);
    }
    {
        std::fstream io(twin, std::ios::binary | std::ios::in | std::ios::out);
        std::uint32_t stamp = 0;
        io.seekg(static_cast<std::streamoff>(lfanew) + 8);
        io.read(reinterpret_cast<char *>(&stamp), sizeof(stamp));
        REQUIRE(io);
        stamp ^= 0x5A5A5A5Au;
        io.seekp(static_cast<std::streamoff>(lfanew) + 8);
        io.write(reinterpret_cast<const char *>(&stamp), sizeof(stamp));
        REQUIRE(io);
    }
    REQUIRE_EQ(fs::file_size(canonical), fs::file_size(twin)); // same size: only the stamp differs
    REQUIRE(ds::packaged::exists_or_materialize(canonical));
    REQUIRE_EQ(read_file(canonical), read_file(twin));
}
#endif

static size_t count_temp_files(const fs::path &dir) {
    size_t n = 0;
    for (const auto &entry : fs::directory_iterator(dir)) {
        if (entry.path().filename().string().find(ds::packaged::kMaterializeTempSuffix) !=
            std::string::npos) {
            ++n;
        }
    }
    return n;
}

// Concurrent materialize of the same module (client + Master + Caves booting together):
// every writer stages into a private temp and only the atomic replace publishes, so the
// canonical file is never missing or half-written and no temp is left behind.
TEST_CASE("test_packaged_module/concurrent_materialize_is_safe") {
    const auto dir = temp_dir("ds_pkg_race");
    TempDirGuard guard{dir};
    const auto canonical = dir / "Injector.dll";
    fs::copy_file(self_image(), ds::packaged::packaged_path(canonical));
    REQUIRE_FALSE(fs::exists(canonical));
    const auto expected = fs::file_size(self_image());

    // Transient open failures are legitimate while a peer swaps the name; a *wrong size*
    // (a half-published file) is the corruption this guards against.
    auto published_ok = [&] {
        for (int attempt = 0; attempt < 20; ++attempt) {
            std::error_code ec;
            const auto size = fs::file_size(canonical, ec);
            if (!ec) {
                return size == expected;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return false;
    };

    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    threads.reserve(8);
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < 25; ++i) {
                (void)ds::packaged::materialize(canonical);
                if (!published_ok()) {
                    ++failures;
                }
            }
        });
    }
    for (auto &th : threads) {
        th.join();
    }
    REQUIRE_EQ(failures.load(), 0);
    REQUIRE_EQ(fs::file_size(canonical), fs::file_size(self_image()));
    REQUIRE_EQ(count_temp_files(dir), 0);
}

// An item update rewriting the twin can hand us a half-written file: refuse to publish it
// (a truncated PE has sections past EOF) instead of clobbering a working canonical.
TEST_CASE("test_packaged_module/torn_twin_is_refused") {
    const auto dir = temp_dir("ds_pkg_torn");
    TempDirGuard guard{dir};
    const auto canonical = dir / "lua51DS.dll";
    write_file(canonical, "WORKING-OLD");
    const auto twin = ds::packaged::packaged_path(canonical);
    fs::copy_file(self_image(), twin);
    const auto full = fs::file_size(twin);
    fs::resize_file(twin, full / 2); // keep the headers, cut the payload

    REQUIRE_FALSE(ds::packaged::materialize(canonical));
    REQUIRE_EQ(read_file(canonical), "WORKING-OLD");
    REQUIRE_EQ(count_temp_files(dir), 0);
}

#if defined(_WIN32)
// Closes the handle on the way out, so a failing assertion cannot leak it.
struct HandleGuard {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit HandleGuard(HANDLE handle) : h(handle) {}
    ~HandleGuard() {
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        }
    }
};

TEST_CASE("test_packaged_module/locked_canonical_is_kept") {
    const auto dir = temp_dir("ds_pkg_locked");
    TempDirGuard guard{dir};
    const auto canonical = dir / "plugin_core_vm.dll";
    write_file(canonical, "IN-USE");
    write_file(ds::packaged::packaged_path(canonical), "NEWER-BUILD");
    {
        // No share flags: models another process holding the image mapped. The
        // handle is released before the file is read back -- the exclusive open
        // would otherwise make read_file() see an unopenable file.
        HANDLE h = CreateFileW(canonical.wstring().c_str(), GENERIC_READ, 0, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        HandleGuard handle_guard{h};
        REQUIRE_NE(h, INVALID_HANDLE_VALUE);
        const bool written = ds::packaged::materialize(canonical);
        REQUIRE_FALSE(written);
    }
    REQUIRE_EQ(read_file(canonical), "IN-USE"); // old bytes survive; next boot retries
    REQUIRE_FALSE(fs::exists(ds::packaged::materialize_temp_path(canonical)));
}
#endif
