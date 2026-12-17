#include "InjectorBootstrap.hpp"

#include "config/path/ModFolderAliases.hpp"
#include "core/PackagedModule.hpp"
#include "util/PathText.hpp"
#include "util/DarwinCmdline.hpp"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <Windows.h>
#  include <shellapi.h>
#else
#  include <limits.h>
#  include <unistd.h>
#endif
#if !defined(_WIN32)
#  include <dlfcn.h>
#endif
#if defined(__APPLE__)
#  include <mach-o/dyld.h>
#endif


namespace ds::bootstrap {
namespace {

namespace fs = std::filesystem;

std::mutex g_state_mu;
std::string g_last_source;
fs::path g_marker_game_root_override;
fs::path g_exe_dir_override;
std::vector<std::string> g_cmdline_override;
bool g_has_cmdline_override = false;
bool g_logged_failure = false;
std::mutex g_dll_search_mu;
std::unordered_set<std::filesystem::path, ds::util::PathHash> g_added_dll_dirs;


void log_once_tag(const char *msg) {
    static std::mutex mu;
    static std::unordered_set<std::string> seen;
    std::lock_guard lock(mu);
    if (!seen.insert(msg).second) {
        return;
    }
    std::fprintf(stderr, "[ds-bootstrap] %s\n", msg);
    std::fflush(stderr);
}

std::string trim_copy(std::string s) {
    auto is_space = [](unsigned char c) { return std::isspace(c) != 0; };
    while (!s.empty() && is_space(static_cast<unsigned char>(s.front()))) {
        s.erase(s.begin());
    }
    while (!s.empty() && is_space(static_cast<unsigned char>(s.back()))) {
        s.pop_back();
    }
    return s;
}

// Environment value as a path: wide on Windows, UTF-8 on POSIX. Empty when
// unset/empty. Copying out of the CRT buffer immediately also removes the shared
// thread_local storage that used to make two env reads alias each other.
fs::path env_path(const char *key) {
#if defined(_WIN32)
    const std::wstring wkey(key, key + std::strlen(key));
    wchar_t *buf = nullptr;
    size_t len = 0;
    if (_wdupenv_s(&buf, &len, wkey.c_str()) != 0 || buf == nullptr || len == 0 ||
        buf[0] == L'\0') {
        free(buf);
        return {};
    }
    fs::path value(buf);
    free(buf);
    return value;
#else
    const char *v = std::getenv(key);
    return (v != nullptr && *v != '\0') ? ds::util::path_from_utf8(v) : fs::path{};
#endif
}

fs::path production_exe_path() {
#if defined(_WIN32)
    wchar_t buf[MAX_PATH];
    const DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return {};
    }
    return fs::path(buf);
#else
    char buf[PATH_MAX];
#if defined(__APPLE__)
    // No /proc on Darwin; without this the stub cannot derive the game root,
    // i.e. neither the resolve pin nor the mod scan would ever be found.
    uint32_t size = static_cast<uint32_t>(sizeof(buf));
    if (_NSGetExecutablePath(buf, &size) != 0) {
        return {};
    }
#else
    const ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) {
        return {};
    }
    buf[n] = '\0';
#endif
    // A launcher may hand dyld a "./binary" form; without normalizing it the
    // game root below would be the executable's own directory.
    return fs::path(buf).lexically_normal();
#endif
}

fs::path production_exe_directory() {
    const auto exe = production_exe_path();
    return exe.empty() ? fs::path{} : exe.parent_path();
}

std::vector<std::string> production_cmdline_tokens() {
    std::vector<std::string> cmds;
#if defined(_WIN32)
    int n = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &n);
    if (!argv) {
        return cmds;
    }
    cmds.reserve(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i) {
        cmds.push_back(ds::util::path_to_utf8(fs::path(argv[i])));
    }
    LocalFree(argv);
#elif defined(__APPLE__)
    // No /proc on Darwin; the stub derives -ugc_directory and the mod root from here.
    return ds::util::darwin_cmdline_tokens();
#else
    std::ifstream file("/proc/self/cmdline");
    std::string token;
    while (std::getline(file, token, '\0')) {
        if (!token.empty()) {
            cmds.push_back(std::move(token));
        }
    }
#endif
    return cmds;
}

fs::path current_exe_dir() {
    if (!g_exe_dir_override.empty()) {
        return g_exe_dir_override;
    }
    return production_exe_directory();
}

fs::path current_game_root() {
    if (!g_marker_game_root_override.empty()) {
        return g_marker_game_root_override;
    }
    const auto exe = current_exe_dir();
    if (exe.empty()) {
        return {};
    }
    return exe.parent_path();
}

std::vector<std::string> current_cmdline() {
    if (g_has_cmdline_override) {
        return g_cmdline_override;
    }
    return production_cmdline_tokens();
}

fs::path bootstrap_data_dir() {
    const auto root = current_game_root();
    if (root.empty()) {
        return {};
    }
    return root / "data" / "unsafedata";
}

fs::path marker_path() {
    const auto dir = bootstrap_data_dir();
    return dir.empty() ? fs::path{} : dir / kMarkerFileName;
}

fs::path boot_log_file_path() {
#if defined(__APPLE__)
    // The boot log must not live inside the .app: codesign seals every file
    // under Contents/, and this file is rewritten on every launch, so the
    // bundle would fail `codesign --verify` from the first run on. The marker
    // (written by the installer, before signing) stays in data/unsafedata.
    if (const char *home = std::getenv("HOME"); home != nullptr && *home != '\0') {
        const auto dir = fs::path{home} / "Library" / "Logs" / "DontStarveLuaJIT";
        std::error_code ec;
        fs::create_directories(dir, ec);
        if (!ec) {
            return dir / kBootLogFileName;
        }
    }
#endif
    const auto dir = bootstrap_data_dir();
    return dir.empty() ? fs::path{} : dir / kBootLogFileName;
}

long current_pid() {
#if defined(_WIN32)
    return static_cast<long>(GetCurrentProcessId());
#else
    return static_cast<long>(getpid());
#endif
}

std::string timestamp_now() {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    if (localtime_s(&tm, &now) != 0) {
        return {};
    }
#else
    if (localtime_r(&now, &tm) == nullptr) {
        return {};
    }
#endif
    char buf[32]{};
    if (std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm) == 0) {
        return {};
    }
    return buf;
}

fs::path absolute_if_possible(const fs::path &p) {
    std::error_code ec;
    auto abs = fs::absolute(p, ec);
    if (ec) {
        abs = p;
    }
    auto canon = fs::weakly_canonical(abs, ec);
    return ec ? abs : canon;
}

bool is_regular_existing(const fs::path &p) {
    std::error_code ec;
    return !p.empty() && fs::is_regular_file(p, ec);
}

std::vector<fs::path> module_candidates_under_dir(const fs::path &dir) {
    std::vector<fs::path> out;
    if (dir.empty()) {
        return out;
    }
    out.push_back(dir / injector_module_filename());
    return out;
}

bool looks_like_mod_root(const fs::path &mod_root) {
    std::error_code ec;
    return fs::is_regular_file(mod_root / "modmain.lua", ec) ||
           fs::is_regular_file(mod_root / "modinfo.lua", ec) ||
           fs::is_regular_file(mod_root / "install.bat", ec) ||
           fs::is_regular_file(mod_root / "install_linux.sh", ec);
}

bool find_module_in_dir(const fs::path &dir, fs::path &out) {
    for (const auto &cand : module_candidates_under_dir(dir)) {
        if (ds::packaged::exists_or_materialize(cand)) {
            out = absolute_if_possible(cand);
            return true;
        }
    }
    return false;
}

// First non-empty `-ugc_directory` token. (sdk/steam/Workshop.cpp takes the
// first occurrence unconditionally; skipping an empty value is deliberately
// safer.) Cmdline tokens are UTF-8 text (production_cmdline_tokens uses
// path_to_utf8), so decode explicitly.
std::string custom_ugc_directory() {
    const auto cmds = current_cmdline();
    for (size_t i = 0; i + 1 < cmds.size(); ++i) {
        if (cmds[i] == "-ugc_directory" && !cmds[i + 1].empty()) {
            return cmds[i + 1];
        }
    }
    return {};
}

// Workshop content base for the mod alias scan. `-ugc_directory` is a custom
// workshop root and REPLACES the Steam default — the two are mutually exclusive,
// custom wins. The value is the workshop root (same contract as
// sdk/steam/Workshop.cpp), so the app content directory is appended here.
fs::path workshop_content_base() {
    const auto custom = custom_ugc_directory();
    if (!custom.empty()) {
        return ds::util::path_from_utf8(custom) / "content" / "322330";
    }

    const auto root = current_game_root();
    if (root.empty()) {
        return {};
    }
    // .../steamapps/common/<game> → .../steamapps/workshop/content/322330
    auto steamapps = root.parent_path().parent_path();
    // macOS: the game root is the bundle's Contents, two levels below <game>.
    // Keyed on the layout (not the host) so tests can model either shape.
    std::error_code ec;
    if (root.filename() == "Contents" && fs::is_directory(root / "MacOS", ec)) {
        steamapps = steamapps.parent_path().parent_path();
    }
    if (steamapps.empty()) {
        return {};
    }
    return steamapps / "workshop" / "content" / "322330";
}

void collect_scan_bases(std::vector<fs::path> &bases) {
    auto push_unique = [&](const fs::path &p) {
        if (p.empty()) {
            return;
        }
        for (const auto &existing : bases) {
            if (existing == p) {
                return;
            }
        }
        bases.push_back(p);
    };

    const auto exe = current_exe_dir();
    if (!exe.empty()) {
        // Game install: <game>/bin64/exe → <game>/mods
        push_unique(exe.parent_path() / "mods");
    }
    push_unique(workshop_content_base());
}

bool scan_mod_injector(fs::path &out) {
    std::vector<fs::path> bases;
    collect_scan_bases(bases);

    // Prefer roots that look real first, then any root with a module.
    for (const auto &base : bases) {
        std::error_code ec;
        if (base.empty() || !fs::is_directory(base, ec)) {
            continue;
        }
        for (const auto alias : ds::config::path::kModFolderAliases) {
            const auto mod_root = base / std::string{alias};
            if (!looks_like_mod_root(mod_root)) {
                continue;
            }
            if (find_module_in_dir(mod_root, out)) {
                return true;
            }
        }
    }
    for (const auto &base : bases) {
        std::error_code ec;
        if (base.empty() || !fs::is_directory(base, ec)) {
            continue;
        }
        for (const auto alias : ds::config::path::kModFolderAliases) {
            const auto mod_root = base / std::string{alias};
            if (find_module_in_dir(mod_root, out)) {
                return true;
            }
        }
    }
    return false;
}

bool pin_success(const fs::path &module_abs, const char *source) {
    g_last_source = source;
    (void)write_injector_marker(module_abs);
    return true;
}

// Multi-line detail for the boot log's resolve-failure record.
std::string describe_resolve_failure() {
    std::string detail;
    const auto add_line = [&detail](std::string line) {
        if (!detail.empty()) {
            detail += "\n";
        }
        detail += std::move(line);
    };

    const auto one_line = [](std::string text) {
        for (char &c : text) {
            if (c == '\r' || c == '\n') {
                c = ' ';
            }
        }
        return text;
    };
    const auto env_text = [&](const char *key) {
        const auto value = env_path(key);
        return value.empty() ? std::string{"<unset>"} : one_line(ds::util::path_to_utf8(value));
    };
    add_line("resolve: FAILED (env/marker/scan)");
    add_line("  DS_LUAJIT_INJECTOR=" + env_text(kInjectorFileEnv));
    add_line("  DS_LUAJIT_INJECTOR_DIR=" + env_text(kInjectorDirEnv));
    if (const auto ugc = custom_ugc_directory(); !ugc.empty()) {
        add_line("  -ugc_directory=" + one_line(ugc) +
                 " (workshop root; Steam default NOT scanned)");
    }

    const auto marker = marker_path();
    if (marker.empty()) {
        add_line("  marker: <unknown game root>");
    } else {
        add_line(std::string{"  marker: "} + ds::util::path_to_utf8(marker) +
                 (is_regular_existing(marker) ? " (present but unusable)" : " (missing)"));
    }

    std::vector<fs::path> bases;
    collect_scan_bases(bases);
    std::string scan;
    for (const auto &base : bases) {
        if (!scan.empty()) {
            scan += "; ";
        }
        scan += ds::util::path_to_utf8(base);
    }
    add_line(std::string{"  scan bases: "} + (scan.empty() ? "<none>" : scan));
    return detail;
}

} // namespace

const char *injector_module_filename() {
#if defined(_WIN32)
    return "Injector.dll";
#elif defined(__APPLE__)
    return "libInjector.dylib";
#else
    return "libInjector.so";
#endif
}

bool write_injector_marker(const fs::path &abs_module) {
    const auto path = marker_path();
    if (path.empty() || abs_module.empty()) {
        return false;
    }
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    if (ec) {
        return false;
    }

    const auto abs = absolute_if_possible(abs_module);
    auto tmp = path;
    tmp += ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) {
            return false;
        }
        out << ds::util::path_to_utf8(abs) << "\n";
        if (!out.good()) {
            return false;
        }
    }
    fs::rename(tmp, path, ec);
    if (ec) {
        // Windows: replace existing target.
        fs::remove(path, ec);
        fs::rename(tmp, path, ec);
        if (ec) {
            fs::remove(tmp, ec);
            return false;
        }
    }
    return true;
}

bool read_injector_marker(fs::path &out_abs) {
    const auto path = marker_path();
    if (path.empty()) {
        return false;
    }
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) {
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    std::string line;
    if (!std::getline(in, line)) {
        return false;
    }
    line = trim_copy(std::move(line));
    if (line.empty()) {
        return false;
    }
    fs::path candidate = ds::util::path_from_utf8(line);
    if (!ds::packaged::exists_or_materialize(candidate)) {
        return false;
    }
    out_abs = absolute_if_possible(candidate);
    return true;
}

std::filesystem::path boot_log_path() {
    return boot_log_file_path();
}

void reset_boot_log() {
    const auto path = boot_log_file_path();
    if (path.empty()) {
        return;
    }
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        return;
    }
    const auto exe = production_exe_path();
    out << "ds-bootstrap boot log " << timestamp_now() << " pid=" << current_pid()
        << " exe="
        << (exe.empty() ? std::string{"<unknown>"} : ds::util::path_to_utf8(exe)) << "\n";
    out.flush();
    std::fprintf(stderr, "[ds-bootstrap] boot log: %s\n", ds::util::path_to_utf8(path).c_str());
    std::fflush(stderr);
}

void append_boot_log(std::string_view line) {
    const auto path = boot_log_file_path();
    if (path.empty() || line.empty()) {
        return;
    }
    std::ofstream out(path, std::ios::binary | std::ios::app);
    if (!out) {
        return;
    }
    out << line << "\n";
    out.flush();
}

bool resolve_injector_module(std::filesystem::path &out_abs) {
    std::lock_guard lock(g_state_mu);

    // 1) DS_LUAJIT_INJECTOR file
    if (const auto file_env = env_path(kInjectorFileEnv); !file_env.empty()) {
        if (ds::packaged::exists_or_materialize(file_env)) {
            const auto abs = absolute_if_possible(file_env);
            out_abs = abs;
            return pin_success(abs, "env_file");
        }
    }

    // 2) DS_LUAJIT_INJECTOR_DIR directory
    if (const auto dir_env = env_path(kInjectorDirEnv); !dir_env.empty()) {
        fs::path found;
        if (find_module_in_dir(dir_env, found)) {
            out_abs = found;
            return pin_success(found, "env_dir");
        }
    }

    // 3) Marker
    {
        fs::path marked;
        if (read_injector_marker(marked)) {
            g_last_source = "marker";
            out_abs = marked;
            return true;
        }
    }

    // 4) Mod alias scan under <game>/mods + one workshop content base
    //    (-ugc_directory root/content/322330, else the Steam default)
    {
        fs::path found;
        if (scan_mod_injector(found)) {
            out_abs = found;
            return pin_success(found, "scan");
        }
    }

    g_last_source = "none";
    if (!g_logged_failure) {
        log_once_tag("failed to resolve real Injector module (env/marker/scan)");
        g_logged_failure = true;
    }
    return false;
}

std::filesystem::path mod_root_from_injector_module(const std::filesystem::path &abs_module) {
    // Current layout: the real module sits directly in the mod root.
    return abs_module.parent_path();
}

bool configure_injector_deps_search(const std::filesystem::path &mod_root,
                                    const std::filesystem::path &module_dir) {
#if !defined(_WIN32)
    (void)mod_root;
    (void)module_dir;
    return true;
#else
    std::lock_guard lock(g_dll_search_mu);
    // Mirror PluginPath: AddDllDirectory only - no SetDefaultDllDirectories.
    auto add = [&](const fs::path &p) {
        std::error_code ec;
        if (p.empty() || !fs::is_directory(p, ec)) {
            return;
        }
        const auto canon = fs::weakly_canonical(p, ec);
        const auto abs = ec ? p : canon;
        if (!g_added_dll_dirs.insert(abs).second) {
            return;
        }
        const auto key = ds::util::path_to_utf8_generic(abs);  // diagnostics only
        const DLL_DIRECTORY_COOKIE cookie =
            AddDllDirectory((ec ? p : canon).wstring().c_str());
        if (cookie == nullptr) {
            const DWORD err = GetLastError();
            std::fprintf(stderr,
                         "[ds-bootstrap] AddDllDirectory failed for '%s' (GetLastError=%lu)\n",
                         key.c_str(), static_cast<unsigned long>(err));
            std::fflush(stderr);
        }
    };
    if (!mod_root.empty()) {
        // Workshop layout: deps/*.dll are shipped as "*.dll.pkg" so Steam can
        // replace them while the game runs; materialize before they can be mapped.
        (void)ds::packaged::materialize_directory(mod_root / "deps");
        add(mod_root / "deps");
    }
    add(module_dir);
    return true;
#endif
}

HookStartupEntryFn load_injector_hook_entry() {
    reset_boot_log();

    std::filesystem::path abs;
    if (!resolve_injector_module(abs)) {
        append_boot_log(describe_resolve_failure());
        std::fprintf(stderr, "[ds-bootstrap] cannot resolve Injector module\n");
        std::fflush(stderr);
        return nullptr;
    }
    append_boot_log(std::string{"resolve: source="} +
                    (g_last_source.empty() ? "unknown" : g_last_source) +
                    " module=" + ds::util::path_to_utf8(abs));
    const auto mod_root = mod_root_from_injector_module(abs);
    const auto module_dir = abs.parent_path();
    (void)configure_injector_deps_search(mod_root, module_dir);

#if defined(_WIN32)
    HMODULE h = LoadLibraryExW(abs.wstring().c_str(), nullptr,
                               LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                   LOAD_LIBRARY_SEARCH_DEFAULT_DIRS |
                                   LOAD_LIBRARY_SEARCH_USER_DIRS);
    if (!h) {
        h = LoadLibraryW(abs.wstring().c_str()); // fallback
    }
    if (!h) {
        const auto err = static_cast<unsigned long>(GetLastError());
        append_boot_log(std::string{"load: FAILED LoadLibrary ("} + std::to_string(err) +
                        ") module=" + ds::util::path_to_utf8(abs));
        std::fprintf(stderr, "[ds-bootstrap] LoadLibrary failed (%lu): %s\n",
                     err, ds::util::path_to_utf8(abs).c_str());
        std::fflush(stderr);
        return nullptr;
    }
    auto fn = reinterpret_cast<HookStartupEntryFn>(
        GetProcAddress(h, "HookStartupEntry"));
    if (!fn) {
        append_boot_log(std::string{"load: missing export HookStartupEntry module="} +
                        ds::util::path_to_utf8(abs));
    }
#else
    // RTLD_LOCAL: every symbol consumed from the real Injector is taken from this
    // handle (HookStartupEntry below), and the module resolves its own imports and
    // DT_NEEDED through its own scope, so it does not need to pollute the global
    // symbol scope of the game process.
    void *h = dlopen(abs.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        const char *err = dlerror();
        append_boot_log(std::string{"load: FAILED dlopen ("} + (err ? err : "unknown") +
                        ") module=" + ds::util::path_to_utf8(abs));
        std::fprintf(stderr, "[ds-bootstrap] dlopen failed: %s (%s)\n",
                     abs.c_str(), err ? err : "unknown");
        std::fflush(stderr);
        return nullptr;
    }
    auto fn = reinterpret_cast<HookStartupEntryFn>(dlsym(h, "HookStartupEntry"));
    if (!fn) {
        append_boot_log(std::string{"load: missing export HookStartupEntry module="} +
                        ds::util::path_to_utf8(abs));
    }
#endif
    if (!fn) {
        std::fprintf(stderr, "[ds-bootstrap] missing export HookStartupEntry: %s\n",
                     ds::util::path_to_utf8(abs).c_str());
        std::fflush(stderr);
        return nullptr;
    }
    append_boot_log(std::string{"load: OK module="} + ds::util::path_to_utf8(abs));
    std::fprintf(stderr, "[ds-bootstrap] loaded Injector: %s\n", ds::util::path_to_utf8(abs).c_str());
    std::fflush(stderr);
    return fn;
}


void reset_for_test() {
    std::lock_guard lock(g_state_mu);
    g_last_source.clear();
    g_marker_game_root_override.clear();
    g_exe_dir_override.clear();
    g_cmdline_override.clear();
    g_has_cmdline_override = false;
    g_logged_failure = false;
    {
        std::lock_guard dll_lock(g_dll_search_mu);
        g_added_dll_dirs.clear();
    }
}

void set_marker_game_root_for_test(const std::filesystem::path &game_root_or_empty) {
    std::lock_guard lock(g_state_mu);
    g_marker_game_root_override = game_root_or_empty;
}

void set_exe_dir_for_test(const std::filesystem::path &exe_dir_or_empty) {
    std::lock_guard lock(g_state_mu);
    g_exe_dir_override = exe_dir_or_empty;
}

void set_cmdline_for_test(std::vector<std::string> args_or_empty) {
    std::lock_guard lock(g_state_mu);
    g_cmdline_override = std::move(args_or_empty);
    g_has_cmdline_override = true;
}

std::string last_resolve_source_for_test() {
    std::lock_guard lock(g_state_mu);
    return g_last_source;
}

} // namespace ds::bootstrap
