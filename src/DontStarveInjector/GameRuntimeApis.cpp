// L0 residual GAME_API: installer update + mod version + process hygiene.
// fps.render → plugin_fps_render; network.tick → plugin_network_tick.
#include "config/InjectorHostConfig.hpp"
#include "MemorySignature.hpp"
#include "core/PluginPath.hpp"
#include "core/SignatureManager.hpp"
#include "util/inlinehook.hpp"

#include <filesystem>
#include <frida-gum.h>

#ifdef _WIN32
#define NOMINMAX
#include <Windows.h>
#endif

DONTSTARVEINJECTOR_GAME_API int DS_LUAJIT_update(const char *, int tt) {
#ifdef _WIN32
    if (tt != 0 && tt != 1) {
        return 0;
    }
    const auto mod_dir = ds::plugin::injector_module_dir();
    if (mod_dir.empty()) {
        return 0;
    }
    const auto installer = mod_dir / "install.bat";
    if (!std::filesystem::is_regular_file(installer)) {
        return 0;
    }
    std::wstring cmd = tt == 1 ? L"cmd /C .\\install.bat uninstall" : L"cmd /C .\\install.bat";
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));
    if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NEW_CONSOLE,
                       nullptr, mod_dir.c_str(), &si, &pi)) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return 1;
    }
#endif
    return 0;
}

DONTSTARVEINJECTOR_GAME_API const char *DS_LUAJIT_get_mod_version() {
    return MOD_VERSION;
}

static void replace_set_thread_name() {
#ifdef _WIN32
    // Pattern lives in core/InjectorSignatures.cpp; the provider is registered
    // before LoadGameModConfig() calls us.
    ds::sig::ResolveReport report{};
    if (ds::sig::resolve_entry("injector.set_thread_name", &report) && report.target_va != 0) {
        static auto set_thread_name = +[](uint32_t /*thread_id*/, const char *name) {
            if (name) {
                SetThreadDescription(GetCurrentThread(), std::filesystem::path{name}.c_str());
            }
        };
        Hook((uint8_t *)report.target_va, (uint8_t *)set_thread_name);
    }
#endif
}

extern "C" void LoadGameModConfig() {
#ifdef _WIN32
    replace_set_thread_name();
#endif
}
