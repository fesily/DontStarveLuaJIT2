#include <filesystem>
#include <string>
#include <string_view>
#include <format>
#include <charconv>
#include <Windows.h>
#include <spdlog/spdlog.h>
#include <fstream>
#include <string>
#include "platform.hpp"
#include "config/InjectorHostConfig.hpp"
#include "config/path/ConfigPaths.hpp"
#include "PersistentString.hpp"
#include "config/sources/LuajitConfigFile.hpp"
#include "util/PathText.hpp"
#include "util/Unsafedata.hpp"

using namespace std::literals;

std::filesystem::path getGameDir();
const std::optional<luajit_config>& getLuajitConfig();

static std::optional<std::filesystem::path> getModDir() {
    auto& config = getLuajitConfig();
    if (config && !config->modmain_path.empty())
        return std::filesystem::path(config->modmain_path).parent_path();
    return std::nullopt;
}

static std::optional<std::filesystem::path> getModinfoLuaPath() {
    auto dir = getModDir();
    if (dir)
        return dir.value() / "modinfo.lua";
    return std::nullopt;
}

static bool mod_has_removed() {
    auto p = getModinfoLuaPath();
    if (p)
        return !std::filesystem::exists(p.value());
    return false;
}

auto hashfile(std::filesystem::path path) {
    std::string hash;
    std::ifstream ss(path);
    while (!ss.eof()) {
        std::string buf;
        buf.resize(512);
        ss.read(buf.data(), 512);
        size_t read_bytes = ss.gcount();
        hash += std::hash<std::string_view>{}({buf.data(), read_bytes});
    }
    return std::hash<std::string>{}(hash);
}

static std::string md5_dir(std::filesystem::path dir) {
    std::string result;
    for (auto &p: std::filesystem::recursive_directory_iterator(dir)) {
        if (p.is_regular_file()) {
            result += std::to_string(hashfile(p));
        }
    }
    return std::to_string(std::hash<std::string>{}(result));
}

static auto need_updater() {
    auto modDir = getModDir();
    if (!modDir)
        return std::tuple{false, false};

    auto binDir = modDir.value() / "bin64" /
                  #ifdef _WIN32
                  "windows"
                  #else
                  "linux"
#endif
    ;
    bool needRestart = false;
    bool needUpdate = false;
    auto gameBinDir = getExePath().parent_path();
    for (auto &p: std::filesystem::recursive_directory_iterator(binDir)) {
        if (p.is_regular_file()) {
            auto filename = ds::util::path_to_utf8(p.path().filename());

            if (filename.ends_with(".dll") || filename.ends_with(".so")) {
                auto gamePath = gameBinDir / filename;
                if (!std::filesystem::exists(gamePath) || hashfile(gamePath) != hashfile(p)) {
                    needUpdate = true;
#ifdef _WIN32
                    if (filename == "Winmm.dll")
                    {
                        needRestart = true;
                    }
#endif
                }
            }
        }
    }
    return std::tuple{needUpdate, needRestart};
}

void updater();

static auto unsetup_pre(std::filesystem::path game_dir) {
    return "rm Winmm.dll";
}

static std::optional<const char *> setup_pre(std::filesystem::path game_dir) {
    auto modDir = getModDir();
    if (!modDir) {
        return std::nullopt;
    }
    auto bin_dir = modDir.value() / "bin64" / "windows";
    // Consumed by install.bat through the ANSI environment: keep ANSI when it maps
    // and never throw on a folder the code page cannot represent.
    auto bin_dir_copy = ds::util::path_to_native_lossy(bin_dir.make_preferred());
    auto game_dir_copy = ds::util::path_to_native_lossy(game_dir.make_preferred());

    char path[MAX_PATH];
    HMODULE hmod;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (const char *) &updater, &hmod);
    GetModuleFileNameA(hmod, path, MAX_PATH);
    SetEnvironmentVariableA("GAME_DIR", game_dir_copy.c_str());
    SetEnvironmentVariableA("BIN_DIR", bin_dir_copy.c_str());
    return "xcopy $Env:BIN_DIR $Env:GAME_DIR /C /Y";
}

static void installer(bool setup, bool restart) {
    STARTUPINFO si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);

    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));

    auto game_dir = getGameDir() / "bin64";
    std::string update_cmd;
    if (setup) {
        auto cmd = setup_pre(game_dir);
        if (!cmd)
            return;
        update_cmd = cmd.value();
    } else {
        update_cmd = unsetup_pre(game_dir);
    }
    //powershell -NoExit -Command Wait-Process 13860; rm winmm.dll;start dontstarve_steam_x64.exe
#define DEBUG_SHELL !NDEBUG
    auto cmd = std::format("powershell"
                           #if !NDEBUG
                           " -NoExit"
                           #endif
                           " -Command Wait-Process {};sleep 3; {};"
#ifdef ENABLE_STEAM_SUPPORT
            "start steam://rungameid/322330;"
#endif
            ,
                           GetCurrentProcessId(), update_cmd);
#ifndef ENABLE_STEAM_SUPPORT
    cmd += std::format("start {}", ds::util::path_to_native_lossy(getExePath().filename()));
#endif
    spdlog::info("run shell:{}", cmd);
    if (CreateProcessA(NULL, cmd.data(), NULL, NULL, FALSE, CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi)) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        if (restart) {
            if (!setup) {
                auto p = getModinfoLuaPath();
                if (p && std::filesystem::exists(p.value())) {
                    std::filesystem::remove(p.value());
                }
            }
            std::exit(0);
        }
    }
}


// auto updater
#if 0

std::filesystem::path getUserDoctmentDir() {
    static auto p = []() -> std::filesystem::path {
        char path[MAX_PATH];
        SHGetFolderPathA(NULL, CSIDL_MYDOCUMENTS, NULL, 0, path);
        return path;
    }();
    return p;
}

std::filesystem::path getKleiDoctmentDir() {
    return getUserDoctmentDir() / "klei";
}

std::filesystem::path getKleiGameDoctmentDir() {
    constexpr auto game_doctment_name = "DoNotStarveTogether";
    return getKleiDoctmentDir() / game_doctment_name;
}

std::filesystem::path getGameDir() {
    static std::filesystem::path p = getExePath().parent_path().parent_path();
    return p;
}

#ifdef ENABLE_STEAM_SUPPORT
std::optional<std::filesystem::path> getGameUserDoctmentDir()
{
    auto userid = InjectorCtx::instance()->steam_account_id;
    if (userid != 0)
        return getKleiGameDoctmentDir() / std::to_string(userid);
    return std::nullopt;
}
std::optional<std::filesystem::path> GetClientSaveDir()
{
    auto dir = getGameUserDoctmentDir();
    if (dir)
        return dir.value() / "client_save";
    return std::nullopt;
}

std::optional<std::filesystem::path> getModindexPath()
{
    auto dir = GetClientSaveDir();
    if (dir)
        return dir.value() / "modindex";
    return std::nullopt;
}
#endif

const std::optional<luajit_config>& getLuajitConfig() {
    static auto config = luajit_config::read_from_file(
        ds::unsafedata::config_path(ds::config::path::GetClientSaveDirForAccount(
            InjectorCtx::instance()->steam_account_id)));
    return config;
}


void updater();

void installer(bool unsetup);

    if (isClientMod && !std::string_view(GetCommandLineA()).contains("-disable_check_luajit_mod")) {
        updater();
    } else {
        std::atexit(updater);
    }
#endif
void updater() {
    if (mod_has_removed()) {
        spdlog::info("mod removed, unsetup it!");
        installer(false, true);
        return;
    }
    auto [needUpdate, needRestart] = need_updater();
    if (!needUpdate)
        return;
    installer(true, needRestart);
}
