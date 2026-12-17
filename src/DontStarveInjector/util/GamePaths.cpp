#include "GamePaths.hpp"

#include "PathText.hpp"
#include "util/DarwinCmdline.hpp"

#include <array>
#include <cstdint>
#include <fstream>
#include <string>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <Windows.h>
#  if defined(_MSC_VER)
#    pragma comment(lib, "Shell32.lib")
#  endif
#elif defined(__APPLE__)
#  include <mach-o/dyld.h>
#else
#  include <unistd.h>
#endif

namespace ds::util {
namespace {

std::filesystem::path g_executable_override;
std::vector<std::string> g_cmdline_override;
bool g_has_cmdline_override = false;

} // namespace

std::filesystem::path executable_path() {
    if (!g_executable_override.empty()) {
        return g_executable_override;
    }
#if defined(_WIN32)
    std::array<wchar_t, 32768> buffer{};
    const DWORD written = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (written == 0 || written >= buffer.size()) {
        return {};
    }
    return std::filesystem::path(std::wstring(buffer.data(), written));
#elif defined(__APPLE__)
    std::uint32_t size = 0;
    if (_NSGetExecutablePath(nullptr, &size) != -1 || size == 0) {
        return {};
    }
    std::string buffer(size, '\0');
    if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
        return {};
    }
    buffer.resize(size > 0 ? size - 1 : 0);
    return std::filesystem::path(buffer);
#else
    std::array<char, 4096> buffer{};
    const ssize_t written = ::readlink("/proc/self/exe", buffer.data(), buffer.size() - 1);
    if (written <= 0) {
        return {};
    }
    return std::filesystem::path(std::string(buffer.data(), static_cast<std::size_t>(written)));
#endif
}

std::filesystem::path executable_dir() {
    const auto exe = executable_path();
    return exe.empty() ? std::filesystem::path{} : exe.parent_path();
}

std::vector<std::string> utf8_command_line() {
    if (g_has_cmdline_override) {
        return g_cmdline_override;
    }
    std::vector<std::string> out;
#if defined(_WIN32)
    int count = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &count);
    if (argv == nullptr) {
        return out;
    }
    out.reserve(static_cast<std::size_t>(count));
    for (int i = 0; i < count; ++i) {
        out.push_back(path_to_utf8(std::filesystem::path(argv[i])));
    }
    LocalFree(argv);
#elif defined(__APPLE__)
    // No /proc on Darwin; see util/DarwinCmdline.hpp.
    for (auto &token: ds::util::darwin_cmdline_tokens()) {
        out.push_back(std::move(token));
    }
#else
    std::ifstream file("/proc/self/cmdline", std::ios::binary);
    std::string token;
    while (std::getline(file, token, '\0')) {
        if (!token.empty()) {
            out.push_back(std::move(token));
        }
    }
#endif
    return out;
}

std::filesystem::path command_line_ugc_content_root() {
    const auto tokens = utf8_command_line();
    for (std::size_t i = 0; i + 1 < tokens.size(); ++i) {
        if (tokens[i] == "-ugc_directory" && !tokens[i + 1].empty()) {
            return path_from_utf8(tokens[i + 1]) / "content" / "322330";
        }
    }
    return {};
}

std::filesystem::path workshop_content_root() {
    const auto command_line_root = command_line_ugc_content_root();
    if (!command_line_root.empty()) {
        return command_line_root;
    }
    const auto exe_dir = executable_dir();
    if (exe_dir.empty()) {
        return {};
    }
    // <steamapps>/common/<game>/bin64 -> <steamapps>/workshop/content/322330
    const auto steamapps = exe_dir.parent_path().parent_path().parent_path();
    if (steamapps.empty()) {
        return {};
    }
    return steamapps / "workshop" / "content" / "322330";
}

void set_executable_path_for_test(const std::filesystem::path &path_or_empty) {
    g_executable_override = path_or_empty;
}

void set_command_line_for_test(const std::vector<std::string> &args_or_empty) {
    g_cmdline_override = args_or_empty;
    g_has_cmdline_override = !args_or_empty.empty();
}

} // namespace ds::util
