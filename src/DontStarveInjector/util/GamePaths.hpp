#pragma once
// Process-level game paths that both the bootstrap shell and the Injector core
// need: the real executable location, UTF-8 command-line tokens and the
// Workshop content directory.
//
// These live in a header-only-free TU with no dependency on the bootstrap
// library so the Injector core (enabled-mod admission, sdk/steam/Workshop) uses
// the same UTF-8 sources instead of a narrow getenv/get_cmds copy.
#include <filesystem>
#include <string>
#include <vector>

namespace ds::util {

// Real executable (not the stub). Empty when the platform query fails.
std::filesystem::path executable_path();
std::filesystem::path executable_dir();

// Command-line tokens as UTF-8 text (Windows: CommandLineToArgvW; POSIX:
// /proc/self/cmdline). Never narrowed through the ANSI code page.
std::vector<std::string> utf8_command_line();

// `-ugc_directory <root>` first non-empty value as a content root
// (`<root>/content/322330`); empty when the flag is absent.
std::filesystem::path command_line_ugc_content_root();
// `-ugc_directory <root>` first non-empty value, else the Steam default derived
// from the executable path: <steamapps>/workshop/content/322330. Does not
// require the directory to exist.
std::filesystem::path workshop_content_root();

// Test seams (production never sets these).
void set_executable_path_for_test(const std::filesystem::path &path_or_empty);
void set_command_line_for_test(const std::vector<std::string> &args_or_empty);

} // namespace ds::util
