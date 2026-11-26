#include "Workshop.hpp"
#include "util/GamePaths.hpp"
#include "util/PathText.hpp"

#include <algorithm>
#include <string>
#include <spdlog/fmt/std.h>
#include <spdlog/spdlog.h>

namespace ds::sdk::steam {
namespace {

std::optional<std::filesystem::path> steam_root;
std::optional<std::filesystem::path> content_directory;
std::string absolute_directory;
bool directory_resolved = false;

} // namespace

void SetWorkshopDirectory(const char *folder) {
    if (folder != nullptr) {
        steam_root = folder;
        content_directory.reset();
        absolute_directory.clear();
        directory_resolved = false;
    }
}

const std::optional<std::filesystem::path> &GetWorkshopDirectory() {
    if (!directory_resolved) {
        // `-ugc_directory` (UTF-8 command line) wins; then a path captured from
        // the Steam UGC hook; the exe-derived Steam default is the last fallback.
        auto command_line_root = ds::util::command_line_ugc_content_root();
        if (!command_line_root.empty()) {
            content_directory = std::move(command_line_root);
        } else if (steam_root) {
            content_directory = *steam_root / "content" / "322330";
        } else {
            auto exe_root = ds::util::workshop_content_root();
            if (!exe_root.empty()) {
                content_directory = std::move(exe_root);
            }
        }
        directory_resolved = true;
    }
    return content_directory;
}

const char *GetAbsoluteWorkshopDirectory() {
    const auto &directory = GetWorkshopDirectory();
    if (!directory) {
        return nullptr;
    }
    if (absolute_directory.empty()) {
        // Steamworks takes UTF-8 path strings.
        absolute_directory =
            ds::util::path_to_utf8_generic(std::filesystem::absolute(*directory));
    }
    return absolute_directory.c_str();
}

} // namespace ds::sdk::steam

const char *DS_LUAJIT_get_workshop_dir() {
    return ds::sdk::steam::GetAbsoluteWorkshopDirectory();
}
