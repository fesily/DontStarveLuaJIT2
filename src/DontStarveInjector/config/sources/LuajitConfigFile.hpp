#pragma once
#include <string>
#include <optional>
#include <filesystem>

struct luajit_config {
    std::string modmain_path;
    bool server_disable_luajit = false;
    static std::optional<luajit_config> read_from_file(const std::filesystem::path &path);
};
