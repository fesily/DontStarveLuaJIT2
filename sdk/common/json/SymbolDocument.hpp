#pragma once

#include <nlohmann/json.hpp>

#include <filesystem>

namespace dst::sdk::detail {
    nlohmann::json read_json(const std::filesystem::path &path);
    // Both consumers validate the same wire format. Only the runtime has an independent module digest.
    nlohmann::json read_database(const std::filesystem::path &path);
}// namespace dst::sdk::detail
