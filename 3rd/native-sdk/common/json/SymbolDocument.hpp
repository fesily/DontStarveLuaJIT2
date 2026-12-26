#pragma once

#include <nlohmann/json.hpp>

#include <filesystem>

namespace native_sdk::detail {
    nlohmann::json read_json(const std::filesystem::path &path);
    // Both consumers validate the same wire format. Only the runtime has an independent module digest.
    nlohmann::json read_database(const std::filesystem::path &path);
}// namespace native_sdk::detail
