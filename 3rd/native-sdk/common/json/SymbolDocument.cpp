#include "SymbolDocument.hpp"

#include <fstream>
#include <set>

namespace native_sdk::detail {
    nlohmann::json read_json(const std::filesystem::path &path) {
        using Json = nlohmann::json;
        std::ifstream stream(path, std::ios::binary);
        if (!stream) throw std::runtime_error("cannot open JSON: " + path.string());
        // JSON normally keeps the last duplicate key, including identity fields.
        std::vector<std::set<std::string>> keys;
        try {
            return Json::parse(stream, [&](int, Json::parse_event_t event, Json &value) {
                if (event == Json::parse_event_t::object_start) keys.emplace_back();
                if (event == Json::parse_event_t::object_end) keys.pop_back();
                if (event == Json::parse_event_t::key && !keys.back().insert(value.get<std::string>()).second)
                    throw std::runtime_error(path.string() + ": duplicate JSON key " + value.dump());
                return true;
            });
        } catch (const Json::exception &error) {
            throw std::runtime_error(path.string() + ": " + error.what());
        }
    }

    nlohmann::json read_database(const std::filesystem::path &path) {
        const auto source = path.string();
        auto doc = read_json(path);
        if (!doc.is_object() || !doc.contains("ranges") || !doc["ranges"].is_array())
            throw std::runtime_error(source + ": expected a ranges array");
        if (!doc.contains("platform") || !doc["platform"].is_string() || doc["platform"] == "")
            throw std::runtime_error(source + ": missing or invalid platform");
        if (!doc.contains("module_sha256") || !doc["module_sha256"].is_string())
            throw std::runtime_error(source + ": missing module_sha256");
        const auto &digest = doc["module_sha256"].get_ref<const std::string &>();
        if (digest.size() != 64 || digest.find_first_not_of("0123456789abcdef") != std::string::npos)
            throw std::runtime_error(source + ": invalid module_sha256");
        std::size_t index = 0;
        for (const auto &row: doc["ranges"]) {
            const auto location = source + ": ranges[" + std::to_string(index++) + "]";
            if (!row.is_array() || row.size() != 3 || !row[0].is_number_unsigned() || !row[1].is_number_unsigned() ||
                !row[2].is_string() || row[2].get_ref<const std::string &>().empty())
                throw std::runtime_error(location + ": expected [start_rva, end_rva, name]");
            if (row[0].get<std::uint64_t>() >= row[1].get<std::uint64_t>())
                throw std::runtime_error(location + ": invalid half-open range");
        }
        return doc;
    }
}// namespace native_sdk::detail
