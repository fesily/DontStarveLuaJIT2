#include "SymbolDatabase.hpp"

#include "SymbolDocument.hpp"

#include <set>

namespace native_sdk {
    std::map<std::string, BindingState> load_symbols(const DatabaseInput &input, const std::string &platform,
                                                     std::size_t image_size, const BindingTable &table,
                                                     const std::set<std::string> *requested) {
        const auto source = input.path.string();
        const auto doc = detail::read_database(input.path);
        if (doc["platform"] != platform)
            throw std::runtime_error(source + ": missing or mismatched platform");
        if (doc["module_sha256"] != input.module_sha256)
            throw std::runtime_error(source + ": invalid or mismatched module_sha256");

        // Count every overload, including explicitly bound ones, before narrowing the search.
        std::map<std::string, std::vector<std::string>> names;
        for (const auto &[key, entry]: table) {
            if (entry.signature.importable()) names[key.substr(0, key.find('('))].push_back(key);
        }
        std::map<std::string, std::set<Position>> candidates;
        std::map<std::string, BindingState> result;
        std::size_t index = 0;
        for (const auto &row: doc["ranges"]) {
            const auto location = source + ": ranges[" + std::to_string(index++) + "]";
            const auto begin = row[0].get<std::uint64_t>();
            const auto end = row[1].get<std::uint64_t>();
            const auto &name = row[2].get_ref<const std::string &>();
            std::string key = name;
            if (input.allow_unique_names && name.find('(') == std::string::npos) {
                auto found = names.find(name);
                if (found == names.end() || found->second.size() != 1) continue;
                key = found->second.front();
            }
            if (requested && !requested->contains(key)) continue;
            const auto entry = table.find(key);
            if (entry == table.end() || !entry->second.signature.importable() || entry->second.signature.dynamic_field ||
                entry->second.bindings.contains(platform) || entry->second.rules.contains(platform))
                continue;
            auto &state = result[key];
            state.database_source = source;
            if (!state.resolution) state.resolution = Resolution{ResolutionStatus::Missing, 0, {}, {}};
            auto &resolution = *state.resolution;
            ++resolution.raw_hits;
            if (end > image_size) {
                resolution.status = ResolutionStatus::OutOfRange;
                resolution.detail = location + ": " + key + " outside image";
                continue;
            }
            candidates[key].insert(static_cast<Position>(begin));
        }
        for (auto &[key, state]: result) {
            auto &resolution = *state.resolution;
            state.status = BindingStatus::Failed;
            if (resolution.status == ResolutionStatus::OutOfRange) continue;
            const auto &positions = candidates.at(key);
            resolution.targets.assign(positions.begin(), positions.end());
            if (positions.size() == 1) {
                resolution.status = ResolutionStatus::Resolved;
                state.status = BindingStatus::Located;
            } else {
                resolution.status = ResolutionStatus::Ambiguous;
                resolution.detail = source + ": conflicting RVAs for " + key;
            }
        }
        return result;
    }
}// namespace native_sdk
