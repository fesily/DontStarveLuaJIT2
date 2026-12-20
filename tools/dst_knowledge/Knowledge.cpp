#include "Knowledge.hpp"
#include "SymbolDocument.hpp"

#include <limits>
#include <sstream>

namespace native_sdk {
    void import_symbols(Knowledge &knowledge, const std::filesystem::path &path, std::string revision) {
        const auto doc = detail::read_database(path);
        const BuildScope scope{doc.at("platform").get<std::string>(), doc.at("module_sha256").get<std::string>()};
        const auto source = path.string();
        const bool has_base = doc.contains("image_base");
        if (has_base && !doc.at("image_base").is_number_unsigned())
            throw std::runtime_error(source + ": invalid image_base");
        const auto base = doc.value("image_base", std::uint64_t{0});
        if (doc.contains("provenance") && (!doc.at("provenance").is_object() || (!has_base && !doc.at("provenance").empty())))
            throw std::runtime_error(source + ": expected provenance object with image_base");

        std::set<EntryClaim> batch;
        std::size_t index = 0;
        try {
            const auto module = doc.value("module", std::string{});
            for (const auto &row: doc.at("ranges")) {
                const auto begin = row[0].get<std::uint64_t>();
                const auto end = row[1].get<std::uint64_t>();
                if (end - 1 > std::numeric_limits<std::uint64_t>::max() - base)
                    throw std::runtime_error(source + ": VA overflow at ranges[" + std::to_string(index) + "]");
                Evidence evidence{{source, revision, index}, module, {}, {}};
                if (doc.contains("provenance")) {
                    std::ostringstream va;
                    va << "0x" << std::hex << base + begin;
                    const auto &origins = doc.at("provenance");
                    if (auto it = origins.find(va.str()); it != origins.end()) {
                        evidence.origin = it->value("source", std::string{});
                        evidence.tags = it->value("tags", std::string{});
                    }
                }
                batch.insert({row[2].get<std::string>(), begin, end, std::move(evidence)});
                ++index;
            }
        } catch (const nlohmann::json::exception &error) {
            throw std::runtime_error(source + ": invalid metadata near ranges[" + std::to_string(index) + "]: " + error.what());
        }
        knowledge[scope].merge(batch);
    }

    std::optional<std::uint64_t> EntryReview::verified_entry() const {
        if (!declared || candidates.size() != 1) return std::nullopt;
        for (const auto &claim: claims)
            if (claim.evidence.validation == Validation::Verified) return claim.rva;
        return std::nullopt;
    }

    Review review_entries(const Model &sdk, const std::set<EntryClaim> &claims,
                          const std::map<std::string, std::string> &aliases) {
        Review result;
        for (const auto &[key, symbol]: sdk.symbols)
            if (symbol.signature.kind == Kind::Function) result[key].declared = true;
        for (const auto &[from, to]: aliases)
            if (!result.contains(to) || (from != to && result.contains(from)))
                throw std::invalid_argument("invalid SDK function mapping: " + from + " -> " + to);
        for (const auto &claim: claims) {
            const auto alias = aliases.find(claim.subject);
            auto &entry = result[alias == aliases.end() ? claim.subject : alias->second];
            entry.claims.push_back(claim);
            if (claim.evidence.validation != Validation::Rejected) entry.candidates.insert(claim.rva);
        }
        return result;
    }
}// namespace native_sdk
