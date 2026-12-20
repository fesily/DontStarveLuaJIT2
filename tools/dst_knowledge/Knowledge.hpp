#pragma once

#include "SdkIR.hpp"

#include <optional>

namespace native_sdk {
    struct BuildScope {
        std::string platform, module_sha256;
        auto operator<=>(const BuildScope &) const = default;
    };

    struct SourceRef {
        std::string path, revision;
        std::size_t row;
        auto operator<=>(const SourceRef &) const = default;
    };

    enum class Validation { Observed,
                            Verified,
                            Rejected };

    struct Evidence {
        SourceRef source;
        std::string module, origin, tags;
        Validation validation = Validation::Observed;
        std::vector<SourceRef> derived_from;
        auto operator<=>(const Evidence &) const = default;
    };

    // The claim is about the entry RVA only. Range ends are retained as context.
    struct EntryClaim {
        std::string subject;
        std::uint64_t rva, end;
        Evidence evidence;
        auto operator<=>(const EntryClaim &) const = default;
    };

    using Knowledge = std::map<BuildScope, std::set<EntryClaim>>;
    void import_symbols(Knowledge &knowledge, const std::filesystem::path &path, std::string revision = {});

    struct EntryReview {
        bool declared = false;
        std::vector<EntryClaim> claims;
        std::set<std::uint64_t> candidates;
        bool conflict() const { return candidates.size() > 1; }
        std::optional<std::uint64_t> verified_entry() const;
    };

    using Review = std::map<std::string, EntryReview>;
    // Call separately per build. Aliases are explicit decisions for that build only.
    Review review_entries(const Model &sdk, const std::set<EntryClaim> &claims,
                          const std::map<std::string, std::string> &aliases = {});
}// namespace native_sdk
