#pragma once

#include "BindingTypes.hpp"

#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string_view>

namespace native_sdk {

    using Image = std::span<const std::uint8_t>;
    using Position = std::size_t;

    struct Candidate {
        Position raw;
        Position current;
    };

    struct Callbacks {
        std::map<std::string, std::function<std::vector<Position>(Image)>> resolvers;
        std::map<std::string, std::function<std::optional<Position>(Image, Candidate)>> transforms;
        std::map<std::string, std::function<bool(Image, Candidate)>> filters;
        // Look up only in this image and return offsets from its first byte.
        std::function<std::vector<Position>(Image, std::string_view)> lookup_symbol{};
        // Half-open readable runs in a sparse image. Unset for contiguous images.
        std::optional<std::vector<std::pair<Position, Position>>> scan_ranges;
    };

    enum class ResolutionStatus {
        Resolved,
        NoLocator,
        Missing,
        Rejected,
        Ambiguous,
        InvalidPattern,
        MissingCallback,
        CallbackError,
        OutOfRange
    };

    struct Resolution {
        ResolutionStatus status;
        std::size_t raw_hits = 0;
        std::vector<Position> targets;
        std::string detail;

        std::optional<Position> target() const {
            if (status != ResolutionStatus::Resolved || targets.size() != 1) return std::nullopt;
            return targets.front();
        }
    };

    // All positions are relative to image, including callback inputs and outputs.
    Resolution resolve(const BindingRule &rule, Image image, const Callbacks &callbacks = {});
    // Only the final transform (or standalone resolver) produces an object-relative offset.
    Resolution resolve_field(const BindingRule &rule, Image image, const Callbacks &callbacks = {});

}// namespace native_sdk
