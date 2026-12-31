#include "Resolution.hpp"

#include <charconv>
#include <set>
#include <sstream>
#include <stdexcept>

namespace native_sdk {
    namespace {
        std::vector<Position> scan(Image image, const Pattern &pattern) {
            std::vector<std::pair<Position, std::uint8_t>> fixed;
            std::istringstream input(pattern.bytes);
            std::size_t length = 0;
            for (std::string token; input >> token; ++length) {
                if (token == "??") continue;
                std::uint8_t value{};
                const auto end = token.data() + token.size();
                const auto result = std::from_chars(token.data(), end, value, 16);
                if (token.size() != 2 || result.ec != std::errc{} || result.ptr != end)
                    throw std::invalid_argument("invalid byte: " + token);
                fixed.emplace_back(length, value);
            }
            if (fixed.empty()) throw std::invalid_argument("pattern requires at least one fixed byte");
            std::vector<Position> hits;
            if (length > image.size()) return hits;
            for (Position pos = 0; pos <= image.size() - length; ++pos) {
                bool match = true;
                for (const auto &[index, byte]: fixed) {
                    if (image[pos + index] != byte) {
                        match = false;
                        break;
                    }
                }
                if (match) hits.push_back(pos);
            }
            return hits;
        }

        std::optional<Position> shift(Position pos, std::int32_t amount, std::size_t size) {
            if (amount < 0) {
                const auto distance = static_cast<Position>(-static_cast<std::int64_t>(amount));
                if (distance > pos) return std::nullopt;
                return pos - distance;
            }
            if (static_cast<Position>(amount) >= size - pos) return std::nullopt;
            return pos + amount;
        }

        bool registered(const auto &table, const std::string &name) {
            const auto it = table.find(name);
            return it != table.end() && static_cast<bool>(it->second);
        }
    }// namespace

    static Resolution evaluate(const BindingRule &rule, Image image, const Callbacks &callbacks, bool field) {
        std::size_t raw_hits = 0;
        auto fail = [&](ResolutionStatus status, const std::string &reason) {
            return Resolution{status, raw_hits, {}, rule.source + ":" + std::to_string(rule.line) + ": " + rule.target + " [" + rule.platform + "]: " + reason};
        };

        if (field) {
            if (auto offset = std::get_if<Offset>(&rule.implementation)) {
                if (offset->value < 0) return fail(ResolutionStatus::OutOfRange, "negative field offset");
                return {ResolutionStatus::Resolved, 1, {static_cast<Position>(offset->value)}, {}};
            }
        }
        const auto *plan = std::get_if<Locator>(&rule.implementation);
        if (!plan) return fail(ResolutionStatus::NoLocator, "binding has no locator");
        // Check even unreachable callbacks before invoking a potentially expensive source.
        const auto *resolver = std::get_if<Resolver>(&plan->origin);
        if (field && (plan->steps.empty() ? !resolver : !std::holds_alternative<Transform>(plan->steps.back())))
            return fail(ResolutionStatus::NoLocator, "expected field offset resolver or final map");
        const auto *symbol = std::get_if<SymbolName>(&plan->origin);
        if (resolver && !registered(callbacks.resolvers, resolver->callback))
            return fail(ResolutionStatus::MissingCallback, "resolve: " + resolver->callback);
        if (symbol && !callbacks.lookup_symbol)
            return fail(ResolutionStatus::MissingCallback, "symbol: " + symbol->name);
        for (const auto &step: plan->steps) {
            if (const auto *map = std::get_if<Transform>(&step); map && !registered(callbacks.transforms, map->callback))
                return fail(ResolutionStatus::MissingCallback, "map: " + map->callback);
            if (const auto *filter = std::get_if<Filter>(&step); filter && !registered(callbacks.filters, filter->callback))
                return fail(ResolutionStatus::MissingCallback, "where: " + filter->callback);
        }

        std::vector<Position> hits;
        if (!resolver && !symbol) {
            try {
                const auto &pattern = std::get<Pattern>(plan->origin);
                if (!callbacks.scan_ranges) {
                    hits = scan(image, pattern);
                } else {
                    Position previous = 0;
                    for (const auto &[begin, end] : *callbacks.scan_ranges) {
                        if (begin < previous || begin >= end || end > image.size())
                            return fail(ResolutionStatus::OutOfRange, "invalid scan range");
                        for (auto offset : scan(image.subspan(begin, end - begin), pattern))
                            hits.push_back(begin + offset);
                        previous = end;
                    }
                }
            } catch (const std::invalid_argument &e) {
                return fail(ResolutionStatus::InvalidPattern, e.what());
            }
        }

        std::string active;
        std::set<Position> targets;
        try {
            if (resolver) {
                active = resolver->callback;
                hits = callbacks.resolvers.at(active)(image);
            } else if (symbol) {
                active = "symbol: " + symbol->name;
                hits = callbacks.lookup_symbol(image, symbol->name);
            }
            raw_hits = hits.size();
            if (hits.empty()) return fail(ResolutionStatus::Missing, "no candidates");
            for (const auto raw: hits) {
                if (field && plan->steps.empty() ? raw > INT32_MAX : raw >= image.size())
                    return fail(ResolutionStatus::OutOfRange, "invalid source position: " + std::to_string(raw));
                Candidate candidate{raw, raw};
                bool keep = true;
                for (const auto &step: plan->steps) {
                    if (const auto *offset = std::get_if<Offset>(&step)) {
                        auto next = shift(candidate.current, offset->value, image.size());
                        if (!next) return fail(ResolutionStatus::OutOfRange, "offset out of range at " + std::to_string(candidate.current));
                        candidate.current = *next;
                    } else if (const auto *map = std::get_if<Transform>(&step)) {
                        active = map->callback;
                        auto next = callbacks.transforms.at(active)(image, candidate);
                        if (!next) {
                            keep = false;
                            break;
                        }
                        if (field && &step == &plan->steps.back() ? *next > INT32_MAX : *next >= image.size())
                            return fail(ResolutionStatus::OutOfRange, active + " returned " + std::to_string(*next));
                        candidate.current = *next;
                    } else {
                        active = std::get<Filter>(step).callback;
                        if (!callbacks.filters.at(active)(image, candidate)) {
                            keep = false;
                            break;
                        }
                    }
                }
                // Two candidates with the same current position may still differ in raw.
                if (keep) targets.insert(candidate.current);
            }
        } catch (const std::exception &e) {
            return fail(ResolutionStatus::CallbackError, active + ": " + e.what());
        } catch (...) {
            return fail(ResolutionStatus::CallbackError, active + ": unknown exception");
        }
        if (targets.empty()) return fail(ResolutionStatus::Rejected, "all candidates rejected");
        Resolution result{ResolutionStatus::Resolved, raw_hits, {}, {}};
        if (targets.size() > 1) result = fail(ResolutionStatus::Ambiguous, "multiple distinct targets");
        result.targets.assign(targets.begin(), targets.end());
        return result;
    }

    Resolution resolve(const BindingRule &rule, Image image, const Callbacks &callbacks) {
        return evaluate(rule, image, callbacks, false);
    }

    Resolution resolve_field(const BindingRule &rule, Image image, const Callbacks &callbacks) {
        return evaluate(rule, image, callbacks, true);
    }
}// namespace native_sdk
