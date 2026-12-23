#pragma once

#include "BindingTypes.hpp"

#include <cstddef>
#include <map>
#include <set>
#include <string>
#include <variant>
#include <vector>

namespace native_sdk {
    struct BindingPlan;

    struct NativeTarget {
        std::size_t image_offset;// Relative to the verified image, never a function pointer.
    };

    struct FieldTarget {
        unsigned int offset; // The immutable plan owns the storage imported by the consumer.
    };

    struct ExportTarget {
        std::string module_id;// Export name equals the consumer's import name.
    };

    struct HostTarget {};// The host already owns this export; no module activation edge.

    struct LinkEdge {
        std::string key;
        std::variant<NativeTarget, ExportTarget, HostTarget, FieldTarget> target;
        Kind kind = Kind::Function;
    };

    struct ModuleLinks {
        std::string consumer;
        std::map<std::string, LinkEdge> imports;// Exact normalized linker name -> destination.
    };

    struct LinkPlan {
        std::vector<ModuleLinks> modules;// Each dependency precedes its consumers.
        std::set<std::string> roots;
    };

    // Requires a complete plan_providers result. No discovery, loading or initialization.
    LinkPlan make_link_plan(const BindingPlan &bindings, std::string plugin_id);
    LinkPlan make_link_plan(const BindingPlan &bindings);
}// namespace native_sdk
