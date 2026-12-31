#pragma once

#include "SdkIR.hpp"

namespace native_sdk {
    struct PhysicalSlot {
        std::size_t index, width;
        const VTableSlot &slot;
    };

    struct VTableBackend {
        std::vector<PhysicalSlot> (*lower)(const VTableLayout &) = nullptr;
        std::int32_t (*symbol_offset)(const VTableLayout &) = nullptr;

        BindingRule lower_address(const VTableLayout &view, BindingRule rule) const;
    };

    VTableBackend vtable_backend(std::string_view target);
}// namespace native_sdk
