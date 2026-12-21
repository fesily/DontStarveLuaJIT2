#include "VTableBackend.hpp"

#include <algorithm>
#include <stdexcept>

namespace native_sdk {
    namespace {
        // Indices start at the address point. RTTI and offset-to-top are not slots.
        template<std::size_t DestructorWidth>
        std::vector<PhysicalSlot> lower(const VTableLayout &view) {
            std::vector<PhysicalSlot> result;
            std::size_t extra = 0;
            for (const auto &[index, slot]: view.slots) {
                const auto width = slot.is_destructor ? DestructorWidth : 1;
                if (!width) throw std::runtime_error("virtual destructor requires a known target ABI: " + view.type);
                result.push_back({index + extra, width, slot});
                extra += width - 1;
            }
            return result;
        }
        template<int Word>
        std::int32_t itanium_offset(const VTableLayout &view) {
            if (view.subobject != view.owner)
                throw std::runtime_error("secondary vtable requires explicit address point: " + view.type);
            return 2 * Word;
        }
    }// namespace

    BindingRule VTableBackend::lower_address(const VTableLayout &view, BindingRule rule) const {
        auto &plan = std::get<Locator>(rule.implementation);
        // Filters preserve the original address. A map or displacement supplies its own result.
        const bool raw_symbol = std::holds_alternative<SymbolName>(plan.origin) &&
            std::all_of(plan.steps.begin(), plan.steps.end(), [](const auto &op) { return std::holds_alternative<Filter>(op); });
        if (rule.vtable_address == VTableAddress::AbiSymbol ||
            (rule.vtable_address == VTableAddress::Automatic && raw_symbol)) {
            if (!symbol_offset) throw std::runtime_error("unknown vtable address ABI: " + rule.target);
            if (auto bytes = symbol_offset(view)) plan.steps.emplace_back(Offset{bytes});
        }
        rule.vtable_address = VTableAddress::Automatic;
        return rule;
    }

    VTableBackend vtable_backend(std::string_view target) {
        if (target == "win" || target.find("-windows-msvc") != target.npos)
            return {lower<1>, [](const VTableLayout &) -> std::int32_t { return 0; }};
        if (target == "m1" || target == "imac" || target == "ios" || target == "linux" ||
            target == "android32" || target == "android64" || target.find("-apple-") != target.npos ||
            target.find("-linux-") != target.npos || target.find("-windows-gnu") != target.npos)
        {
            if (target == "android32" || target.starts_with("arm-") || target.starts_with("armv7") ||
                target.starts_with("thumbv7") || target.starts_with("i386-") || target.starts_with("i686-"))
                return {lower<2>, itanium_offset<4>};
            if (target.find('-') == target.npos || target.starts_with("arm64-") ||
                target.starts_with("aarch64-") || target.starts_with("x86_64-"))
                return {lower<2>, itanium_offset<8>};
            return {lower<2>, nullptr};
        }
        return {lower<0>, nullptr};
    }
}// namespace native_sdk
