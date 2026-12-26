#pragma once
// Offline resolution of the DstSDK base-contract Lua-module anchor.
// Uses the generated DstBindings rules and the Native SDK resolver instead of
// any per-plugin signature provider table.
#include "DstBindings.hpp"
#include "Resolution.hpp"
#include "ModuleSections.hpp"
#include "FunctionRanges.hpp"

#include <cstring>
#include <optional>
#include <span>
#include <string>

namespace ds::tool {

inline uintptr_t resolve_dst_lua_module(const function_relocation::ModuleSections &module,
                                        uintptr_t base, std::size_t size,
                                        std::string &detail) {
    if (!base || !size) {
        detail = "empty target image";
        return 0;
    }
    native_sdk::Image image(reinterpret_cast<const std::uint8_t *>(base), size);
    native_sdk::Callbacks callbacks;
    callbacks.transforms["LinuxFdeEntry"] =
        [&module, base](native_sdk::Image, native_sdk::Candidate candidate)
            -> std::optional<native_sdk::Position> {
            const auto absolute = base + candidate.current;
            const auto entry = function_relocation::resolve_function_entry(module, absolute);
            if (!entry || entry < base) return std::nullopt;
            return static_cast<native_sdk::Position>(entry - base);
        };
    callbacks.filters["VerifyReleaseString"] =
        [&module, base](native_sdk::Image img, native_sdk::Candidate candidate) -> bool {
            if (candidate.current + 7 > img.size()) return false;
            const auto *bytes = img.data() + candidate.current;
            if (bytes[0] != 0x48 || bytes[1] != 0x8d || bytes[2] != 0x05) return false;
            std::int32_t displacement{};
            std::memcpy(&displacement, bytes + 3, sizeof(displacement));
            const auto target = static_cast<std::int64_t>(candidate.current) + 7 + displacement;
            if (target < 0 || static_cast<std::size_t>(target) >= img.size()) return false;
            const auto absolute = base + static_cast<std::uintptr_t>(target);
            if (!module.in_rodata(absolute)) return false;
            return std::memcmp(img.data() + target, "release", sizeof("release") - 1) == 0;
        };
    callbacks.filters["FilteredLowest"] = callbacks.filters["VerifyReleaseString"];

    const auto &table = native_sdk::generated::symbols();
    const auto it = table.find("CoreVm::lua_module()");
    if (it == table.end()) {
        detail = "DstSDK bindings lack CoreVm::lua_module";
        return 0;
    }
#if defined(_WIN32)
    constexpr const char *platform = "win";
#elif defined(__APPLE__)
    constexpr const char *platform = "imac";
#else
    constexpr const char *platform = "linux";
#endif
    const auto rule = it->second.rules.find(platform);
    if (rule == it->second.rules.end()) {
        detail = std::string("DstSDK has no ") + platform + " rule for CoreVm::lua_module";
        return 0;
    }
    const auto result = native_sdk::resolve(rule->second, image, callbacks);
    if (!result.target()) {
        detail = "CoreVm::lua_module resolution failed: " + result.detail;
        return 0;
    }
    return base + *result.target();
}

} // namespace ds::tool
