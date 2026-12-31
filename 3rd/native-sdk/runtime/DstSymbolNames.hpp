#pragma once

#include <charconv>
#include <string_view>

namespace native_sdk {
    // Recognize the reserved namespace even for an unknown SDK ABI version.
    inline bool dst_sdk_import(std::string_view name) noexcept {
        if (name.starts_with("dst_sdk_v")) return true;
        auto versioned = [](std::string_view part) {
            return part.starts_with("sdk_v") && part.size() > 5 && part.find_first_not_of("0123456789", 5) == part.npos;
        };
        if (name.starts_with('?')) {
            const auto end = name.find("@dst@@");
            if (end == name.npos) return false;
            const auto start = name.rfind('@', end - 1);
            return start != name.npos && versioned(name.substr(start + 1, end - start - 1));
        }
        if (!name.starts_with("_ZN")) return false;
        name.remove_prefix(3);
        if (name.starts_with('K')) name.remove_prefix(1);
        if (!name.starts_with("3dst")) return false;
        name.remove_prefix(4);
        std::size_t length{};
        auto [p, ec] = std::from_chars(name.data(), name.data() + name.size(), length);
        if (ec != std::errc{}) return false;
        name.remove_prefix(p - name.data());
        return length < name.size() && versioned(name.substr(0, length));
    }
}// namespace native_sdk
