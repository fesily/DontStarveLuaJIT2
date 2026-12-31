#include "ElfBackend.hpp"

#include <algorithm>
#include <cstring>

namespace native_sdk::elf {

    static bool contains(const std::vector<Range> &ranges, std::size_t offset, std::size_t width) {
        return std::any_of(ranges.begin(), ranges.end(), [&](Range range) {
            return offset >= range.begin && offset < range.end && width <= range.end - offset;
        });
    }

    void bind_native(ModuleArch arch, const ModuleLinks &links, const ImportSlots &slots,
                     const ResidentImage &consumer, const ResidentImage &game) {
        constexpr auto width = sizeof(std::uintptr_t);
        std::map<std::size_t, std::uintptr_t> writes;
        if (!consumer.base || slots.size() != links.imports.size())
            throw std::runtime_error("resident SDK import set mismatch");
        for (const auto &[name, edge]: links.imports) {
            auto it = slots.find(name);
            if (it == slots.end() || it->second.empty())
                throw std::runtime_error("missing native SDK binding: " + name);
            std::uintptr_t target{};
            if (auto field = std::get_if<FieldTarget>(&edge.target); field && edge.kind == Kind::Field) {
                target = reinterpret_cast<std::uintptr_t>(&field->offset);
            } else {
                const auto *native = std::get_if<NativeTarget>(&edge.target);
                if (!native || !game.base || native->image_offset >= game.size)
                    throw std::runtime_error("missing native SDK binding: " + name);
                const bool valid = edge.kind == Kind::Global ? contains(game.readable, native->image_offset, 1)
                    : edge.kind == Kind::Function && native_sdk::host::executable_target(
                        arch, {game.base, game.size}, game.executable, native->image_offset);
                if (!valid) throw std::runtime_error("invalid native SDK target: " + name);
                target = reinterpret_cast<std::uintptr_t>(game.base + native->image_offset);
            }
            for (auto offset: it->second) {
                if (offset % width || offset >= consumer.size || width > consumer.size - offset ||
                    !contains(consumer.writable, offset, width) ||
                    std::any_of(consumer.relro.begin(), consumer.relro.end(), [&](Range segment) {
                        return segment.begin < offset + width && offset < segment.end;
                    }) || !writes.emplace(offset, target).second)
                    throw std::runtime_error("invalid or protected SDK import slot: " + name);
            }
        }
        // Validate every slot before publishing any target. No per-call dispatcher.
        for (const auto &[offset, target]: writes)
            std::memcpy(consumer.base + offset, &target, width);
    }
}// namespace native_sdk::elf
