// Test-only CoreVmSdk implementation for the standalone injector hijack host.
// The production provider lives in sdk/providers/core_vm/provider.cpp; this
// minimal double keeps the closure implementation probe in the SDK interface
// while the host test exercises the production CfunctionHook policy TU.
#include "CoreVmSdk.hpp"

#include <cstdint>
#include <cstring>

namespace {
class TestCoreVm final : public CoreVmSdk::ICoreVm {
public:
    unsigned long long LuaModuleAddress() const override { return 0; }
    unsigned long long RegisterDebugGetsizeAddress() const override { return 0; }
    unsigned long long BuildTypeAddress() const override { return 0; }
    unsigned long long ExecutionErrorAddress() const override { return 0; }
    unsigned long long MacosVersionAddress() const override { return 0; }
    int DecodeExecutionErrorStorage(unsigned long long, unsigned long long *, unsigned long long *) const override { return 0; }
    long long ReadGameVersionFromMemory() const override { return -1; }
    unsigned long long ProbeClosureImplementationField(
        const void *object, const void *expected, const void *alternate,
        CoreVmSdk::ClosureReadback verify, void *context) const override {
        if (!object || !expected || !alternate || !verify) return 0;
        auto *base = static_cast<std::uint8_t *>(const_cast<void *>(object));
        for (std::size_t word = 0; word < 8; ++word) {
            const std::size_t candidate = word * sizeof(std::uintptr_t);
            std::uintptr_t current = 0;
            std::memcpy(&current, base + candidate, sizeof(current));
            if (current != reinterpret_cast<std::uintptr_t>(expected)) continue;
            const auto replacement = reinterpret_cast<std::uintptr_t>(alternate);
            std::memcpy(base + candidate, &replacement, sizeof(replacement));
            bool visible = false;
            try {
                visible = verify(context, alternate) != 0;
            } catch (...) {
                std::memcpy(base + candidate, &current, sizeof(current));
                throw;
            }
            std::memcpy(base + candidate, &current, sizeof(current));
            if (visible) return candidate;
        }
        return 0;
    }
    void WriteClosureImplementationField(void *object, unsigned long long offset,
                                         const void *function) const override {
        if (!object || !function || offset > 4096 || offset % sizeof(std::uintptr_t) != 0) return;
        const auto value = reinterpret_cast<std::uintptr_t>(function);
        std::memcpy(static_cast<std::uint8_t *>(object) + offset, &value, sizeof(value));
    }
    unsigned long long ReadClosureImplementationField(const void *object,
                                                       unsigned long long offset) const override {
        if (!object || offset > 4096 || offset % sizeof(std::uintptr_t) != 0) return 0;
        std::uintptr_t value = 0;
        std::memcpy(&value, static_cast<const std::uint8_t *>(object) + offset, sizeof(value));
        return static_cast<unsigned long long>(value);
    }
};
} // namespace

CoreVmSdk::ICoreVm *CoreVmSdk::GetCoreVm() {
    static TestCoreVm impl;
    return &impl;
}
