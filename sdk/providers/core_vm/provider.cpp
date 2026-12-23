#include "CoreVmSdk.hpp"
#include "DstSdk.hpp"
#include "NativeModule.hpp"
#include "ProviderModule.hpp"

#include "DstSdkDigest.hpp"
#include "CoreVmSdkDigest.hpp"

#include "disasm.h"
#include "ctx.hpp"

#include <charconv>
#include <cstdint>
#include <cstring>
#include <span>

DS_PROVIDER_MODULE_2("sdk.core_vm", "1.0.0",
                     "CoreVmSdk", DS_CORE_VM_SDK_DIGEST,
                     "DstSDK", DST_SDK_CONTRACT_DIGEST);

namespace {

struct Storage {
    std::uintptr_t flag = 0;
    std::uintptr_t buffer = 0;
    explicit operator bool() const { return flag != 0 && buffer != 0; }
};

Storage decode_storage(std::uintptr_t helper) {
    Storage storage;
    if (helper == 0) return storage;
    const auto mem_target = [](const cs_insn &insn, const auto &op) -> std::uintptr_t {
        if (op.type != X86_OP_MEM || !function_relocation::reg_is_ip(op.mem.base)) return 0;
        return static_cast<std::uintptr_t>(
            static_cast<std::int64_t>(insn.address + insn.size) + static_cast<std::int64_t>(op.mem.disp));
    };
    struct LeaSource { unsigned reg = 0; std::uintptr_t target = 0; };
    constexpr std::size_t max_sources = 8;
    LeaSource sources[max_sources];
    std::size_t count = 0;
    const auto forget = [&](unsigned reg) {
        for (std::size_t i = 0; i < count; ++i) {
            if (sources[i].reg == reg) {
                sources[i] = sources[--count];
                return;
            }
        }
    };
    const auto lookup = [&](unsigned reg) -> std::uintptr_t {
        for (std::size_t i = 0; i < count; ++i)
            if (sources[i].reg == reg) return sources[i].target;
        return 0;
    };
    const auto remember = [&](unsigned reg, std::uintptr_t target) {
        forget(reg);
        if (target == 0) return;
        if (count < max_sources) sources[count++] = LeaSource{reg, target};
    };
    constexpr std::size_t window = 0xC0;
    function_relocation::disasm ds{std::span{reinterpret_cast<std::uint8_t *>(helper), window}};
    bool size_seen = false;
    bool store_seen = false;
    for (auto &insn : ds) {
        if (insn.id == 0) continue;
        const auto &x86 = insn.detail->x86;
        for (int i = 0; i < x86.op_count; ++i) {
            const auto &op = x86.operands[i];
            if (op.type == X86_OP_IMM && op.imm == 0x1000) size_seen = true;
        }
        if (insn.id == X86_INS_LEA && x86.op_count == 2 && x86.operands[0].type == X86_OP_REG &&
            x86.operands[1].type == X86_OP_MEM) {
            remember(x86.operands[0].reg, mem_target(insn, x86.operands[1]));
        } else if (insn.id == X86_INS_MOV && x86.op_count == 2 &&
                   x86.operands[0].type == X86_OP_REG) {
            remember(x86.operands[0].reg,
                     x86.operands[1].type == X86_OP_REG ? lookup(x86.operands[1].reg) : 0);
        }
        if (storage.flag == 0 && insn.id == X86_INS_CMP && x86.op_count == 2 &&
            x86.operands[0].type == X86_OP_MEM && x86.operands[1].type == X86_OP_IMM &&
            x86.operands[1].imm == 0) {
            storage.flag = mem_target(insn, x86.operands[0]);
        }
        if (storage.flag != 0 && insn.id == X86_INS_MOV && x86.op_count == 2 &&
            x86.operands[0].type == X86_OP_MEM &&
            x86.operands[1].type == X86_OP_REG &&
            mem_target(insn, x86.operands[0]) == storage.flag) {
            const auto block = lookup(x86.operands[1].reg);
            if (block != 0) {
                storage.buffer = block;
                store_seen = true;
            }
        }
    }
    if (!size_seen || !store_seen || storage.flag == storage.buffer) return {};
    return storage;
}

class CoreVmImpl final : public CoreVmSdk::ICoreVm {
public:
    unsigned long long LuaModuleAddress() const override {
        return reinterpret_cast<unsigned long long>(dst::address_of(dst::symbols::CoreVm_lua_module));
    }
    unsigned long long RegisterDebugGetsizeAddress() const override {
        return reinterpret_cast<unsigned long long>(dst::address_of(dst::symbols::CoreVm_register_debug_getsize));
    }
    unsigned long long BuildTypeAddress() const override {
#if defined(__APPLE__)
        return 0;
#else
        return reinterpret_cast<unsigned long long>(dst::address_of(dst::symbols::CoreVm_build_type));
#endif
    }
    unsigned long long ExecutionErrorAddress() const override {
#if defined(__APPLE__)
        return 0;
#else
        return reinterpret_cast<unsigned long long>(dst::address_of(dst::symbols::CoreVm_execution_error));
#endif
    }
    unsigned long long MacosVersionAddress() const override {
#if defined(__APPLE__)
        return reinterpret_cast<unsigned long long>(dst::address_of(dst::symbols::CoreVm_macos_version));
#else
        return 0;
#endif
    }
    int DecodeExecutionErrorStorage(unsigned long long helper, unsigned long long *flag,
                                    unsigned long long *buffer) const override {
        const auto storage = decode_storage(static_cast<std::uintptr_t>(helper));
        if (flag) *flag = static_cast<unsigned long long>(storage.flag);
        if (buffer) *buffer = static_cast<unsigned long long>(storage.buffer);
        return storage ? 1 : 0;
    }
    long long ReadGameVersionFromMemory() const override {
#if defined(__APPLE__)
        const auto accessor = reinterpret_cast<const char *(*)()>(
            dst::address_of(dst::symbols::CoreVm_macos_version));
        const char *text = accessor ? accessor() : nullptr;
        if (!text) return -1;
        std::uintptr_t version = 0;
        const auto parsed = std::from_chars(text, text + 6, version);
        return parsed.ec == std::errc{} ? static_cast<long long>(version) : -1;
#else
        return -1;
#endif
    }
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
    static CoreVmImpl impl;
    return &impl;
}
