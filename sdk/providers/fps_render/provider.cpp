#include "FpsRenderSdk.hpp"
#include "DstSdk.hpp"
#include "NativeModule.hpp"
#include "ProviderModule.hpp"

#include "DstSdkDigest.hpp"
#include "FpsRenderSdkDigest.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>

#ifdef _WIN32
#  include "disasm.h"
#  include "ctx.hpp"
#  include <frida-gum.h>
#endif

DS_PROVIDER_MODULE_2("sdk.fps_render", "1.0.0",
                     "FpsRenderSdk", DS_FPS_RENDER_SDK_DIGEST,
                     "DstSDK", DST_SDK_CONTRACT_DIGEST);

namespace {

class FpsRenderImpl final : public FpsRenderSdk::IFpsRender {
public:
    float GetFrameTimeSeconds() const override { return frame_time_s_; }

    int SetTargetFps(int fps, int flags, bool is_client) override {
#ifdef _WIN32
        if (fps <= 0) return -1;
        if ((flags & 1) == 0) return -1;
        if (!prepared_) {
            prepared_ = true;
            ready_ = Prepare(is_client);
        }
        if (!ready_ || !fps_ptr_) return -1;
        const float val = 1.0f / static_cast<float>(fps);
        const float val2 = static_cast<float>(fps);
        const auto old = fps_ptr_[3];
        fps_ptr_[1] = val;
        fps_ptr_[3] = val2;
        frame_time_s_ = std::min(val, 1.0f / 30.0f);
        return static_cast<int>(old);
#else
        (void)fps;
        (void)flags;
        (void)is_client;
        return -1;
#endif
    }

private:
#ifdef _WIN32
    static constexpr int32_t kFrameTimeConstants[4] = {
        1023969417, 1015580809, 1106247680, 1114636288,
    };

    static void config_gate_noop(void *) {}

    bool Prepare(bool is_client) {
        if (!is_client) {
            const auto gate = const_cast<void *>(
                dst::address_of(dst::symbols::FpsRender_notebook_config));
            auto *interceptor = gum_interceptor_obtain();
            if (interceptor && gate) {
                gum_interceptor_replace(interceptor, gate,
                                        reinterpret_cast<gpointer>(&config_gate_noop), nullptr, nullptr);
            }
        }
        const uintptr_t setter = reinterpret_cast<uintptr_t>(
            dst::address_of(dst::symbols::FpsRender_notebook_mode));
        if (!setter || !function_relocation::init_ctx()) return false;
        function_relocation::disasm ds{reinterpret_cast<uint8_t *>(setter), 256};
        int seen = 0;
        void *addrs[4]{};
        for (auto &&insn : ds) {
            if (insn.id != X86_INS_MOVSS || insn.detail->x86.op_count != 2) continue;
            const auto &x86 = insn.detail->x86;
            if (x86.operands[0].type != X86_OP_REG || x86.operands[1].type != X86_OP_MEM) continue;
            if (x86.operands[0].reg != X86_REG_XMM0 && x86.operands[0].reg != X86_REG_XMM1) return false;
            const auto *ptr = reinterpret_cast<const int32_t *>(
                function_relocation::read_operand_rip_mem(insn, x86.operands[1]));
            if (!ptr || *ptr != kFrameTimeConstants[seen]) return false;
            addrs[seen] = reinterpret_cast<float *>(insn.address);
            if (++seen == 4) break;
        }
        if (seen != 4) return false;
        GumAddressSpec spec{reinterpret_cast<void *>(setter), INT32_MAX / 2};
        auto *ptr = static_cast<float *>(
            gum_memory_allocate_near(&spec, 256, sizeof(void *), GUM_PAGE_RW));
        if (!ptr) return false;
        for (std::size_t i = 0; i < 4; ++i) {
            const auto offset = reinterpret_cast<int64_t>(ptr + i) -
                                reinterpret_cast<int64_t>(addrs[i]) - 8;
            gum_mprotect(addrs[i], 16, GUM_PAGE_RWX);
            *(reinterpret_cast<int32_t *>(addrs[i]) + 1) = static_cast<int32_t>(offset);
            gum_mprotect(addrs[i], 16, GUM_PAGE_RX);
        }
        std::memcpy(ptr, kFrameTimeConstants, sizeof(kFrameTimeConstants));
        fps_ptr_ = ptr;
        return true;
    }

    bool prepared_ = false;
    bool ready_ = false;
    float *fps_ptr_ = nullptr;
#endif
    float frame_time_s_ = 1.0f / 30.0f;
};

} // namespace

FpsRenderSdk::IFpsRender *FpsRenderSdk::GetFpsRender() {
    static FpsRenderImpl impl;
    return &impl;
}
