#pragma once

namespace dst {
namespace sdk {
namespace hook {
    struct Patch {
        void *slot = nullptr;
        void *previous = nullptr;

        bool installed() const { return slot != nullptr; }
    };

    // Locate the ELF64 image containing an address and find its PLT slot by function address.
    void *image_base(const void *anchor);
    void **find_plt_slot(const void *target);

    // Plugin-owned pointer patching. The caller owns the Patch and must restore it.
    bool patch_slot(void *slot, void *replacement, Patch &patch);
    bool restore_slot(Patch &patch);
    bool patch_plt(const void *target, void *replacement, Patch &patch);
}// namespace hook
}// namespace sdk
}// namespace dst
