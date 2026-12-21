#pragma once

namespace dst {
namespace sdk {
namespace hook {
    struct Patch {
        void *slot = nullptr;
        void *previous = nullptr;

        bool installed() const { return slot != nullptr; }
    };

    struct ImagePatchStats {
        unsigned vtable = 0;
        unsigned plt = 0;
        unsigned dyn = 0;
    };
    using ImageSymbolResolver = void *(*)(void *context, const char *name);

    // Locate the ELF64 image containing an address and find its PLT slot by function address.
    void *image_base(const void *anchor);
    void **find_plt_slot(const void *target);
    void *resolve_image_symbol(const void *anchor, const char *name);

    // Patch every PLT/GOT and vtable reference in the image that resolves to a replacement symbol.
    bool patch_image_symbols(const void *anchor, ImageSymbolResolver resolver, void *context,
                             ImagePatchStats &stats);

    // Plugin-owned pointer patching. The caller owns the Patch and must restore it.
    bool patch_slot(void *slot, void *replacement, Patch &patch);
    bool restore_slot(Patch &patch);
    bool patch_plt(const void *target, void *replacement, Patch &patch);
}// namespace hook
}// namespace sdk
}// namespace dst
