#pragma once

// Generic Android guest image and patch API exported by libdst_sdk_android_loader.
// Plugins keep game-specific policy; ELF image lookup, GOT/vtable patching and
// page-permission handling stay in the loader.

struct DstSdkAndroidPatch {
    void *slot;
    void *previous;
};

extern "C" {
void *dst_sdk_android_image_base(const void *anchor);
void *dst_sdk_android_image_address(const void *anchor, unsigned long elf_va);
int dst_sdk_android_replace_pointer(void *slot, void *replacement, DstSdkAndroidPatch *patch);
int dst_sdk_android_restore_pointer(DstSdkAndroidPatch *patch);
int dst_sdk_android_replace_plt(const void *anchor, const char *symbol, void *replacement,
                                DstSdkAndroidPatch *patch);
}
