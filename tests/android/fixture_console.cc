/*
 * DST Android 2.3.1 SDK fixture plugin: keep stdin console input on Client0 only.
 *
 * Why this exists:
 *   libDontStarve.so creates a cConsoleInput (thread "StreamInput") for every
 *   cGame instance. Instance 4 (Overlay) and instance 0 (Client0) are both
 *   created at boot and both call std::getline(std::cin) on the same std::cin;
 *   their shared stream state corrupts stdin lines. Suppressing every reader
 *   except Client0 (GameIndex 0) makes the engine console usable from stdin.
 *
 * The image is an SDK module: NativeModule.hpp carries the descriptor/lifecycle
 * entry points, its constructor registers with the Android SDK loader preload,
 * and the loader invokes NativeModuleInitialize/NativeModuleShutdown. Layout comes
 * from 3rd/dst/game_decompiler/types_android_2.3.1.hpp; the static_asserts pin
 * the fields the hook depends on.
 */
#include "../../3rd/dst/game_decompiler/types_android_2.3.1.hpp"
#include "AndroidLoader.hpp"
#include "NativeModule.hpp"
#include "DstSdk.hpp"
#include <stddef.h>

NATIVE_SDK_MODULE("example.android.fixture-console", "1.0.0");

// Itanium C++ ABI symbol: vtable for ::cConsoleInput (ELF VA 0x0ec99d8).
extern char _ZTV13cConsoleInput[];

extern "C" {
extern long write(int, const void *, unsigned long);
}

// libDontStarve.so ELF VA of the process-global Lua io.open write-sandbox flag
// (Ghidra: g_bLuaIoOpenWriteSandboxed).
static constexpr unsigned long kLuaIoOpenWriteSandboxedVa = 0xf47b80;

// Pin the fields the hook actually dereferences to the 2.3.1 binary layout;
// catches a regenerated/retargeted header silently changing these fields.
static_assert(offsetof(cStreamInput, pNetworkManager) == 0x118, "manager backref offset");
static_assert(offsetof(cGameBase, nGameIndex) == 0x70, "game index offset");
static_assert(offsetof(cNetworkManager, pGame) == 0x2a8, "cGame* offset");

// Itanium ABI prefix of _ZTV13cConsoleInput: offset-to-top, typeinfo, D1, D0,
// then the cStreamInput::Main slot (slot 4, +0x20).
struct ConsoleInputVTable {
    void *offset_to_top;
    void *typeinfo;
    void *destructor_d1;
    void *destructor_d0;
    void (*stream_main)(void *);
};

using StreamMainFn = void (*)(void *);
static StreamMainFn g_orig_stream_main = nullptr;

using ConsoleEnabledFn = bool (*)();
static ConsoleEnabledFn g_orig_console_enabled = nullptr;
static DstSdkAndroidPatch g_stream_main_patch{};
static DstSdkAndroidPatch g_console_enabled_patch{};

static bool fixture_console_enabled()
{
    static const char msg[] =
        "[android-fixture] PLT hook hit: GetConsoleEnabledConfiguration\n";
    write(2, msg, sizeof(msg) - 1);
    return g_orig_console_enabled ? g_orig_console_enabled() : true;
}

static void fixture_stream_main(void *self)
{
    cConsoleInput *input = static_cast<cConsoleInput *>(self);
    cNetworkManager *manager = input->base.pNetworkManager;
    cGame *game = manager ? manager->pGame : nullptr;

    if (game != nullptr && static_cast<int>(game->nGameIndex) > 0) {
        static const char msg[] = "[android-fixture] suppressed non-Client0 StreamInput\n";
        write(2, msg, sizeof(msg) - 1);
        return;
    }
    if (g_orig_stream_main)
        g_orig_stream_main(self);
}

NATIVE_MODULE_INITIALIZE
{
    if (g_stream_main_patch.slot != nullptr) return true;
    ConsoleInputVTable *vtable = reinterpret_cast<ConsoleInputVTable *>(_ZTV13cConsoleInput);
    if (!dst_sdk_android_replace_pointer(
            reinterpret_cast<void *>(&vtable->stream_main),
            reinterpret_cast<void *>(fixture_stream_main), &g_stream_main_patch)) {
        static const char msg[] = "[android-fixture] vtable hook failed\n";
        write(2, msg, sizeof(msg) - 1);
        return false;
    }
    g_orig_stream_main = reinterpret_cast<StreamMainFn>(g_stream_main_patch.previous);
    static const char msg[] = "[android-fixture] console vtable hook installed\n";
    write(2, msg, sizeof(msg) - 1);

    const auto *sandboxed = static_cast<const unsigned char *>(
        dst_sdk_android_image_address(_ZTV13cConsoleInput, kLuaIoOpenWriteSandboxedVa));
    static const char global_ok[] = "[android-fixture] global access ok: lua io write sandbox=";
    static const char zero[] = "0\n";
    static const char one[] = "1\n";
    write(2, global_ok, sizeof(global_ok) - 1);
    write(2, sandboxed ? one : zero, 2);

    if (dst_sdk_android_replace_plt(
            _ZTV13cConsoleInput, "_ZN11cSimulation30GetConsoleEnabledConfigurationEv",
            reinterpret_cast<void *>(fixture_console_enabled), &g_console_enabled_patch)) {
        g_orig_console_enabled = reinterpret_cast<ConsoleEnabledFn>(g_console_enabled_patch.previous);
        static const char plt_msg[] =
            "[android-fixture] console PLT hook installed\n";
        write(2, plt_msg, sizeof(plt_msg) - 1);
        return true;
    }
    dst_sdk_android_restore_pointer(&g_stream_main_patch);
    g_orig_stream_main = nullptr;
    static const char plt_err[] =
        "[android-fixture] console PLT hook failed\n";
    write(2, plt_err, sizeof(plt_err) - 1);
    return false;
}

NATIVE_MODULE_SHUTDOWN
{
    if (g_console_enabled_patch.slot != nullptr) {
        dst_sdk_android_restore_pointer(&g_console_enabled_patch);
        g_orig_console_enabled = nullptr;
    }
    if (g_stream_main_patch.slot != nullptr) {
        dst_sdk_android_restore_pointer(&g_stream_main_patch);
        g_orig_stream_main = nullptr;
    }
}
