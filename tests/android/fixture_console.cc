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
 * The loader binds SDK data imports before NativeModuleInitialize. The reference
 * header still supplies the object fields used to identify Client0.
 */
#include "../../3rd/dst/game_decompiler/types_android_2.3.1.hpp"
#include "AndroidLoader.hpp"
#include "NativeModule.hpp"
#include "DstSdk.hpp"
#include <stddef.h>

NATIVE_SDK_MODULE("example.android.fixture-console", "1.0.0");

extern "C" {
extern long write(int, const void *, unsigned long);
}

// WorldSim::SimThread constructor calls RakPeerInterface::Get64BitUniqueRandomNumber
// at 0x78c4d4; its return address is 0x78c4d8.
static constexpr unsigned long long kWorldSeedCallerReturnVa = 0x78c4d8;
#ifndef FIXTURE_WORLD_SEED
#define FIXTURE_WORLD_SEED 0
#endif
static constexpr unsigned int kFixtureWorldSeed = FIXTURE_WORLD_SEED;

// Pin the fields the hook actually dereferences to the 2.3.1 binary layout;
// catches a regenerated/retargeted header silently changing these fields.
static_assert(offsetof(cStreamInput, pNetworkManager) == 0x118, "manager backref offset");
static_assert(offsetof(cGameBase, nGameIndex) == 0x70, "game index offset");
static_assert(offsetof(cNetworkManager, pGame) == 0x2a8, "cGame* offset");

static_assert(offsetof(dst::cConsoleInputVTable, Main) == 0x20, "stream main offset");
using StreamMainFn = decltype(dst::cConsoleInput::vtable.Main);
static StreamMainFn g_orig_stream_main = nullptr;

using ConsoleEnabledFn = bool (*)();
static ConsoleEnabledFn g_orig_console_enabled = nullptr;

using Get64BitRandomFn = unsigned long long (*)();
static Get64BitRandomFn g_orig_get64_random = nullptr;

static DstSdkAndroidPatch g_stream_main_patch{};
static DstSdkAndroidPatch g_console_enabled_patch{};
static DstSdkAndroidPatch g_world_seed_patch{};
static unsigned long long g_world_seed_caller = 0;

static unsigned long long fixture_get64_random(unsigned long long time_value)
{
    void *caller = __builtin_return_address(0);
    if (reinterpret_cast<unsigned long long>(caller) == g_world_seed_caller) {
        unsigned int target = kFixtureWorldSeed;
        unsigned int now = static_cast<unsigned int>(time_value);
        return static_cast<unsigned long long>(target - now);
    }
    return g_orig_get64_random ? g_orig_get64_random() : 0;
}

static bool fixture_console_enabled()
{
    static const char msg[] =
        "[android-fixture] PLT hook hit: GetConsoleEnabledConfiguration\n";
    write(2, msg, sizeof(msg) - 1);
    return g_orig_console_enabled ? g_orig_console_enabled() : true;
}

static void fixture_stream_main(dst::cConsoleInput *self)
{
    auto *input = reinterpret_cast<::cConsoleInput *>(self);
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
    auto &vtable = dst::cConsoleInput::vtable;
    if (!dst_sdk_android_replace_pointer(
            &vtable.Main,
            reinterpret_cast<void *>(fixture_stream_main), &g_stream_main_patch)) {
        static const char msg[] = "[android-fixture] vtable hook failed\n";
        write(2, msg, sizeof(msg) - 1);
        return false;
    }
    g_orig_stream_main = reinterpret_cast<StreamMainFn>(g_stream_main_patch.previous);
    static const char msg[] = "[android-fixture] console vtable hook installed\n";
    write(2, msg, sizeof(msg) - 1);

    if (kFixtureWorldSeed != 0) {
        void *base = dst_sdk_android_image_base(&vtable);
        g_world_seed_caller = base
            ? reinterpret_cast<unsigned long long>(base) + kWorldSeedCallerReturnVa
            : 0;
        if (g_world_seed_caller != 0 &&
            dst_sdk_android_replace_plt(
                &vtable, "_ZN6RakNet16RakPeerInterface26Get64BitUniqueRandomNumberEv",
                reinterpret_cast<void *>(fixture_get64_random), &g_world_seed_patch)) {
            g_orig_get64_random =
                reinterpret_cast<Get64BitRandomFn>(g_world_seed_patch.previous);
            static const char seed_msg[] = "[android-fixture] world seed hooked\n";
            write(2, seed_msg, sizeof(seed_msg) - 1);
        } else {
            static const char seed_err[] = "[android-fixture] world seed hook failed\n";
            write(2, seed_err, sizeof(seed_err) - 1);
        }
    }

    static const char global_ok[] = "[android-fixture] global access ok: lua io write sandbox=";
    static const char zero[] = "0\n";
    static const char one[] = "1\n";
    write(2, global_ok, sizeof(global_ok) - 1);
    write(2, dst::g_bLuaIoOpenWriteSandboxed ? one : zero, 2);

    if (dst_sdk_android_replace_plt(
            &vtable, "_ZN11cSimulation30GetConsoleEnabledConfigurationEv",
            reinterpret_cast<void *>(fixture_console_enabled), &g_console_enabled_patch)) {
        g_orig_console_enabled = reinterpret_cast<ConsoleEnabledFn>(g_console_enabled_patch.previous);
        static const char plt_msg[] =
            "[android-fixture] console PLT hook installed\n";
        write(2, plt_msg, sizeof(plt_msg) - 1);
        return true;
    }
    if (g_world_seed_patch.slot != nullptr) {
        dst_sdk_android_restore_pointer(&g_world_seed_patch);
        g_orig_get64_random = nullptr;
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
    if (g_world_seed_patch.slot != nullptr) {
        dst_sdk_android_restore_pointer(&g_world_seed_patch);
        g_orig_get64_random = nullptr;
    }
    if (g_stream_main_patch.slot != nullptr) {
        dst_sdk_android_restore_pointer(&g_stream_main_patch);
        g_orig_stream_main = nullptr;
    }
}
