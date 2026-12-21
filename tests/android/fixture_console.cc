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
 * The loader resolves the SDK imports below before NativeModuleInitialize.
 * Patching the resolved addresses is plugin policy, using the Android hook layer.
 */
#include "NativeModule.hpp"
#include "DstSdk.hpp"
#include "AndroidHook.hpp"
#include <stddef.h>

NATIVE_SDK_MODULE("example.android.fixture-console", "1.0.0");

extern "C" {
extern long write(int, const void *, unsigned long);
}

static_assert(offsetof(dst::cConsoleInputVTable, Main) == 0x10, "stream main offset from address point");
using StreamMainFn = decltype(dst::cConsoleInput::vtable.Main);
static StreamMainFn g_orig_stream_main = nullptr;

using ConsoleEnabledFn = bool (*)(dst::cSimulation *);
static ConsoleEnabledFn g_orig_console_enabled = nullptr;

namespace {
    ConsoleEnabledFn console_enabled_target() {
        // Non-virtual Itanium member function pointers keep the code address in the first word.
        union {
            bool (dst::cSimulation::*member)();
            ConsoleEnabledFn function;
        } value{};
        value.member = &dst::cSimulation::GetConsoleEnabledConfiguration;
        return value.function;
    }
}// namespace

static dst::sdk::hook::Patch g_stream_main_patch{};
static dst::sdk::hook::Patch g_console_enabled_patch{};

static bool fixture_console_enabled(dst::cSimulation *self)
{
    static const char msg[] =
        "[android-fixture] PLT hook hit: GetConsoleEnabledConfiguration\n";
    write(2, msg, sizeof(msg) - 1);
    return g_orig_console_enabled ? g_orig_console_enabled(self) : true;
}

static void fixture_stream_main(dst::cConsoleInput *self)
{
    auto *manager = self->pNetworkManager;
    auto *game = manager ? manager->pGame : nullptr;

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
    if (g_stream_main_patch.installed()) return true;
    auto &vtable = dst::cConsoleInput::vtable;
    if (!dst::sdk::hook::patch_slot(&vtable.Main, reinterpret_cast<void *>(fixture_stream_main), g_stream_main_patch)) {
        static const char msg[] = "[android-fixture] vtable hook failed\n";
        write(2, msg, sizeof(msg) - 1);
        return false;
    }
    g_orig_stream_main = reinterpret_cast<StreamMainFn>(g_stream_main_patch.previous);
    static const char msg[] = "[android-fixture] console vtable hook installed\n";
    write(2, msg, sizeof(msg) - 1);

    static const char global_ok[] = "[android-fixture] global access ok: lua io write sandbox=";
    static const char zero[] = "0\n";
    static const char one[] = "1\n";
    write(2, global_ok, sizeof(global_ok) - 1);
    write(2, dst::g_bLuaIoOpenWriteSandboxed ? one : zero, 2);

    const ConsoleEnabledFn target = console_enabled_target();
    if (target && dst::sdk::hook::patch_plt(reinterpret_cast<const void *>(target),
            reinterpret_cast<void *>(fixture_console_enabled), g_console_enabled_patch)) {
        g_orig_console_enabled = reinterpret_cast<ConsoleEnabledFn>(g_console_enabled_patch.previous);
        static const char plt_msg[] =
            "[android-fixture] console PLT hook installed\n";
        write(2, plt_msg, sizeof(plt_msg) - 1);
        return true;
    }
    dst::sdk::hook::restore_slot(g_stream_main_patch);
    g_orig_stream_main = nullptr;
    static const char plt_err[] =
        "[android-fixture] console PLT hook failed\n";
    write(2, plt_err, sizeof(plt_err) - 1);
    return false;
}

NATIVE_MODULE_SHUTDOWN
{
    if (g_console_enabled_patch.installed()) {
        dst::sdk::hook::restore_slot(g_console_enabled_patch);
        g_orig_console_enabled = nullptr;
    }
    if (g_stream_main_patch.installed()) {
        dst::sdk::hook::restore_slot(g_stream_main_patch);
        g_orig_stream_main = nullptr;
    }
}
