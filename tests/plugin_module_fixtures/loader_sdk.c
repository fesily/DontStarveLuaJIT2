#include "core/PluginSdk.h"
#include <stdlib.h>

static int answer(void) {
    return 42;
}

static void call_answer(void *fn, const uint64_t *args, uint64_t *result) {
    (void)args;
    *result = ((int (*)(void))fn)();
}

static int start(const ds_plugin_start_context_v1 *ctx, void *user, const char **detail) {
    const char *mode = getenv("DS_TEST_PLUGIN_SDK_START");
    (void)user;
    int enabled = 0;
    if (!ctx->get_bool(ctx->context, "EnableProbe", &enabled) || !enabled) {
        *detail = "expected the enabled boolean option in the startup context";
        return DS_PLUGIN_FAILED;
    }
    if (mode && mode[0] == 'f') {
        *detail = "sdk fixture preparation failed";
        return DS_PLUGIN_FAILED;
    }
    if (mode && mode[0] == 'p') {
        *detail = "sdk fixture partial initialization";
        return DS_PLUGIN_FAILED_PARTIAL;
    }
    return DS_PLUGIN_STARTED;
}

DS_PLUGIN_EXPORT uint32_t ds_plugin_sdk_version(void) {
    return DS_PLUGIN_SDK_VERSION;
}

DS_PLUGIN_EXPORT int ds_plugin_register_v1(const ds_plugin_registration_v1 *sdk) {
    static const uint8_t types[] = {DS_PLUGIN_I32};
    return sdk->set_start(sdk->context, start, NULL) &&
           sdk->provide(sdk->context, "fixture.sdk.answer", types, sizeof(types), (void *)answer,
                        call_answer);
}
