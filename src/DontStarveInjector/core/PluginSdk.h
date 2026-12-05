#ifndef DS_PLUGIN_SDK_H
#define DS_PLUGIN_SDK_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define DS_PLUGIN_EXPORT __declspec(dllexport)
#else
#define DS_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define DS_PLUGIN_SDK_VERSION 1u

typedef enum ds_plugin_value_type {
    DS_PLUGIN_VOID = 0,
    DS_PLUGIN_BOOL,
    DS_PLUGIN_I8,
    DS_PLUGIN_I32,
    DS_PLUGIN_U32,
    DS_PLUGIN_I64,
    DS_PLUGIN_F32,
    DS_PLUGIN_F64,
    DS_PLUGIN_CSTRING,
    DS_PLUGIN_USERDATA,
    DS_PLUGIN_OPTIONAL_I32,
    DS_PLUGIN_NET_SIM_STATS, /* Built-in net.sim bridge. */
    DS_PLUGIN_LUA_CFUNCTION /* Built-in VM bridge; sole type in the signature. */
} ds_plugin_value_type;

typedef enum ds_plugin_start_result {
    DS_PLUGIN_STARTED = 0,
    DS_PLUGIN_FAILED = 1,
    DS_PLUGIN_FAILED_PARTIAL = 2
} ds_plugin_start_result;

typedef struct ds_plugin_start_context_v1 {
    const void *context;
    int is_client;
    void *(*get_service)(const void *context, const char *id, const uint8_t *types, size_t count);
    int (*get_bool)(const void *context, const char *key, int *out);
    int (*get_number)(const void *context, const char *key, double *out);
    const char *(*get_string)(const void *context, const char *key);
} ds_plugin_start_context_v1;

/* detail, if set, points to module-owned text valid after the callback returns. */
typedef int (*ds_plugin_start_fn)(const ds_plugin_start_context_v1 *ctx, void *user,
                                  const char **detail);

/* Lua bridge slots hold the bytes of each scalar or pointer, starting at byte zero. */
typedef void (*ds_plugin_invoke_fn)(void *fn, const uint64_t *args, uint64_t *result);

typedef struct ds_plugin_registration_v1 {
    void *context;
    int (*set_start)(void *context, ds_plugin_start_fn start, void *user);
    /* types[0] is the return type followed by the argument types. */
    /* invoke is required for expose_to_lua, except for a Lua C function. */
    int (*provide)(void *context, const char *id, const uint8_t *types, size_t count, void *fn,
                   ds_plugin_invoke_fn invoke);
    /* The signature provider has its own independently versioned contract. */
    int (*add_signature_provider)(void *context, const void *provider);
} ds_plugin_registration_v1;

typedef uint32_t (*ds_plugin_sdk_version_fn)(void);
typedef int (*ds_plugin_register_fn)(const ds_plugin_registration_v1 *registration);

#ifdef __cplusplus
}
#endif

#endif
