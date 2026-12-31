#pragma once
// Multi-contract v6 module descriptor helpers. Include a generated
// <NativeModule.hpp> first (the base DstSDK one is on the product include path),
// then use one of these macros instead of NATIVE_SDK_MODULE when a module
// consumes host/provider contracts in addition to DstSDK.

#define DS_NATIVE_MODULE_DESCRIPTOR_1(module_id, version, c1, d1)                              \
    extern "C" NATIVE_SDK_SECTION constinit const struct {                                    \
        native_sdk::module::Bytes<112> header;                                                \
        native_sdk::module::Bytes<128> records[1];                                            \
    } native_sdk_descriptor_v6 = {                                                            \
        native_sdk::module::describe(module_id, version, native_sdk::module::Startup::DEFAULT), \
        {native_sdk::module::contract(c1, d1)}}

#define DS_NATIVE_MODULE_DESCRIPTOR_2(module_id, version, c1, d1, c2, d2)                     \
    extern "C" NATIVE_SDK_SECTION constinit const struct {                                    \
        native_sdk::module::Bytes<112> header;                                                \
        native_sdk::module::Bytes<128> records[2];                                            \
    } native_sdk_descriptor_v6 = {                                                            \
        native_sdk::module::describe(module_id, version, native_sdk::module::Startup::DEFAULT), \
        {native_sdk::module::contract(c1, d1), native_sdk::module::contract(c2, d2)}}

#define DS_NATIVE_MODULE_DESCRIPTOR_3(module_id, version, c1, d1, c2, d2, c3, d3)             \
    extern "C" NATIVE_SDK_SECTION constinit const struct {                                    \
        native_sdk::module::Bytes<112> header;                                                \
        native_sdk::module::Bytes<128> records[3];                                            \
    } native_sdk_descriptor_v6 = {                                                            \
        native_sdk::module::describe(module_id, version, native_sdk::module::Startup::DEFAULT), \
        {native_sdk::module::contract(c1, d1), native_sdk::module::contract(c2, d2),          \
         native_sdk::module::contract(c3, d3)}}
