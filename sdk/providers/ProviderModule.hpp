#pragma once
// Multi-contract Native SDK v6 module descriptor. The provider translation unit
// includes a generated NativeModule.hpp first (for NATIVE_SDK_SECTION and the
// consteval describe/contract helpers), then its digest headers and this file.

#define DS_PROVIDER_MODULE_2(module_id, version, c1, d1, c2, d2)                              \
    extern "C" NATIVE_SDK_SECTION constinit const struct {                                    \
        native_sdk::module::Bytes<112> header;                                                \
        native_sdk::module::Bytes<128> records[2];                                            \
    } native_sdk_descriptor_v6 = {                                                            \
        native_sdk::module::describe(module_id, version, native_sdk::module::Startup::ON_DEMAND), \
        {native_sdk::module::contract(c1, d1), native_sdk::module::contract(c2, d2)}}

#define DS_PROVIDER_MODULE_1(module_id, version, c1, d1)                                      \
    extern "C" NATIVE_SDK_SECTION constinit const struct {                                    \
        native_sdk::module::Bytes<112> header;                                                \
        native_sdk::module::Bytes<128> record;                                                \
    } native_sdk_descriptor_v6 = {                                                            \
        native_sdk::module::describe(module_id, version, native_sdk::module::Startup::ON_DEMAND), \
        native_sdk::module::contract(c1, d1)}
