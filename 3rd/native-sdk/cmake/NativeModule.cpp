#include "NativeModule.hpp"

#ifdef NATIVE_SDK_COFF_RECORDS
extern "C" NATIVE_SDK_SECTION constinit const auto native_sdk_descriptor_v6 =
        ::native_sdk::module::describe(NATIVE_SDK_MODULE_ID, NATIVE_SDK_MODULE_VERSION, ::native_sdk::module::Startup::NATIVE_SDK_STARTUP);
#else
NATIVE_SDK_DESCRIBE(NATIVE_SDK_MODULE_ID, NATIVE_SDK_MODULE_VERSION, NATIVE_SDK_STARTUP);
#endif
