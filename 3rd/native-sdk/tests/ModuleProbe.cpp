#include "NativeModule.hpp"

#ifndef TEST_MODULE_ID
#define TEST_MODULE_ID "manual"
#endif
NATIVE_SDK_MODULE(TEST_MODULE_ID, "2.0.0");
#if defined(TEST_LEGACY)
extern "C" unsigned ds_plugin_sdk_version() { return 1; }
#elif defined(TEST_V5)
extern "C" bool DstModuleInitialize() { return true; }
extern "C" void DstModuleShutdown() {}
#elif defined(TEST_INITIALIZE)
NATIVE_MODULE_INITIALIZE { return true; }
#elif defined(TEST_SHUTDOWN)
NATIVE_MODULE_SHUTDOWN {}
#endif
