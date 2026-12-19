#include "DstModule.hpp"

#ifndef TEST_MODULE_ID
#define TEST_MODULE_ID "manual"
#endif
DST_SDK_MODULE(TEST_MODULE_ID, "2.0.0");
#if defined(TEST_LEGACY)
extern "C" unsigned ds_plugin_sdk_version() { return 1; }
#elif defined(TEST_INITIALIZE)
DST_MODULE_INITIALIZE { return true; }
#elif defined(TEST_SHUTDOWN)
DST_MODULE_SHUTDOWN {}
#endif
