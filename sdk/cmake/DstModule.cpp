#include "DstModule.hpp"

#ifdef DST_SDK_COFF_RECORDS
extern "C" DST_SDK_SECTION constinit const auto dst_sdk_descriptor_v5 =
        ::dst::module::describe(DST_SDK_MODULE_ID, DST_SDK_MODULE_VERSION, ::dst::module::Startup::DST_SDK_STARTUP);
#else
DST_SDK_DESCRIBE(DST_SDK_MODULE_ID, DST_SDK_MODULE_VERSION, DST_SDK_STARTUP);
#endif
