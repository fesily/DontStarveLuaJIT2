#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"

extern "C" const char *DS_LUAJIT_fork_save();
extern "C" void DS_LUAJIT_fork_save_exit();
extern "C" void DS_LUAJIT_fork_save_cleanup();
extern "C" void DS_LUAJIT_fork_save_wait();
extern "C" const char *DS_LUAJIT_fork_save_poll();

DS_NATIVE_MODULE_DESCRIPTOR_2("save.fork", "1.0.0",
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    using ds::native_host::provide;
    return provide("DS_LUAJIT_fork_save", &DS_LUAJIT_fork_save) &&
           provide("DS_LUAJIT_fork_save_exit", &DS_LUAJIT_fork_save_exit) &&
           provide("DS_LUAJIT_fork_save_cleanup", &DS_LUAJIT_fork_save_cleanup) &&
           provide("DS_LUAJIT_fork_save_wait", &DS_LUAJIT_fork_save_wait) &&
           provide("DS_LUAJIT_fork_save_poll", &DS_LUAJIT_fork_save_poll);
}

NATIVE_MODULE_SHUTDOWN {
    ds::native_host::clear_host();
}
