#include "TestAux.hpp"
#include "NativeModule.hpp"

NATIVE_SDK_MODULE("ext.aux.consumer", "1.0.0");

extern "C" int ext_aux_consumer_run() { return TestAux::AuxValue(); }
