#include "DstSdk.hpp"

extern "C" int plugin_tick() { return dst::LocalOnly(); }
