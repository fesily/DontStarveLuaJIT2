#include "DstSdk.hpp"

extern "C" void *fixture_import() { return reinterpret_cast<void *>(&dst::Add); }
