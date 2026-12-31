#include "ModuleLoader.hpp"

extern int events;

#ifdef _WIN32
__declspec(dllexport)
#endif
int exercise_loader() {
    using namespace native_sdk::host;
    if (shutdown_loader() || start_loader() || events != 123) return 1;
    if (start_loader() || !shutdown_loader() || events != 12321) return 2;
    if (shutdown_loader() || start_loader() || events != 12321) return 3;
    return 0;
}
