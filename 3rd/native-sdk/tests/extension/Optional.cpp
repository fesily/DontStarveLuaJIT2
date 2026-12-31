#include <profilerQuery.hpp>

extern "C" unsigned sample_ticks() {
    auto *profiler = native_sdk::query<profiler::IProfiler>();
    if (!profiler) return 0;
    profiler->Begin(73);
    return profiler->End().ticks;
}
