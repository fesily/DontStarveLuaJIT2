#include <profiler.hpp>
#ifdef TEST_MIXED
#include <DstSdk.hpp>
#endif

extern "C" unsigned tick() {
    profiler::Begin("frame");
    profiler::Begin(42u);
    profiler::GetProfiler()->Begin(42u);
#ifdef TEST_MIXED
    return dst::Add(profiler::End().ticks, 1);
#else
    return profiler::End().ticks;
#endif
}
