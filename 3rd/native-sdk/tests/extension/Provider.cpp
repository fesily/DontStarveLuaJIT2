#include <profiler.hpp>
#ifdef TEST_MIXED
#include <DstSdk.hpp>
int dst::Add(int a, int b) { return a + b; }
#endif

namespace profiler {
    static Sample sample;
    void Begin(const char *) { sample.ticks = 1; }
    void Begin(unsigned id) { sample.ticks = id; }
    Sample End() { return sample; }

    struct Metrics final : IProfiler {
        void Begin(unsigned id) override { profiler::Begin(id); }
        Sample End() const override { return profiler::End(); }
    };
    static constinit Metrics metrics;
    IProfiler *GetProfiler() { return &metrics; }
}
