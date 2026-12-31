#pragma once

namespace profiler {
    struct Sample {
        unsigned ticks;
    };
    void Begin(const char *name);
    void Begin(unsigned id);
    Sample End();

    struct IProfiler {
        virtual void Begin(unsigned id) = 0;
        virtual Sample End() const = 0;

    protected:
        ~IProfiler() = default;
    };
    IProfiler *GetProfiler();
}
