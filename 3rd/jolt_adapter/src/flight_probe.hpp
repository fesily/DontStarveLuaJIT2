#pragma once
#include "warm_clear.hpp"
#include <algorithm>
#include <cmath>
#include <cstdint>

struct DJProbe {
    uint64_t a, b; // b == 0: vector is the pre-clamp velocity of a
    float vector[3], point[3]{};
    float depth{}, normal{}, friction1{}, friction2{};
};

void dj_probe(DJProbe probe);

enum class DJTrial {
    Baseline, Cold, Velocity20, Position4, NoPairCache, SkipVelocity,
    WarmClear100, WarmClear50, WarmCap50, WarmTarget,
    InvalidateRing, FilterControl, FilterTarget, FilterRing, RetryControl, RetryRing
};

inline bool dj_local_warm(DJTrial mode) {
    return mode == DJTrial::WarmClear100 || mode == DJTrial::WarmClear50 ||
           mode == DJTrial::WarmCap50 || mode == DJTrial::WarmTarget;
}

struct DJWarmStats {
    uint64_t points = 0, changed = 0, target_points = 0, target_changed = 0;
    unsigned workers = 0;
    double max_risk = 0, max_retained = 0;

    void merge(const DJWarmStats &other) {
        points += other.points;
        changed += other.changed;
        target_points += other.target_points;
        target_changed += other.target_changed;
        workers += other.workers;
        max_risk = std::max(max_risk, other.max_risk);
        max_retained = std::max(max_retained, other.max_retained);
    }
};

// Select only the inherited impulse ratio; the solver's new impulses are unrestricted.
inline float dj_local_ratio(DJTrial mode, uint64_t target, uint64_t a, uint64_t b,
                            float history, float ratio, float inv_a, float inv_b,
                            DJWarmStats &stats) {
    if (!dj_local_warm(mode)) return ratio;
    const bool nearby = a == target || b == target;
    const double inv_mass = std::max(inv_a, inv_b);
    const double risk = dj_contact_risk(history, ratio, inv_a, inv_b);
    float result = ratio;
    if (mode == DJTrial::WarmClear100) {
        result = dj_clear100(risk, ratio);
    } else if ((mode == DJTrial::WarmClear50 && risk > 50) ||
        (mode == DJTrial::WarmTarget && nearby)) {
        result = 0;
    } else if (mode == DJTrial::WarmCap50 && risk > 50) {
        result = float(double(ratio) * (50 / risk));
        // Rounding back to float must not increase the requested risk cap.
        if (std::abs(double(history) * result) * inv_mass > 50)
            result = std::nextafter(result, 0.0f);
    }
    ++stats.points;
    stats.target_points += nearby;
    stats.changed += result != ratio;
    stats.target_changed += nearby && result != ratio;
    stats.workers = 1;
    stats.max_risk = std::max(stats.max_risk, risk);
    stats.max_retained = std::max(stats.max_retained, std::abs(double(history) * result) * inv_mass);
    return result;
}

float dj_warm_start_ratio(uint64_t a, uint64_t b, float history,
                          float ratio, float inv_a, float inv_b);
