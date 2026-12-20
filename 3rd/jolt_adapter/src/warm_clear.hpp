#pragma once
#include <algorithm>
#include <cmath>

inline double dj_contact_risk(float history, float ratio, float inv_a, float inv_b) {
    return std::abs(double(history) * ratio) * std::max(inv_a, inv_b);
}

constexpr float dj_clear100(double risk, float ratio) {
    return risk > 100.0 ? 0.0f : ratio;
}
