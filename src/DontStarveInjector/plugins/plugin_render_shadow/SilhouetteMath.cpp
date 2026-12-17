#include "SilhouetteMath.hpp"

namespace ds::shadow {

void ComposeShadowW(const float elem[16], float shear_x, float shear_z, float alpha,
                    float out[16]) noexcept {
    if (elem == nullptr || out == nullptr) {
        return;
    }
    if (!(alpha > 0.f)) {
        alpha = 0.f;
    } else if (alpha > 1.f) {
        alpha = 1.f;
    }
    for (int j = 0; j < 4; ++j) {
        out[j] = elem[j] + shear_x * elem[4 + j];
        out[4 + j] = 0.f;
        out[8 + j] = elem[8 + j] + shear_z * elem[4 + j];
        out[12 + j] = elem[12 + j];
    }
    // Alpha carrier; the vertex input's z is 0, so this cannot reach clip w.
    out[14] = alpha;
}

} // namespace ds::shadow
