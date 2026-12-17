#include "SilhouetteMath.hpp"

#include <doctest/doctest.h>

#include <cmath>
#include <cstring>

namespace {

constexpr float kTol = 1e-5f;

bool Near(float a, float b) {
    return std::fabs(a - b) < kTol;
}

// Row-major p' = M * p, matching what the engine converts to GL column-major.
void Apply(const float m[16], float x, float y, float z, float out[3]) {
    out[0] = m[0] * x + m[1] * y + m[2] * z + m[3];
    out[1] = m[4] * x + m[5] * y + m[6] * z + m[7];
    out[2] = m[8] * x + m[9] * y + m[10] * z + m[11];
}

void Identity(float m[16]) {
    std::memset(m, 0, sizeof(float) * 16);
    m[0] = m[5] = m[10] = m[15] = 1.f;
}

} // namespace

TEST_CASE("ComposeShadowW/flat ground projection") {
    float identity[16];
    Identity(identity);
    float world[16];
    ds::shadow::ComposeShadowW(identity, 2.f, 0.f, 0.4f, world);

    // The whole height axis collapses onto the plane, sheared along +X.
    CHECK(Near(world[4], 0.f));
    CHECK(Near(world[5], 0.f));
    CHECK(Near(world[6], 0.f));
    CHECK(Near(world[7], 0.f));

    float point[3];
    Apply(world, 0.f, 1.f, 0.f, point);
    CHECK(Near(point[0], 2.f)); // height 1 shear 2 along +X
    CHECK(Near(point[1], 0.f));
    CHECK(Near(point[2], 0.f));

    Apply(world, -1.f, 0.f, 0.f, point);
    CHECK(Near(point[0], -1.f)); // width is untouched
    CHECK(Near(point[1], 0.f));

    Apply(world, 0.f, 0.f, 1.f, point);
    CHECK(Near(point[2], 1.f)); // depth is untouched

    // Alpha rides in row 3 / column 2 (GLSL MatrixW[2][3]); the last row is
    // otherwise the identity, so clip w stays 1 for z == 0 input.
    CHECK(Near(world[14], 0.4f));
    CHECK(Near(world[15], 1.f));
    CHECK(Near(world[12], 0.f));
    CHECK(Near(world[13], 0.f));
}

TEST_CASE("ComposeShadowW/rotated element with translation") {
    // Rotation about Z by 30 degrees plus a non-zero XYZ translation: the element
    // matrix the engine hands AnimDraw for one animated part.
    const float angle = 0.5235987755982988f; // 30 deg
    const float c = std::cos(angle);
    const float s = std::sin(angle);
    float elem[16];
    std::memset(elem, 0, sizeof(elem));
    elem[0] = c;
    elem[1] = -s;
    elem[3] = 3.f; // tx
    elem[4] = s;
    elem[5] = c;
    elem[7] = 4.f; // ty
    elem[10] = 1.f;
    elem[11] = -5.f; // tz
    elem[15] = 1.f;

    const float shear_x = 1.5f;
    const float shear_z = -0.75f;
    float world[16];
    ds::shadow::ComposeShadowW(elem, shear_x, shear_z, 0.5f, world);

    // The shear is applied in world space: it must consume the element's own
    // rotation, not rotate the projection axis with the element.
    for (int column = 0; column < 4; ++column) {
        CHECK(Near(world[column], elem[column] + shear_x * elem[4 + column]));
        CHECK(Near(world[4 + column], 0.f));
        CHECK(Near(world[8 + column], elem[8 + column] + shear_z * elem[4 + column]));
    }
    // Right multiplication by a column-space projection would have kept the Y
    // row of the element; that is exactly what the flatten must not do.
    CHECK_FALSE(Near(world[5], elem[5]));

    // Translation stays put in X/Z, and the height translation feeds the shear.
    CHECK(Near(world[3], 3.f + shear_x * 4.f));
    CHECK(Near(world[11], -5.f + shear_z * 4.f));
    CHECK(Near(world[15], 1.f));

    float point[3];
    Apply(world, 0.f, 0.f, 0.f, point);
    CHECK(Near(point[0], world[3]));
    CHECK(Near(point[1], 0.f));
    CHECK(Near(point[2], world[11]));

    // For any local point the ground plane holds and the shadow offset equals
    // shear * (world height) along the sun.
    const float x = 0.25f;
    const float y = 0.75f;
    Apply(world, x, y, 0.f, point);
    const float element_x = elem[0] * x + elem[1] * y + elem[3];
    const float element_y = elem[4] * x + elem[5] * y + elem[7];
    const float element_z = elem[8] * x + elem[9] * y + elem[11];
    CHECK(Near(point[0], element_x + shear_x * element_y));
    CHECK(Near(point[1], 0.f));
    CHECK(Near(point[2], element_z + shear_z * element_y));
}

TEST_CASE("ComposeShadowW/alpha is clamped and does not move the point") {
    float elem[16];
    Identity(elem);
    elem[3] = 12.f;
    elem[7] = 3.f;
    elem[11] = -8.f;

    float opaque[16];
    float faded[16];
    ds::shadow::ComposeShadowW(elem, 0.5f, 0.25f, 0.f, opaque);
    ds::shadow::ComposeShadowW(elem, 0.5f, 0.25f, 1.f, faded);

    CHECK(Near(opaque[14], 0.f));
    CHECK(Near(faded[14], 1.f));
    for (int i = 0; i < 16; ++i) {
        if (i == 14) {
            continue;
        }
        CHECK(Near(opaque[i], faded[i]));
    }

    float clamped[16];
    ds::shadow::ComposeShadowW(elem, 0.f, 0.f, 2.5f, clamped);
    CHECK(Near(clamped[14], 1.f));
    ds::shadow::ComposeShadowW(elem, 0.f, 0.f, -0.5f, clamped);
    CHECK(Near(clamped[14], 0.f));
    CHECK(Near(clamped[15], 1.f));
    CHECK(Near(clamped[11], -8.f)); // the world Z translation is not the carrier
}
