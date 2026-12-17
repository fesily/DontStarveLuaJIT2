#pragma once

// The silhouette world matrix.
//
// The engine hands AnimDraw a CPU row-major element matrix; the shader multiplies
// {x, y, 0, 1} by it. The silhouette needs the same geometry squashed onto the
// ground plane and sheared along the sun, with the shadow alpha carried in an
// element the vertex input cannot disturb.

namespace ds::shadow {

// Row-major, p' = M * p (the engine converts to GL column-major before upload).
//
//   row0 = elem_row0 + shear_x * elem_row1   (world X picks up the height shear)
//   row1 = 0                                 (the ground plane is y = 0)
//   row2 = elem_row2 + shear_z * elem_row1
//   row3 = elem_row3, with out[14] = clamp(alpha)
//
// out[14] is row 3 / column 2: GLSL reads it back as `MatrixW[2][3]`, and since
// the vertex input has z = 0 it cannot influence clip w. out[11] (the world Z
// translation) is left alone.
void ComposeShadowW(const float elem[16], float shear_x, float shear_z, float alpha,
                    float out[16]) noexcept;

} // namespace ds::shadow
