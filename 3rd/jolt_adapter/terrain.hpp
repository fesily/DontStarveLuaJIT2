#pragma once

// Read the game's scaled local vertices through Bullet's existing mesh interface.
template<class Visitor>
bool visit_terrain(btTriangleMeshShape &shape, Visitor &visitor) {
    const auto *m = shape.getMeshInterface();
    if (!m) return false;
    const auto scale = m->getScaling();
    int parts = m->getNumSubParts();
    if (parts <= 0 || parts > 1024) return false;
    for (int part = 0; part < parts; ++part) {
        const unsigned char *verts = nullptr, *indices = nullptr;
        int nv = 0, vs = 0, is = 0, nt = 0;
        PHY_ScalarType vt{}, it{};
        m->getLockedReadOnlyVertexIndexBase(&verts, nv, vt, vs, &indices, is, nt, it, part);
        int width = it == PHY_INTEGER ? 4 : it == PHY_SHORT ? 2 : it == PHY_UCHAR ? 1 : 0;
        bool ok = verts && indices && vt == PHY_FLOAT && width && nv > 0 && nv <= 1048576 &&
                  nt > 0 && nt <= 262144 && vs >= 12 && vs <= 256 && is >= width * 3 && is <= 256;
        for (int i = 0; ok && i < nt; ++i) {
            btVector3 tri[3];
            for (int j = 0; j < 3; ++j) {
                unsigned index = 0;
                __builtin_memcpy(&index, indices + i * is + j * width, width);
                if (index >= unsigned(nv)) { ok = false; break; }
                float xyz[3];
                __builtin_memcpy(xyz, verts + index * vs, sizeof(xyz));
                tri[j] = btVector3(xyz[0], xyz[1], xyz[2]) * scale;
                if (!__builtin_isfinite(tri[j].length2())) { ok = false; break; }
            }
            if (ok) ok = visitor(tri);
        }
        m->unLockReadOnlyVertexBase(part);
        if (!ok) return false;
    }
    return true;
}
