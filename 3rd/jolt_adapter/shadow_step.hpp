#pragma once

namespace live {
    inline void World::advance(void *ptr, unsigned base, unsigned end) {
        save_baseline(ptr);
        if (failed) return;
        auto ready = now_ns(kClockMonotonic);
        DJOutput out{};
        if (simulate(end - base, &out) != DJ_OK) return fail("step");
        auto timing = api->timing(host);
        auto done = now_ns(kClockMonotonic);
#ifdef DJ_BOATS
        observe_boats(out);
#endif
        float speed2 = 0, extent = 0;
        if (out.motion_count != alive) fail("motions");
        for (unsigned i = 0; i < out.motion_count; ++i) {
            auto &m = out.motions[i];
            if (!current(m.handle)) {
                fail("handle");
                break;
            }
            if (!entries[m.handle.slot].dynamic) continue;
            auto p = m.position, v = m.linear;
            float s = v.x * v.x + v.y * v.y + v.z * v.z;
            if (s > speed2) speed2 = s;
            if (p.y < -2) fail("floor");
            float coords[] = {p.x, p.y, p.z};
            for (float x: coords)
                if (__builtin_fabsf(x) > extent) extent = __builtin_fabsf(x);
        }
        if (!(speed2 < 40000 && extent < 1024)) fail("bounds");
        api->release(host);
        recycle();
        emit_model("JLIVE %u %u %u %u %u %u %u %u %u %u %u %u %.6g %.6g %.3f %.3f %.3f %.3f %.3f\n",
                   epoch, base, end, alive, meshes, ops[0], ops[1], ops[2], ops[3], ops[4], ops[5],
                   out.contact_count, __builtin_sqrtf(speed2), extent, scan_ns * .001, timing.input_us,
                   timing.update_us, timing.output_us, (done - ready) * .001);
    }

}// namespace live
