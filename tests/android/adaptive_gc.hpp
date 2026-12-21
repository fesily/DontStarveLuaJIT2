#pragma once

namespace adaptive_gc {
    constexpr int frame_us = 1000000 / 30;
    constexpr int chunk_kib = 32;

    struct Policy {
        int live_kib = 0;
        int pending_kib = 0;
        bool active = true;

        bool begin(int used, bool forced) {
            // Don't restart a full marking pass every few idle overlay frames.
            if (!active && !forced && used - live_kib < 1024) return false;
            active = true;
            if (forced) redirect(used);
            return true;
        }

        void finish(int used) {
            live_kib = used;
            pending_kib = 0;
            active = false;
        }

        int pressure(int used) const {
            int growth = used > live_kib ? used - live_kib : 0;
            return growth >= 128 * 1024 ? 100 : growth * 100 / (128 * 1024);
        }

        void redirect(int used) {
            int target = (50 + 250 * pressure(used) / 100) * 1024;
            if (target > pending_kib) pending_kib = target;
        }

        int budget_us(int elapsed, int used) const {
            int p = pressure(used);
            int spare = elapsed < frame_us ? frame_us - elapsed : 0;
            int slice = spare * (50 + 30 * p / 100) / 100;
            // Keep making progress even when simulation alone exceeds 33 ms.
            return spare ? slice : 1000 + p * 30;
        }
    };
}
