#include "adaptive_gc.hpp"
#include <cassert>

int main() {
    using namespace adaptive_gc;
    Policy p{340000};
    assert(p.budget_us(frame_us - 10000, 340000) == 5000);
    assert(p.budget_us(frame_us - 10000, 340000 + 65536) == 6500);
    assert(p.budget_us(frame_us - 10000, 340000 + 131072) == 8000);
    assert(p.budget_us(frame_us, 340000) == 1000);
    assert(p.budget_us(frame_us + 1, 500000) == 4000);
    assert(p.begin(340000, true) && p.pending_kib == 50 * 1024);
    assert(p.begin(500000, true) && p.pending_kib == 300 * 1024);
    assert(p.begin(340000, true) && p.pending_kib == 300 * 1024);
    p.finish(350000);
    assert(!p.pending_kib && !p.begin(350100, false));
    assert(p.begin(351024, false) && p.begin(349000, false));
    p.finish(349000);
    assert(p.begin(349001, true));
}
