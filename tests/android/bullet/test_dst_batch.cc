// Host-side adversarial tests for bullet_dst_batch.h. No APK or game process.
#include "bullet_dst_batch.h"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <type_traits>
#include <vector>

namespace {
    using dst_motion_batch::Binding;
    using dst_motion_batch::Stats;
    using dst_motion_batch::SyncScope;
    using dst_motion_batch::tryQueue;

    static int g_failures = 0;

#define CHECK(condition)                                                              \
    do {                                                                              \
        if (!(condition)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
            ++g_failures;                                                             \
        }                                                                             \
    } while (0)

    struct alignas(8) FakeRecord {
        std::uint32_t bits[3];
        std::uint32_t reserved;
        void *component;
    };

    struct QueueWords {
        FakeRecord *begin;
        FakeRecord *end;
        FakeRecord *capacity;
    };

    static_assert(sizeof(FakeRecord) == dst_motion_batch::kPendingStateSize, "test record ABI");
    static_assert(sizeof(QueueWords) == 3 * sizeof(void *), "test vector header ABI");

    // Matches libc++ vector layout [begin, end, cap] and the native append
    // behavior: grow geometrically, zero the new tail, and keep capacity after flush.
    struct FakeQueue {
        QueueWords words{};
        std::size_t append_calls = 0;

        FakeQueue() = default;
        FakeQueue(const FakeQueue &) = delete;
        FakeQueue &operator=(const FakeQueue &) = delete;

        ~FakeQueue() { std::free(words.begin); }

        std::size_t size() const {
            if (words.begin == nullptr) return 0;
            return static_cast<std::size_t>(words.end - words.begin);
        }

        std::size_t capacity() const {
            if (words.begin == nullptr) return 0;
            return static_cast<std::size_t>(words.capacity - words.begin);
        }

        void reserve(std::size_t requested) {
            if (requested <= capacity()) return;
            const std::size_t current = size();
            void *next = std::realloc(words.begin, requested * sizeof(FakeRecord));
            if (next == nullptr) std::abort();
            words.begin = static_cast<FakeRecord *>(next);
            words.end = words.begin + current;
            words.capacity = words.begin + requested;
        }

        void append(std::size_t count) {
            ++append_calls;
            const std::size_t current = size();
            if (current + count > capacity()) {
                std::size_t wanted = capacity() == 0 ? 2 : capacity() * 2;
                if (wanted < current + count) wanted = current + count;
                reserve(wanted);
            }
            if (count != 0) std::memset(words.end, 0, count * sizeof(FakeRecord));
            words.end += count;
        }

        void reset_size_only() { words.end = words.begin; }
    };

    static_assert(std::is_standard_layout<FakeQueue>::value, "FakeQueue vector word address");
    static_assert(offsetof(FakeQueue, words) == 0, "Binding points at the vector header");

    struct Event {
        int kind;
        std::uintptr_t marker;
        std::uint32_t bits[3];
        void *component;
    };

    struct alignas(16) FakeTransform {
        unsigned char bytes[64];
    };

    struct alignas(16) FakeMotionState {
        const void *vptr;
        void *component;
    };

    static_assert(offsetof(FakeMotionState, component) == dst_motion_batch::kMyMotionStateComponentOffset,
                  "MyMotionState component offset");
    static_assert(offsetof(FakeTransform, bytes) == 0, "transform prefix");

    alignas(16) const unsigned char kTargetVtable[16] = {};
    alignas(16) const unsigned char kOtherVtable[16] = {};

    static FakeQueue *g_queue = nullptr;
    static std::vector<Event> g_events;
    static unsigned long long g_native_flush_calls = 0;
    static bool g_bad_padding = false;
    static bool g_reentrant_append = false;
    static void (*g_sink)(const FakeRecord &) = nullptr;

    void fake_append(void *vector, std::size_t count) {
        static_cast<FakeQueue *>(vector)->append(count);
    }

    FakeTransform make_transform(std::uint32_t x, std::uint32_t y, std::uint32_t z) {
        FakeTransform transform{};
        std::memset(transform.bytes, 0xa5, sizeof(transform.bytes));
        std::memcpy(transform.bytes + dst_motion_batch::kBtTransformOriginOffset + 0, &x, sizeof(x));
        std::memcpy(transform.bytes + dst_motion_batch::kBtTransformOriginOffset + 4, &y, sizeof(y));
        std::memcpy(transform.bytes + dst_motion_batch::kBtTransformOriginOffset + 8, &z, sizeof(z));
        return transform;
    }

    void observe_native(const FakeRecord &record) {
        if (record.reserved != 0) g_bad_padding = true;
        Event event{};
        event.kind = 0;
        event.marker = 0;
        event.bits[0] = record.bits[0];
        event.bits[1] = record.bits[1];
        event.bits[2] = record.bits[2];
        event.component = record.component;
        g_events.push_back(event);
    }

    // Models FlushMotionStates: snapshot the count, invoke SetPosition in order,
    // then reset end to begin while retaining capacity.
    void fake_flush() {
        FakeQueue *queue = g_queue;
        if (queue == nullptr) std::abort();
        ++g_native_flush_calls;

        const std::size_t count = queue->size();
        FakeRecord *const begin = queue->words.begin;
        for (std::size_t i = 0; i < count; ++i) {
            FakeRecord record{};
            std::memcpy(&record, begin + i, sizeof(record));
            if (g_sink != nullptr)
                g_sink(record);
            else
                observe_native(record);
        }
        if (queue->size() != count) g_reentrant_append = true;
        queue->words.end = queue->words.begin;
    }

    void begin_case(FakeQueue &queue) {
        g_queue = &queue;
        g_events.clear();
        g_native_flush_calls = 0;
        g_bad_padding = false;
        g_reentrant_append = false;
        g_sink = nullptr;
        dst_motion_batch::reset_stats();
    }

    Binding make_binding(FakeQueue &queue, const volatile unsigned char *flag,
                         const unsigned char *code_base = nullptr) {
        return Binding{flag, &queue.words, &fake_append, &fake_flush, &kTargetVtable[0], code_base};
    }

    void fill_foreign_record(FakeQueue &queue, std::uint32_t value) {
        queue.append(1);
        FakeRecord record{};
        record.bits[0] = value;
        record.bits[1] = value + 1;
        record.bits[2] = value + 2;
        record.reserved = 0;
        record.component = reinterpret_cast<void *>(static_cast<std::uintptr_t>(0xfeed0000u + value));
        std::memcpy(queue.words.end - 1, &record, sizeof(record));
    }

    FakeMotionState motion(void *component, const void *vtable = &kTargetVtable[0]) {
        return FakeMotionState{vtable, component};
    }

    bool equal_event(const Event &event, int kind, std::uintptr_t marker, std::uint32_t x, std::uint32_t y,
                     std::uint32_t z, void *component) {
        return event.kind == kind && event.marker == marker && event.bits[0] == x && event.bits[1] == y &&
               event.bits[2] == z && event.component == component;
    }

    void test_batch_order_and_bitwise_copy() {
        FakeQueue queue;
        begin_case(queue);
        unsigned char flag = 0;
        const Binding binding = make_binding(queue, &flag);
        const int world = 1;
        int components[3] = {};

        FakeMotionState first = motion(&components[0]);
        FakeMotionState second = motion(&components[1]);
        FakeMotionState third = motion(&components[2]);
        const FakeTransform first_transform = make_transform(0x3f800000u, 0xbf800000u, 0x80000000u);
        const FakeTransform second_transform = make_transform(0x7fc12345u, 0x7f800001u, 0xffffffffu);
        const FakeTransform third_transform = make_transform(0u, 0x00000001u, 0xdeadbeefu);

        {
            SyncScope scope(binding, &world, true);
            CHECK(static_cast<bool>(scope));
            CHECK(queue.size() == 0);
            CHECK(g_events.empty());

            CHECK(tryQueue(&world, &first, &first_transform));
            CHECK(tryQueue(&world, &second, &second_transform));
            CHECK(tryQueue(&world, &third, &third_transform));
            CHECK(queue.size() == 3);
            CHECK(g_events.empty());

            const Stats during = dst_motion_batch::stats();
            CHECK(during.scope_calls == 1);
            CHECK(during.scopes_active == 1);
            CHECK(during.queued == 0);
            CHECK(during.flushed == 0);
            CHECK(during.flushes == 0);
            CHECK(during.max_batch == 0);
        }

        CHECK(flag == 0);
        CHECK(queue.size() == 0);
        CHECK(queue.append_calls == 3);
        CHECK(g_native_flush_calls == 1);
        CHECK(g_events.size() == 3);
        if (g_events.size() == 3) {
            CHECK(equal_event(g_events[0], 0, 0, 0x3f800000u, 0xbf800000u, 0x80000000u, &components[0]));
            CHECK(equal_event(g_events[1], 0, 0, 0x7fc12345u, 0x7f800001u, 0xffffffffu, &components[1]));
            CHECK(equal_event(g_events[2], 0, 0, 0u, 0x00000001u, 0xdeadbeefu, &components[2]));
        }
        CHECK(!g_bad_padding);
        CHECK(!g_reentrant_append);

        const Stats after = dst_motion_batch::stats();
        CHECK(after.queued == 3);
        CHECK(after.flushed == 3);
        CHECK(after.flushes == 1);
        CHECK(after.barrier_flushes == 0);
        CHECK(after.fallbacks == 0);
        CHECK(after.faults == 0);
    }

    void test_capacity_reuse_and_duplicates() {
        FakeQueue queue;
        begin_case(queue);
        unsigned char flag = 0;
        const Binding binding = make_binding(queue, &flag);
        const int world = 1;
        int component = 0;
        FakeMotionState state = motion(&component);

        for (int round = 0; round < 4; ++round) {
            {
                SyncScope scope(binding, &world, true);
                CHECK(static_cast<bool>(scope));
                for (int item = 0; item < 5; ++item) {
                    const FakeTransform transform =
                            make_transform(static_cast<std::uint32_t>(round), static_cast<std::uint32_t>(item),
                                           static_cast<std::uint32_t>(round * 10 + item));
                    CHECK(tryQueue(&world, &state, &transform));
                }
                CHECK(queue.size() == 5);
            }
            CHECK(queue.size() == 0);
            CHECK(queue.capacity() >= 5);
        }

        CHECK(g_events.size() == 20);
        for (std::size_t i = 0; i < g_events.size(); ++i) {
            const std::uint32_t round = static_cast<std::uint32_t>(i / 5);
            const std::uint32_t item = static_cast<std::uint32_t>(i % 5);
            CHECK(equal_event(g_events[i], 0, 0, round, item, round * 10 + item, &component));
        }
        const Stats stats = dst_motion_batch::stats();
        CHECK(stats.queued == 20);
        CHECK(stats.flushed == 20);
        CHECK(stats.flushes == 4);
        CHECK(stats.max_batch == 5);
        CHECK(queue.append_calls == 20);
        CHECK(!g_reentrant_append);
    }

    void test_large_batches() {
        FakeQueue queue;
        begin_case(queue);
        unsigned char flag = 0;
        const Binding binding = make_binding(queue, &flag);
        const int world = 1;
        int components[1504] = {};
        constexpr unsigned sizes[] = {1060, 1504, 2049, 4097, 1, 0, 1504, 1060};
        unsigned total = 0;
        for (unsigned round = 0; round < 512; ++round) {
            const unsigned count = sizes[round % 8];
            g_events.clear();
            {
                SyncScope scope(binding, &world, true);
                for (unsigned i = 0; i < count; ++i) {
                    const auto state = motion(&components[(i + round) % 1504]);
                    const auto transform = make_transform(round, i, total + i);
                    CHECK(tryQueue(&world, &state, &transform));
                }
                CHECK(g_events.empty());
            }
            CHECK(queue.size() == 0);
            CHECK(g_events.size() == count);
            for (unsigned i = 0; i < g_events.size(); ++i) {
                CHECK(equal_event(g_events[i], 0, 0, round, i, total + i, &components[(i + round) % 1504]));
            }
            total += count;
        }
        const auto stats = dst_motion_batch::stats();
        CHECK(stats.queued == total && stats.flushed == total);
        CHECK(stats.max_batch == 4097 && stats.flushes == 512);
        CHECK(!stats.faults && !stats.fallbacks && !g_bad_padding);
    }

    void test_empty_scope_still_calls_native_flush() {
        FakeQueue queue;
        begin_case(queue);
        unsigned char flag = 0;
        const Binding binding = make_binding(queue, &flag);
        const int world = 1;
        {
            SyncScope scope(binding, &world, true);
            CHECK(static_cast<bool>(scope));
        }
        CHECK(g_native_flush_calls == 1);
        CHECK(queue.size() == 0);
        const Stats stats = dst_motion_batch::stats();
        CHECK(stats.scopes_active == 1);
        CHECK(stats.queued == 0);
        CHECK(stats.flushed == 0);
        CHECK(stats.flushes == 1);
        CHECK(stats.barrier_flushes == 0);
        CHECK(stats.max_batch == 0);
    }

    void test_non_target_setter_barrier_preserves_order() {
        FakeQueue queue;
        begin_case(queue);
        unsigned char flag = 0;
        const Binding binding = make_binding(queue, &flag);
        const int world = 1;
        int components[4] = {};

        FakeMotionState first = motion(&components[0]);
        FakeMotionState second = motion(&components[1]);
        FakeMotionState custom = motion(&components[2], &kOtherVtable[0]);
        FakeMotionState third = motion(&components[3]);
        const FakeTransform first_transform = make_transform(1u, 2u, 3u);
        const FakeTransform second_transform = make_transform(4u, 5u, 6u);
        const FakeTransform custom_transform = make_transform(7u, 8u, 9u);
        const FakeTransform third_transform = make_transform(10u, 11u, 12u);

        {
            SyncScope scope(binding, &world, true);
            CHECK(static_cast<bool>(scope));
            CHECK(tryQueue(&world, &first, &first_transform));
            CHECK(tryQueue(&world, &second, &second_transform));

            CHECK(!tryQueue(&world, &custom, &custom_transform));
            CHECK(g_native_flush_calls == 1);
            CHECK(g_events.size() == 2);
            CHECK(queue.size() == 0);

            Event custom_event{};
            custom_event.kind = 1;
            custom_event.marker = 0x55aa;
            custom_event.bits[0] = 7u;
            custom_event.bits[1] = 8u;
            custom_event.bits[2] = 9u;
            custom_event.component = &components[2];
            g_events.push_back(custom_event);

            CHECK(tryQueue(&world, &third, &third_transform));
            CHECK(queue.size() == 1);
            CHECK(g_events.size() == 3);
        }

        CHECK(g_events.size() == 4);
        if (g_events.size() == 4) {
            CHECK(equal_event(g_events[0], 0, 0, 1u, 2u, 3u, &components[0]));
            CHECK(equal_event(g_events[1], 0, 0, 4u, 5u, 6u, &components[1]));
            CHECK(equal_event(g_events[2], 1, 0x55aa, 7u, 8u, 9u, &components[2]));
            CHECK(equal_event(g_events[3], 0, 0, 10u, 11u, 12u, &components[3]));
        }
        CHECK(g_native_flush_calls == 2);
        const Stats stats = dst_motion_batch::stats();
        CHECK(stats.queued == 3);
        CHECK(stats.flushed == 3);
        CHECK(stats.flushes == 2);
        CHECK(stats.barrier_flushes == 1);
        CHECK(stats.fallbacks == 1);
        CHECK(stats.fallback_non_target == 1);
        CHECK(stats.max_batch == 2);
        CHECK(stats.faults == 0);
    }

    void test_world_null_and_null_component_paths() {
        FakeQueue queue;
        begin_case(queue);
        unsigned char flag = 0;
        const Binding binding = make_binding(queue, &flag);
        const int selected_world = 1;
        const int other_world = 2;
        int components[4] = {};

        FakeMotionState first = motion(&components[0]);
        FakeMotionState no_component = motion(nullptr);
        FakeMotionState second = motion(&components[1]);
        FakeMotionState third = motion(&components[2]);
        const FakeTransform transform = make_transform(1u, 2u, 3u);

        {
            SyncScope scope(binding, &selected_world, true);
            CHECK(tryQueue(&selected_world, &first, &transform));
            CHECK(tryQueue(&selected_world, &no_component, &transform));
            CHECK(!tryQueue(&selected_world, nullptr, &transform));
            CHECK(queue.size() == 1);
            CHECK(tryQueue(&selected_world, &second, &transform));
            CHECK(queue.size() == 2);
        }
        CHECK(g_events.size() == 2);
        CHECK(g_native_flush_calls == 1);

        begin_case(queue);
        {
            SyncScope scope(binding, &selected_world, true);
            CHECK(tryQueue(&selected_world, &first, &transform));
            CHECK(!tryQueue(&other_world, &second, &transform));
            CHECK(g_events.size() == 1);
            CHECK(queue.size() == 0);
            CHECK(tryQueue(&selected_world, &third, &transform));
        }
        CHECK(g_events.size() == 2);
        CHECK(g_native_flush_calls == 2);
        CHECK(g_events[0].component == &components[0]);
        CHECK(g_events[1].component == &components[2]);
        const Stats stats = dst_motion_batch::stats();
        CHECK(stats.fallbacks == 1);
        CHECK(stats.barrier_flushes == 1);
        CHECK(stats.queued == 2);
        CHECK(stats.flushed == 2);
        CHECK(stats.flushes == 2);
        CHECK(stats.faults == 0);
    }

    void test_identity_busy_flag_and_existing_queue_rejected() {
        const int world = 1;
        int component = 0;
        FakeMotionState state = motion(&component);
        const FakeTransform transform = make_transform(1u, 2u, 3u);

        {
            FakeQueue queue;
            begin_case(queue);
            unsigned char flag = 0;
            const Binding binding = make_binding(queue, &flag);
            {
                SyncScope scope(binding, &world, false);
                CHECK(!static_cast<bool>(scope));
                CHECK(!tryQueue(&world, &state, &transform));
            }
            CHECK(g_native_flush_calls == 0);
            CHECK(queue.size() == 0);
            const Stats stats = dst_motion_batch::stats();
            CHECK(stats.scope_calls == 1);
            CHECK(stats.scopes_active == 0);
            CHECK(stats.scopes_rejected == 1);
            CHECK(stats.queued == 0);
            CHECK(stats.flushes == 0);
        }

        {
            FakeQueue queue;
            begin_case(queue);
            fill_foreign_record(queue, 0x1234u);
            unsigned char flag = 0;
            const Binding binding = make_binding(queue, &flag);
            FakeRecord before{};
            std::memcpy(&before, queue.words.begin, sizeof(before));
            {
                SyncScope scope(binding, &world, true);
                CHECK(!static_cast<bool>(scope));
                CHECK(!tryQueue(&world, &state, &transform));
            }
            FakeRecord after{};
            std::memcpy(&after, queue.words.begin, sizeof(after));
            CHECK(queue.size() == 1);
            CHECK(std::memcmp(&before, &after, sizeof(before)) == 0);
            CHECK(g_native_flush_calls == 0);
            CHECK(g_events.empty());
            const Stats stats = dst_motion_batch::stats();
            CHECK(stats.scopes_rejected == 1);
            CHECK(stats.queued == 0);
            CHECK(stats.flushes == 0);
            CHECK(stats.faults == 0);
        }

        {
            FakeQueue queue;
            begin_case(queue);
            unsigned char flag = 1;
            const Binding binding = make_binding(queue, &flag);
            {
                SyncScope scope(binding, &world, true);
                CHECK(!static_cast<bool>(scope));
                CHECK(!tryQueue(&world, &state, &transform));
            }
            CHECK(flag == 1);
            CHECK(queue.size() == 0);
            CHECK(g_native_flush_calls == 0);
            CHECK(dst_motion_batch::stats().scopes_rejected == 1);
        }

        {
            FakeQueue queue;
            begin_case(queue);
            {
                SyncScope scope(nullptr, &world, true);
                CHECK(!static_cast<bool>(scope));
                CHECK(!tryQueue(&world, &state, &transform));
            }
            CHECK(queue.append_calls == 0);
            CHECK(g_native_flush_calls == 0);
            CHECK(dst_motion_batch::stats().scopes_rejected == 1);
        }
    }

    void test_abi_fingerprint_fail_closed() {
        constexpr std::size_t kCodeSpan = 0x6e7000;
        std::vector<unsigned char> memory(kCodeSpan + 0x1000, 0);
        const std::uintptr_t raw = reinterpret_cast<std::uintptr_t>(memory.data());
        const std::uintptr_t aligned = (raw + 0xfffu) & ~static_cast<std::uintptr_t>(0xfffu);
        unsigned char *const code_base = reinterpret_cast<unsigned char *>(aligned);

        struct Word {
            std::size_t offset;
            std::uint64_t value;
        };
        const Word words[] = {
                {dst_motion_batch::kFlushMotionStatesVa, 0xf9000bf5a9bd7bfdull},
                {dst_motion_batch::kFlushMotionStatesVa + 8, 0xa9024ff4910003fdull},
                {dst_motion_batch::kFlushMotionStatesVa + 16, 0xb201f3ead00043a8ull},
                {dst_motion_batch::kFlushMotionStatesVa + 24, 0xf295556a91286108ull},
                {dst_motion_batch::kAppendMotionStateVa, 0xf9000bf9a9bb7bfdull},
                {dst_motion_batch::kAppendMotionStateVa + 8, 0xa9025ff8910003fdull},
                {dst_motion_batch::kAppendMotionStateVa + 16, 0xa9044ff4a90357f6ull},
                {dst_motion_batch::kAppendMotionStateVa + 24, 0xb201f3e9a940a014ull},
                {dst_motion_batch::kMyMotionStateSetTransformVa, 0xa9027bfdd10143ffull},
                {dst_motion_batch::kMyMotionStateSetTransformVa + 8, 0xa90357f6910083fdull},
        };
        for (const Word &word: words) std::memcpy(code_base + word.offset, &word.value, sizeof(word.value));

        FakeQueue queue;
        begin_case(queue);
        unsigned char flag = 0;
        const Binding binding = make_binding(queue, &flag, code_base);
        const int world = 1;
        int component = 0;
        FakeMotionState state = motion(&component);
        const FakeTransform transform = make_transform(1u, 2u, 3u);

        {
            SyncScope scope(binding, &world, true);
            CHECK(static_cast<bool>(scope));
            CHECK(tryQueue(&world, &state, &transform));
        }
        CHECK(g_native_flush_calls == 1);
        CHECK(dst_motion_batch::stats().scopes_active == 1);

        const unsigned char saved = code_base[dst_motion_batch::kMyMotionStateSetTransformVa + 15];
        code_base[dst_motion_batch::kMyMotionStateSetTransformVa + 15] = static_cast<unsigned char>(saved ^ 1u);
        begin_case(queue);
        {
            SyncScope scope(binding, &world, true);
            CHECK(!static_cast<bool>(scope));
            CHECK(!tryQueue(&world, &state, &transform));
        }
        code_base[dst_motion_batch::kMyMotionStateSetTransformVa + 15] = saved;
        CHECK(queue.size() == 0);
        CHECK(queue.append_calls == 1);
        CHECK(g_native_flush_calls == 0);
        const Stats rejected = dst_motion_batch::stats();
        CHECK(rejected.scopes_rejected == 1);
        CHECK(rejected.scopes_active == 0);
        CHECK(rejected.faults == 0);
    }

    void test_external_queue_mutation_and_mid_scope_flag_flip() {
        const int world = 1;
        int components[3] = {};
        FakeMotionState first = motion(&components[0]);
        FakeMotionState second = motion(&components[1]);
        const FakeTransform transform = make_transform(1u, 2u, 3u);

        {
            FakeQueue queue;
            begin_case(queue);
            unsigned char flag = 0;
            const Binding binding = make_binding(queue, &flag);
            {
                SyncScope scope(binding, &world, true);
                CHECK(tryQueue(&world, &first, &transform));
                fill_foreign_record(queue, 0xabcdu);
                CHECK(queue.size() == 2);
                const std::size_t appends_before = queue.append_calls;
                CHECK(!tryQueue(&world, &second, &transform));
                CHECK(queue.size() == 2);
                CHECK(queue.append_calls == appends_before);
                CHECK(!tryQueue(&world, &second, &transform));
                CHECK(queue.size() == 2);
                CHECK(queue.append_calls == appends_before);
            }
            CHECK(queue.size() == 2);
            CHECK(g_native_flush_calls == 0);
            CHECK(g_events.empty());
            const Stats stats = dst_motion_batch::stats();
            CHECK(stats.queued == 0);
            CHECK(stats.flushed == 0);
            CHECK(stats.flushes == 0);
            CHECK(stats.faults == 1);
        }

        {
            FakeQueue queue;
            begin_case(queue);
            unsigned char flag = 0;
            const Binding binding = make_binding(queue, &flag);
            {
                SyncScope scope(binding, &world, true);
                CHECK(tryQueue(&world, &first, &transform));
                flag = 1;
                CHECK(!tryQueue(&world, &second, &transform));
                flag = 0;
                CHECK(!tryQueue(&world, &second, &transform));
                CHECK(queue.size() == 1);
                CHECK(queue.append_calls == 1);
            }
            CHECK(queue.size() == 1);
            CHECK(g_native_flush_calls == 0);
            CHECK(g_events.empty());
            const Stats stats = dst_motion_batch::stats();
            CHECK(stats.queued == 0);
            CHECK(stats.flushed == 0);
            CHECK(stats.flushes == 0);
            CHECK(stats.faults == 1);
        }
    }

    void test_multithread_lease_isolation() {
        FakeQueue queue;
        begin_case(queue);
        unsigned char flag = 0;
        const Binding binding = make_binding(queue, &flag);
        const int world = 1;
        int components[3] = {};
        FakeMotionState first = motion(&components[0]);
        FakeMotionState second = motion(&components[1]);
        const FakeTransform transform = make_transform(11u, 22u, 33u);

        std::mutex mutex;
        std::condition_variable cv;
        bool first_ready = false;
        bool release_first = false;
        bool first_active = false;
        bool first_queued = false;

        std::thread owner([&] {
            {
                SyncScope scope(binding, &world, true);
                first_active = static_cast<bool>(scope);
                if (first_active) first_queued = tryQueue(&world, &first, &transform);
                std::unique_lock<std::mutex> lock(mutex);
                first_ready = true;
                cv.notify_all();
                cv.wait(lock, [&] { return release_first; });
            }
        });

        {
            std::unique_lock<std::mutex> lock(mutex);
            cv.wait(lock, [&] { return first_ready; });
        }
        CHECK(first_active);
        CHECK(first_queued);
        CHECK(queue.size() == 1);

        bool second_active = true;
        bool second_queued = true;
        std::thread contender([&] {
            SyncScope scope(binding, &world, true);
            second_active = static_cast<bool>(scope);
            second_queued = tryQueue(&world, &second, &transform);
        });
        contender.join();
        CHECK(!second_active);
        CHECK(!second_queued);
        CHECK(queue.size() == 1);

        CHECK(!tryQueue(&world, &second, &transform));
        CHECK(queue.size() == 1);

        {
            std::lock_guard<std::mutex> lock(mutex);
            release_first = true;
            cv.notify_all();
        }
        owner.join();

        CHECK(queue.size() == 0);
        CHECK(g_native_flush_calls == 1);
        CHECK(g_events.size() == 1);
        if (g_events.size() == 1) CHECK(equal_event(g_events[0], 0, 0, 11u, 22u, 33u, &components[0]));
        const Stats stats = dst_motion_batch::stats();
        CHECK(stats.scope_calls == 2);
        CHECK(stats.scopes_active == 1);
        CHECK(stats.scopes_rejected == 1);
        CHECK(stats.queued == 1);
        CHECK(stats.flushed == 1);
        CHECK(stats.flushes == 1);
        CHECK(stats.faults == 0);
    }

    struct ReentrantContext {
        Binding binding;
        const void *world;
        const void *motion_state;
        const FakeTransform *transform;
        bool direct_result;
        bool nested_active;
        bool nested_result;
    };

    static ReentrantContext *g_reentrant = nullptr;

    void reentrant_sink(const FakeRecord &record) {
        observe_native(record);
        ReentrantContext *const context = g_reentrant;
        context->direct_result = tryQueue(context->world, context->motion_state, context->transform);
        {
            SyncScope nested(context->binding, context->world, true);
            context->nested_active = static_cast<bool>(nested);
            context->nested_result = tryQueue(context->world, context->motion_state, context->transform);
        }
    }

    void test_nested_scopes_and_reentrant_flush() {
        const int world = 1;
        int components[4] = {};
        FakeMotionState first = motion(&components[0]);
        FakeMotionState second = motion(&components[1]);
        FakeMotionState third = motion(&components[2]);
        FakeMotionState nested_state = motion(&components[3]);
        const FakeTransform transform = make_transform(1u, 2u, 3u);

        {
            FakeQueue queue;
            begin_case(queue);
            unsigned char flag = 0;
            const Binding binding = make_binding(queue, &flag);
            {
                SyncScope outer(binding, &world, true);
                CHECK(static_cast<bool>(outer));
                CHECK(tryQueue(&world, &first, &transform));

                {
                    SyncScope inner(binding, &world, true);
                    CHECK(!static_cast<bool>(inner));
                    CHECK(g_events.size() == 1);
                    CHECK(queue.size() == 0);
                    CHECK(!tryQueue(&world, &nested_state, &transform));

                    Event direct{};
                    direct.kind = 2;
                    direct.component = &components[3];
                    g_events.push_back(direct);
                }

                CHECK(static_cast<bool>(outer));
                CHECK(tryQueue(&world, &third, &transform));
                CHECK(queue.size() == 1);
            }
            CHECK(g_events.size() == 3);
            CHECK(g_native_flush_calls == 2);
            CHECK(g_events[0].component == &components[0]);
            CHECK(g_events[1].kind == 2);
            CHECK(g_events[2].component == &components[2]);
            const Stats stats = dst_motion_batch::stats();
            CHECK(stats.scopes_active == 1);
            CHECK(stats.scopes_rejected == 1);
            CHECK(stats.queued == 2);
            CHECK(stats.flushed == 2);
            CHECK(stats.flushes == 2);
            CHECK(stats.barrier_flushes == 1);
            CHECK(stats.faults == 0);
        }

        {
            FakeQueue queue;
            begin_case(queue);
            queue.reserve(8);
            unsigned char flag = 0;
            const Binding binding = make_binding(queue, &flag);
            ReentrantContext context{};
            context.binding = binding;
            context.world = &world;
            context.motion_state = &second;
            context.transform = &transform;
            context.direct_result = true;
            context.nested_active = true;
            context.nested_result = true;
            g_reentrant = &context;
            g_sink = &reentrant_sink;

            {
                SyncScope outer(binding, &world, true);
                CHECK(tryQueue(&world, &first, &transform));
            }
            g_reentrant = nullptr;
            g_sink = nullptr;

            CHECK(!context.direct_result);
            CHECK(!context.nested_active);
            CHECK(!context.nested_result);
            CHECK(g_events.size() == 1);
            CHECK(!g_reentrant_append);
            CHECK(queue.size() == 0);
            CHECK(g_native_flush_calls == 1);
            const Stats stats = dst_motion_batch::stats();
            CHECK(stats.queued == 1);
            CHECK(stats.flushed == 1);
            CHECK(stats.flushes == 1);
            CHECK(stats.faults == 0);
        }
    }

    void test_stats_reset_and_initialization() {
        FakeQueue queue;
        begin_case(queue);
        CHECK(queue.words.begin == nullptr);
        CHECK(queue.words.end == nullptr);
        CHECK(queue.words.capacity == nullptr);

        unsigned char flag = 0;
        const Binding binding = make_binding(queue, &flag);
        const int world = 1;
        int component = 0;
        FakeMotionState state = motion(&component);
        const FakeTransform transform = make_transform(0x11111111u, 0x22222222u, 0x33333333u);
        {
            SyncScope scope(binding, &world, true);
            CHECK(tryQueue(&world, &state, &transform));
        }
        CHECK(dst_motion_batch::stats().queued == 1);
        dst_motion_batch::reset_stats();
        const Stats zero = dst_motion_batch::stats();
        CHECK(zero.scope_calls == 0);
        CHECK(zero.scopes_active == 0);
        CHECK(zero.scopes_rejected == 0);
        CHECK(zero.queued == 0);
        CHECK(zero.flushed == 0);
        CHECK(zero.flushes == 0);
        CHECK(zero.barrier_flushes == 0);
        CHECK(zero.fallbacks == 0);
        CHECK(zero.fallback_non_target == 0);
        CHECK(zero.faults == 0);
        CHECK(zero.max_batch == 0);
        CHECK(flag == 0);
    }
}// namespace

int main() {
    test_batch_order_and_bitwise_copy();
    test_capacity_reuse_and_duplicates();
    test_large_batches();
    test_empty_scope_still_calls_native_flush();
    test_non_target_setter_barrier_preserves_order();
    test_world_null_and_null_component_paths();
    test_identity_busy_flag_and_existing_queue_rejected();
    test_abi_fingerprint_fail_closed();
    test_external_queue_mutation_and_mid_scope_flag_flip();
    test_multithread_lease_isolation();
    test_nested_scopes_and_reentrant_flush();
    test_stats_reset_and_initialization();

    if (g_failures != 0) {
        std::fprintf(stderr, "%d failures\n", g_failures);
        return 1;
    }
    std::puts("bullet_dst_batch host adversarial tests: PASS");
    return 0;
}
