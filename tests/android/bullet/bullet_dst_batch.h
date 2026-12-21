#pragma once

#ifdef BT_FIXTURE_DST_BATCH
#include "DstSdk.hpp"
#endif

#pragma GCC visibility push(hidden)

// DST Android 2.3.1 motion-only batch experiment. No worker is created and
// gUseThreadedPhysics is never written. verified_target must mean both:
//   (1) world is the selected simulation world, and
//   (2) this is its designated synchronizeMotionStates thread.
// Only exact MyMotionState setters are queued. Contacts are excluded because
// native FlushContacts calls the 2-argument OnPhysicsCollision2, not the
// serial 12-argument OnPhysicsCollision. SetPosition also invokes
// UpdateTransform and OnEntityMoved; batching preserves their relative order
// but moves those side effects to the end of synchronizeMotionStates, so A/B
// validation must confirm that no such callback changes pending transforms.
namespace dst_motion_batch {
    using uptr = __UINTPTR_TYPE__;
    using usize = __SIZE_TYPE__;
    using u64 = unsigned long long;

    static_assert(sizeof(void *) == 8, "DST Android 2.3.1 is LP64");
    static_assert(sizeof(uptr) == 8, "DST Android 2.3.1 is LP64");
    static_assert(sizeof(usize) == 8, "DST Android 2.3.1 is LP64");
    static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "DST Android 2.3.1 is little-endian");

    using AppendMotionStateFn = void (*)(void *, usize);
    using FlushMotionStatesFn = void (*)();

    struct Binding {
        const volatile unsigned char *threaded_physics;
        void *motion_states;
        AppendMotionStateFn append_motion_state;
        FlushMotionStatesFn flush_motion_states;
        const void *my_motion_state_vtable;
        const void *my_motion_state_set_transform;
        usize component_offset;
        usize transform_origin_offset;
    };

    // Mutable totals for diagnostics and the Android metric receipt. They start
    // zero-initialized and are read coherently with stats().
    struct Stats {
        u64 scope_calls;
        u64 scopes_active;
        u64 scopes_rejected;
        u64 queued;
        u64 flushed;
        u64 flushes;
        u64 barrier_flushes;
        u64 fallbacks;
        u64 fallback_non_target;
        u64 faults;
        u64 max_batch;
    };

    inline uptr g_owner = 0;

    class SyncScope;
    inline thread_local SyncScope *g_scope = nullptr;

    inline Stats g_counters{};

    namespace detail {
        struct QueueHeader {
            void *begin;
            void *end;
            void *capacity;
        };

        struct PendingState {
            unsigned char origin[12];
            unsigned char reserved[4];
            void *component;
        };

        static_assert(sizeof(QueueHeader) == 3 * sizeof(void *), "libc++ vector header layout");
        static_assert(sizeof(PendingState) == 24, "TPendingState is 24 bytes");

        inline u64 counter_load(const u64 *counter) noexcept { return __atomic_load_n(counter, __ATOMIC_RELAXED); }

        inline void counter_add(u64 *counter, u64 delta = 1) noexcept {
            if (delta != 0) (void) __atomic_fetch_add(counter, delta, __ATOMIC_RELAXED);
        }

        inline void counter_store(u64 *counter, u64 value) noexcept {
            __atomic_store_n(counter, value, __ATOMIC_RELAXED);
        }

        inline bool binding_is_supported(const Binding &binding) noexcept {
            if (binding.threaded_physics == nullptr || binding.motion_states == nullptr ||
                binding.append_motion_state == nullptr || binding.flush_motion_states == nullptr ||
                binding.my_motion_state_vtable == nullptr ||
                binding.my_motion_state_set_transform == nullptr)
                return false;
            return true;
        }

        inline bool threaded_physics_is_clear(const Binding &binding) noexcept { return *binding.threaded_physics == 0; }

        inline QueueHeader read_queue(void *vector) noexcept {
            QueueHeader header{};
            __builtin_memcpy(&header, vector, sizeof(header));
            return header;
        }

        inline void *read_queue_end(void *vector) noexcept {
            void *end = nullptr;
            __builtin_memcpy(&end, static_cast<unsigned char *>(vector) + sizeof(void *), sizeof(end));
            return end;
        }

        inline bool queue_count(const QueueHeader &header, usize *count) noexcept {
            const uptr begin = reinterpret_cast<uptr>(header.begin);
            const uptr end = reinterpret_cast<uptr>(header.end);
            const uptr capacity = reinterpret_cast<uptr>(header.capacity);
            if (begin == 0) {
                if (end != 0 || capacity != 0) return false;
                *count = 0;
                return true;
            }
            if (end < begin || capacity < end) return false;
            const uptr bytes = end - begin;
            if ((bytes % sizeof(PendingState)) != 0 || ((capacity - begin) % sizeof(PendingState)) != 0) return false;
            *count = static_cast<usize>(bytes / sizeof(PendingState));
            return true;
        }

        inline const void *read_vptr(const void *object) noexcept {
            const void *vptr = nullptr;
            __builtin_memcpy(&vptr, object, sizeof(vptr));
            return vptr;
        }

        inline void *read_component(const void *motion_state, usize component_offset) noexcept {
            void *component = nullptr;
            __builtin_memcpy(&component, static_cast<const unsigned char *>(motion_state) + component_offset,
                             sizeof(component));
            return component;
        }

        inline void record_pending(PendingState *record, const void *transform, void *component,
                                   usize transform_origin_offset) noexcept {
            __builtin_memcpy(record->origin,
                             static_cast<const unsigned char *>(transform) + transform_origin_offset,
                             sizeof(record->origin));
            record->component = component;
        }
    }// namespace detail

#ifdef BT_FIXTURE_DST_BATCH
    inline Binding sdk_binding() noexcept {
        Binding binding{};
        binding.threaded_physics =
            reinterpret_cast<const volatile unsigned char *>(&dst::gUseThreadedPhysics);
        binding.motion_states = const_cast<void *>(reinterpret_cast<const void *>(&dst::gMotionStates));
        binding.append_motion_state =
            reinterpret_cast<AppendMotionStateFn>(&dst::gAppendMotionStateFunction);
        binding.flush_motion_states =
            reinterpret_cast<FlushMotionStatesFn>(&dst::gFlushMotionStatesFunction);
        binding.my_motion_state_vtable =
            reinterpret_cast<const void *>(&dst::gMyMotionStateVtableAddress);
        binding.my_motion_state_set_transform =
            reinterpret_cast<const void *>(&dst::gMyMotionStateSetTransformFunction);
        binding.component_offset = __builtin_offsetof(dst::MyMotionState, mTrans);
        binding.transform_origin_offset = __builtin_offsetof(dst::btTransform, m_origin);
        return binding;
    }
#endif

    inline Stats stats() noexcept {
        Stats snapshot{};
        snapshot.scope_calls = detail::counter_load(&g_counters.scope_calls);
        snapshot.scopes_active = detail::counter_load(&g_counters.scopes_active);
        snapshot.scopes_rejected = detail::counter_load(&g_counters.scopes_rejected);
        snapshot.queued = detail::counter_load(&g_counters.queued);
        snapshot.flushed = detail::counter_load(&g_counters.flushed);
        snapshot.flushes = detail::counter_load(&g_counters.flushes);
        snapshot.barrier_flushes = detail::counter_load(&g_counters.barrier_flushes);
        snapshot.fallbacks = detail::counter_load(&g_counters.fallbacks);
        snapshot.fallback_non_target = detail::counter_load(&g_counters.fallback_non_target);
        snapshot.faults = detail::counter_load(&g_counters.faults);
        snapshot.max_batch = detail::counter_load(&g_counters.max_batch);
        return snapshot;
    }

    // Reset only while no batch is active. This clears counters, never queue state.
    inline void reset_stats() noexcept {
        detail::counter_store(&g_counters.scope_calls, 0);
        detail::counter_store(&g_counters.scopes_active, 0);
        detail::counter_store(&g_counters.scopes_rejected, 0);
        detail::counter_store(&g_counters.queued, 0);
        detail::counter_store(&g_counters.flushed, 0);
        detail::counter_store(&g_counters.flushes, 0);
        detail::counter_store(&g_counters.barrier_flushes, 0);
        detail::counter_store(&g_counters.fallbacks, 0);
        detail::counter_store(&g_counters.fallback_non_target, 0);
        detail::counter_store(&g_counters.faults, 0);
        detail::counter_store(&g_counters.max_batch, 0);
    }

    class SyncScope {
    public:
#ifdef BT_FIXTURE_DST_BATCH
        explicit SyncScope(const void *world, bool verified_target) noexcept
            : SyncScope(sdk_binding(), world, verified_target) {}
#endif

        SyncScope(const Binding &binding, const void *world, bool verified_target) noexcept
            : binding_(binding),
              world_(world),
              previous_(g_scope) {
            detail::counter_add(&g_counters.scope_calls);
            if (previous_ != nullptr && previous_->active_ && !previous_->flushing_ && previous_->pending_ != 0)
                previous_->flush_native(false);
            g_scope = this;

            if (!verified_target || !detail::binding_is_supported(binding_)) {
                detail::counter_add(&g_counters.scopes_rejected);
                return;
            }

            uptr expected = 0;
            const uptr token = reinterpret_cast<uptr>(this);
            if (!__atomic_compare_exchange_n(&g_owner, &expected, token, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                detail::counter_add(&g_counters.scopes_rejected);
                return;
            }

            if (!detail::threaded_physics_is_clear(binding_)) {
                __atomic_store_n(&g_owner, static_cast<uptr>(0), __ATOMIC_RELEASE);
                detail::counter_add(&g_counters.scopes_rejected);
                return;
            }

            const detail::QueueHeader header = detail::read_queue(binding_.motion_states);
            usize count = 0;
            if (!detail::queue_count(header, &count) || count != 0) {
                __atomic_store_n(&g_owner, static_cast<uptr>(0), __ATOMIC_RELEASE);
                detail::counter_add(&g_counters.scopes_rejected);
                return;
            }

            active_ = true;
            expected_end_ = header.end;
            detail::counter_add(&g_counters.scopes_active);
        }

        ~SyncScope() noexcept {
            if (active_) {
                if (!poisoned_) flush_native(true);
                active_ = false;
                __atomic_store_n(&g_owner, static_cast<uptr>(0), __ATOMIC_RELEASE);
            }
            if (g_scope == this) g_scope = previous_;
        }

        SyncScope(const SyncScope &) = delete;
        SyncScope &operator=(const SyncScope &) = delete;
        SyncScope(SyncScope &&) = delete;
        SyncScope &operator=(SyncScope &&) = delete;

        explicit operator bool() const noexcept { return active_; }
        const void *world() const noexcept { return world_; }

    private:
        friend bool tryQueue(const void *, const void *, const void *) noexcept;
        friend void flush() noexcept;

        void flush_native(bool boundary) noexcept {
            if (!active_ || flushing_ || poisoned_) return;
            if (!detail::threaded_physics_is_clear(binding_)) {
                detail::counter_add(&g_counters.faults);
                poisoned_ = true;
                return;
            }

            const detail::QueueHeader before = detail::read_queue(binding_.motion_states);
            usize pending = 0;
            if (!detail::queue_count(before, &pending) || pending != pending_ || before.end != expected_end_) {
                detail::counter_add(&g_counters.faults);
                poisoned_ = true;
                return;
            }

            const usize draining = pending_;
            if (draining != 0) {
                detail::counter_add(&g_counters.queued, draining);
                if (draining > detail::counter_load(&g_counters.max_batch))
                    detail::counter_store(&g_counters.max_batch, draining);
            }
            flushing_ = true;
            detail::counter_add(&g_counters.flushes);
            if (!boundary) detail::counter_add(&g_counters.barrier_flushes);
            binding_.flush_motion_states();
            flushing_ = false;

            const detail::QueueHeader after = detail::read_queue(binding_.motion_states);
            usize remaining = 0;
            if (!detail::queue_count(after, &remaining) || remaining != 0) {
                detail::counter_add(&g_counters.faults);
                poisoned_ = true;
                return;
            }

            pending_ = 0;
            expected_end_ = after.end;
            detail::counter_add(&g_counters.flushed, draining);
        }

        Binding binding_{};
        const void *world_ = nullptr;
        SyncScope *previous_ = nullptr;
        void *expected_end_ = nullptr;
        usize pending_ = 0;
        bool active_ = false;
        bool flushing_ = false;
        bool poisoned_ = false;
    };

    inline bool tryQueue(const void *world, const void *motion_state, const void *transform) noexcept {
        SyncScope *scope = g_scope;
        if (scope == nullptr || !scope->active_ || scope->flushing_ || scope->poisoned_) {
            detail::counter_add(&g_counters.fallbacks);
            return false;
        }

        const Binding &binding = scope->binding_;
        if (!detail::threaded_physics_is_clear(binding)) {
            detail::counter_add(&g_counters.faults);
            detail::counter_add(&g_counters.fallbacks);
            scope->poisoned_ = true;
            return false;
        }

        if (world != scope->world_) {
            detail::counter_add(&g_counters.fallbacks);
            if (scope->pending_ != 0) scope->flush_native(false);
            return false;
        }

        if (motion_state == nullptr) {
            detail::counter_add(&g_counters.fallbacks);
            return false;
        }

        if (detail::read_vptr(motion_state) != binding.my_motion_state_vtable) {
            detail::counter_add(&g_counters.fallback_non_target);
            detail::counter_add(&g_counters.fallbacks);
            if (scope->pending_ != 0) scope->flush_native(false);
            return false;
        }

        if (transform == nullptr) {
            detail::counter_add(&g_counters.faults);
            detail::counter_add(&g_counters.fallbacks);
            return false;
        }

        void *component = detail::read_component(motion_state, binding.component_offset);
        // The exact MyMotionState setter is a no-op without a component and does
        // not inspect gUseThreadedPhysics in that case.
        if (component == nullptr) return true;

        detail::PendingState record{};
        detail::record_pending(&record, transform, component, binding.transform_origin_offset);

        // One-word guard against foreign appends or reallocation before touching
        // the native vector. It does not replace the post-append size check.
        if (detail::read_queue_end(binding.motion_states) != scope->expected_end_) {
            detail::counter_add(&g_counters.faults);
            detail::counter_add(&g_counters.fallbacks);
            scope->poisoned_ = true;
            return false;
        }

        binding.append_motion_state(binding.motion_states, 1);

        const detail::QueueHeader after = detail::read_queue(binding.motion_states);
        usize next = 0;
        if (!detail::queue_count(after, &next) || next != scope->pending_ + 1) {
            detail::counter_add(&g_counters.faults);
            detail::counter_add(&g_counters.fallbacks);
            scope->poisoned_ = true;
            return false;
        }

        unsigned char *tail = static_cast<unsigned char *>(after.end) - sizeof(detail::PendingState);
        __builtin_memcpy(tail, &record, sizeof(record));
        scope->pending_ = next;
        scope->expected_end_ = after.end;
        return true;
    }

    inline void flush() noexcept {
        SyncScope *scope = g_scope;
        if (scope != nullptr && scope->active_ && !scope->flushing_ && !scope->poisoned_) scope->flush_native(false);
    }

}// namespace dst_motion_batch

#pragma GCC visibility pop
