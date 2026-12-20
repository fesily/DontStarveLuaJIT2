#include "world_adapter.hpp"
#include <btBulletDynamicsCommon.h>
#include <cstddef>

namespace dj {

    WorldAdapter::WorldAdapter(btDiscreteDynamicsWorld &world, const DJApi *api, uint32_t capacity, uint32_t threads)
        : world_(world), api_(api), input_(capacity <= 8192 ? capacity : 0) {
        if (!api || api->version != DJ_ABI_VERSION || api->size < offsetof(DJApi, supports_boats) ||
            !api->create || !api->destroy || !api->step || !api->release) return;
        const auto g = world.getGravity();
        const DJConfig config{capacity, threads, {g.x(), g.y(), g.z()}};
        backend_ = api->create(&config);
        if (backend_) state_ = State::Fresh;
    }

    WorldAdapter::~WorldAdapter() {
        if (backend_) api_->destroy(backend_);
    }

    bool WorldAdapter::beginShadow() {
        if (state_ != State::Fresh && state_ != State::Shadow) return false;
        state_ = State::Failed;
        if (!input_.prepare(world_, commands_)) return false;
        state_ = State::Pending;
        return true;
    }

    bool WorldAdapter::finishShadow(float dt, uint32_t substeps) {
        if (state_ != State::Pending) return false;
        return run(dt, substeps, false, nullptr, nullptr);
    }

    bool WorldAdapter::simulateFixture(float dt, uint32_t substeps, VisitContact visit, void *context) {
        if (state_ != State::Fresh && state_ != State::Fixture) return false;
        state_ = State::Failed;
        if (!input_.prepare(world_, commands_)) return false;
        return run(dt, substeps, true, visit, context);
    }

    bool WorldAdapter::run(float dt, uint32_t substeps, bool fixture, VisitContact visit, void *context) {
        state_ = State::Failed;
        DJOutput out{};
        if (api_->step(backend_, commands_.data(), uint32_t(commands_.size()), dt, substeps, &out) != DJ_OK)
            return false;
        struct Release {
            const DJApi *api;
            void *world;
            ~Release() { api->release(world); }
        } release{api_, backend_};
        auto resolve = [](void *ctx, DJHandle h) { return static_cast<InputSync *>(ctx)->resolve(h); };
        if (out.motion_count != uint32_t(world_.getNumCollisionObjects())) return false;
        if (fixture && !applyOutput(world_, out, resolve, &input_)) return false;
        // In shadow mode record Bullet's completed state, never Jolt's prediction.
        if (!input_.commit(world_)) return false;
        if (fixture && visit) {
            const auto result = consumeContacts(out, resolve, &input_, visit, context);
            if (result.failed_index != UINT32_MAX || result.skipped) return false;
        }
        batch_ = {uint32_t(commands_.size()), out.motion_count, out.contact_count};
        state_ = fixture ? State::Fixture : State::Shadow;
        return true;
    }
}// namespace dj
