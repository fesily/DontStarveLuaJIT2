#pragma once

#include "input_sync.hpp"
#include "output_sync.hpp"

namespace dj {

    struct Batch {
        uint32_t commands = 0, motions = 0, contacts = 0;
    };

    // One instance per world. The caller owns the Bullet step and supplies its
    // actual substep count, not the possibly unclamped stepSimulation return value.
    class WorldAdapter {
    public:
        WorldAdapter(btDiscreteDynamicsWorld &world, const DJApi *api, uint32_t capacity, uint32_t threads);
        ~WorldAdapter();
        WorldAdapter(const WorldAdapter &) = delete;
        WorldAdapter &operator=(const WorldAdapter &) = delete;

        bool beginShadow();
        bool finishShadow(float dt, uint32_t substeps);
        // For isolated fixtures only. No game callbacks, interpolation or fallback.
        bool simulateFixture(float dt, uint32_t substeps, VisitContact visit, void *context);
        Batch lastBatch() const { return batch_; }

    private:
        enum class State { Fresh,
                           Shadow,
                           Pending,
                           Fixture,
                           Failed };
        bool run(float dt, uint32_t substeps, bool fixture, VisitContact visit, void *context);
        btDiscreteDynamicsWorld &world_;
        const DJApi *api_;
        void *backend_ = nullptr;
        State state_ = State::Failed;
        InputSync input_;
        std::vector<DJCommand> commands_;
        Batch batch_;
    };

}// namespace dj
