#pragma once

#include "backend_api.h"
#include <unordered_map>
#include <unordered_set>
#include <vector>

class btDiscreteDynamicsWorld;
class btRigidBody;

namespace dj {
    // Single caller, one world. prepare -> shadow step + Bullet step -> commit.
    // Borrowed pointers are valid only while the scanned registrations remain live.
    class InputSync {
    public:
        explicit InputSync(uint32_t capacity);
        bool prepare(btDiscreteDynamicsWorld &world, std::vector<DJCommand> &commands);
        bool commit(btDiscreteDynamicsWorld &world);
        btRigidBody *resolve(DJHandle handle) const;

    private:
        struct Entry {
            btRigidBody *body = nullptr;
            int uid = 0;
            int worldIndex = 0;
            DJBody state{};
        };

        bool scan(btDiscreteDynamicsWorld &world, bool committing);

        btDiscreteDynamicsWorld *world_ = nullptr;
        DJVec3 gravity_{};
        bool pending_ = false;
        bool valid_ = false;
        std::vector<Entry> slots_, scanned_;
        std::vector<uint32_t> free_;
        std::vector<uint8_t> seen_;
        std::unordered_map<btRigidBody *, uint32_t> index_;
        std::unordered_set<btRigidBody *> additions_;
    };
}// namespace dj
