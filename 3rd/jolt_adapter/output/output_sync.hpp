#pragma once

#include "backend_api.h"

class btDiscreteDynamicsWorld;
class btRigidBody;

namespace dj {

    // Pure lookup in the current world. Check both slot and generation; stale => nullptr.
    using Resolve = btRigidBody *(*)(void *, DJHandle);

    // Exactly one motion per world object (static or dynamic rigid bodies only).
    // False means validation failed before any writes. Keep the world, mapping and
    // borrowed output stable throughout, including during MotionState notifications.
    bool applyOutput(btDiscreteDynamicsWorld &world, const DJOutput &output, Resolve resolve, void *context);

    enum class ContactStatus { ready,
                               stale,
                               invalid };
    ContactStatus resolveContact(const DJContact &contact, Resolve resolve, void *context,
                                 btRigidBody *&a, btRigidBody *&b);

    using VisitContact = bool (*)(void *, const DJContact &, btRigidBody *, btRigidBody *);
    struct ContactResult {
        uint32_t delivered = 0;
        uint32_t skipped = 0;
        uint32_t failed_index = UINT32_MAX;// invalid event or visitor returned false
    };

    // Call once after commit, before release, without locks or recursive stepping.
    // Invalidate handles before deleting bodies; pointers are borrowed only until
    // deletion. On world destruction request return false, then release the batch
    // and destroy the world after dispatch unwinds. Do not replay failed batches.
    ContactResult consumeContacts(const DJOutput &output, Resolve resolve, void *context,
                                  VisitContact visit, void *visitor_context);

}// namespace dj
