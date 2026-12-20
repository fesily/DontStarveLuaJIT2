#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <random>
#include <span>
#include <string>
#include <vector>

#include "contact_merge.hpp"
#include "driver.hpp"
#include "jolt_backend.hpp"
#include "scenario.hpp"
#include "types.hpp"

namespace jolt_proto {
namespace {

    struct TestRunner {
        int failures = 0;
        int checks = 0;

        void check(bool condition, const std::string &name, const std::string &detail = "") {
            ++checks;
            if (condition) {
                std::printf("PASS %s\n", name.c_str());
            } else {
                ++failures;
                std::printf("FAIL %s%s%s\n", name.c_str(), detail.empty() ? "" : ": ", detail.c_str());
            }
        }
    };

    BackendConfig testConfig(uint32_t maxEntities = 128, uint32_t threads = 1, bool parallel = false) {
        BackendConfig config;
        config.max_entities = maxEntities;
        config.max_body_pairs = 8192;
        config.max_contact_constraints = 8192;
        config.thread_budget = threads;
        config.parallel_extract = parallel;
        config.extract_chunk_slots = 16;
        config.temp_allocator_bytes = 64u * 1024u * 1024u;
        config.gravity = {0.0f, 0.0f, 0.0f};
        config.time_before_sleep = 0.1f;
        return config;
    }

    BodyDesc makeFloor(float halfX = 10.0f, float halfZ = 10.0f) {
        BodyDesc desc;
        desc.shape.kind = ShapeKind::Box;
        desc.shape.halfExtent = {halfX, 0.5f, halfZ};
        desc.motion = MotionType::Static;
        desc.transform.position = {0.0f, -0.5f, 0.0f};
        desc.friction = 0.5f;
        desc.allowSleeping = false;
        return desc;
    }

    BodyDesc makeBox(float x, float y, float z) {
        BodyDesc desc;
        desc.shape.kind = ShapeKind::Box;
        desc.shape.halfExtent = {0.5f, 0.5f, 0.5f};
        desc.motion = MotionType::Dynamic;
        desc.transform.position = {x, y, z};
        desc.friction = 0.5f;
        desc.allowSleeping = false;
        return desc;
    }

    BodyDesc makeSphere(float x, float y, float z, float radius = 0.5f) {
        BodyDesc desc;
        desc.shape.kind = ShapeKind::Sphere;
        desc.shape.radius = radius;
        desc.motion = MotionType::Dynamic;
        desc.transform.position = {x, y, z};
        desc.friction = 0.0f;
        desc.allowSleeping = false;
        return desc;
    }

    void testScheduleAndZeroStep(TestRunner &runner) {
        const float dt = 1.0f / 60.0f;
        {
            WorldDriver driver(testConfig(16), 16);
            BodyDesc desc = makeSphere(0.0f, 0.0f, 0.0f);
            desc.linearVelocity = {1.0f, 0.0f, 0.0f};
            desc.linearDamping = 0.0f;
            const EntityHandle handle = driver.create(desc);
            FrameReport zero = driver.step(0.0f, 4, dt);
            runner.check(zero.status == StepStatus::Ok && zero.requested_substeps == 0 && zero.actual_substeps == 0 &&
                         zero.stats.substeps == 0,
                         "schedule: zero time requests zero substeps");
            runner.check(zero.consumer.motions_committed == 1 && driver.isAlive(handle),
                         "schedule: zero substeps still applies input and extracts transforms");
        }
        {
            WorldDriver driver(testConfig(16), 16);
            BodyDesc desc = makeSphere(0.0f, 0.0f, 0.0f);
            desc.linearVelocity = {1.0f, 0.0f, 0.0f};
            desc.linearDamping = 0.0f;
            const EntityHandle handle = driver.create(desc);
            FrameReport clipped = driver.step(3.0f * dt, 2, dt);
            runner.check(clipped.status == StepStatus::Ok && clipped.requested_substeps == 3 &&
                         clipped.actual_substeps == 2 && clipped.stats.substeps == 2,
                         "schedule: three substeps clipped to two keep original return count");
            const EntityState *state = driver.entity(handle);
            runner.check(state && std::fabs(state->transform.position.x - 2.0f * dt) < 1.0e-5f,
                         "schedule: clipped step advances exactly two substeps");
            FrameReport next = driver.step(0.0f, 4, dt);
            runner.check(next.requested_substeps == 0 && next.actual_substeps == 0,
                         "schedule: clipped step leaves zero accumulated time");
        }
    }

    void testZeroSubstepTeleport(TestRunner &runner) {
        const float dt = 1.0f / 60.0f;
        BackendConfig config = testConfig(16);
        config.gravity = {0.0f, -9.81f, 0.0f};
        WorldDriver driver(config, 16);
        driver.create(makeFloor());
        BodyDesc sphere = makeSphere(0.0f, 0.52f, 0.0f);
        sphere.linearDamping = 0.0f;
        const EntityHandle body = driver.create(sphere);
        driver.step(0.0f, 1, dt);

        bool sawContact = false;
        for (int i = 0; i < 20 && !sawContact; ++i) {
            FrameReport report = driver.step(dt, 4, dt);
            sawContact = report.status == StepStatus::Ok && report.stats.contacts > 0;
        }
        runner.check(sawContact, "teleport: contact scene reports contacts before teleport");

        const Transform target{{10.0f, 5.0f, 0.0f}, {}};
        runner.check(driver.teleport(body, target), "teleport: command accepted");
        FrameReport zero = driver.step(0.0f, 4, dt);
        const EntityState *state = driver.entity(body);
        runner.check(zero.status == StepStatus::Ok && zero.stats.substeps == 0 &&
                     zero.stats.contacts == 0 && zero.consumer.contacts_processed == 0,
                     "teleport: zero-substep update emits no stale collisions");
        runner.check(zero.consumer.motions_committed == 2 && state &&
                     std::fabs(state->transform.position.x - 10.0f) < 1.0e-5f &&
                     std::fabs(state->transform.position.y - 5.0f) < 1.0e-5f,
                     "teleport: explicit teleport is visible immediately in motions");
        FrameReport again = driver.step(0.0f, 4, dt);
        runner.check(again.stats.contacts == 0, "teleport: next zero-substep update does not replay contacts");
    }

    void testListenerWindow(TestRunner &runner) {
        auto config = testConfig(16, 4);
        config.gravity.y = -40;
        JoltBackend backend(config);
        BodyCommand batch[2]{};
        batch[0].handle = {0, 1};
        batch[0].body = makeFloor();
        batch[1].handle = {1, 1};
        batch[1].body = makeSphere(0, .5f, 0);
        StepInput input{batch, 1.f / 60, 1};
        for (auto mode : {ContactMode::Normal, ContactMode::Disabled, ContactMode::CountOnly,
                          ContactMode::Normal}) {
            input.contactMode = mode;
            StepOutput output;
            StepStats stats;
            StepTiming timing;
            std::string error;
            const auto result = backend.step(input, output, timing, stats, error);
            uint32_t points = 0;
            for (auto n : stats.points_by_thread) points += n;
            runner.check(result == StepStatus::Ok && stats.update_budget == 4 &&
                         points == stats.physical_points && (points > 0) == (mode != ContactMode::Disabled) &&
                         output.contacts.size() == (mode == ContactMode::Normal ? points : 0) &&
                         output.motions.size() == 2 && output.motions[1].worldTransform.position.y > .45f,
                         "listener window: contact mode " + std::to_string(int(mode)), error);
            backend.releaseOutput();
            input.commands = {};
        }
    }

    void testMultiSubstepContactThenSeparation(TestRunner &runner) {
        const float dt = 1.0f / 60.0f;
        BackendConfig config = testConfig(16);
        WorldDriver driver(config, 16);
        BodyDesc floor = makeFloor();
        floor.restitution = 1.0f;
        driver.create(floor);
        BodyDesc sphere = makeSphere(0.0f, 0.6f, 0.0f);
        sphere.linearVelocity = {0.0f, -12.0f, 0.0f};
        sphere.restitution = 1.0f;
        sphere.linearDamping = 0.0f;
        const EntityHandle body = driver.create(sphere);
        driver.step(0.0f, 1, dt);

        FrameReport report = driver.step(3.0f * dt, 4, dt);
        const EntityState *state = driver.entity(body);
        float minContactY = 1.0e9f;
        // We only have public output through the consumer; capture the contact points by callback.
        driver.setContactCallback([&](const CollisionEvent &event, WorldDriver &) {
            minContactY = std::min(minContactY, event.point.y);
            return true;
        });
        // Re-run a fresh identical scene with the callback so we can inspect the contact point.
        WorldDriver observer(config, 16);
        observer.create(floor);
        const EntityHandle observerBody = observer.create(sphere);
        observer.step(0.0f, 1, dt);
        std::vector<CollisionEvent> observed;
        observer.setContactCallback([&](const CollisionEvent &event, WorldDriver &) {
            observed.push_back(event);
            return true;
        });
        FrameReport observedReport = observer.step(3.0f * dt, 4, dt);
        const EntityState *observedState = observer.entity(observerBody);
        bool separated = false;
        if (observedState && !observed.empty()) {
            const CollisionEvent &event = observed.front();
            separated = observedState->transform.position.y > event.point.y + 0.3f;
        }
        runner.check(report.status == StepStatus::Ok && report.stats.substeps == 3,
                     "multi-substep: three substeps execute");
        runner.check(report.stats.contacts > 0 && observedReport.stats.contacts == report.stats.contacts,
                     "multi-substep: early-substep contact is retained");
        runner.check(observedState && separated && state &&
                     std::fabs(observedState->transform.position.y - state->transform.position.y) < 1.0e-6f,
                     "multi-substep: reported transform is the final separated position");
    }

    void testJustSlept(TestRunner &runner) {
        const float dt = 1.0f / 60.0f;
        BackendConfig config = testConfig(16);
        config.gravity = {0.0f, -9.81f, 0.0f};
        config.time_before_sleep = 0.1f;
        config.point_velocity_sleep_threshold = 0.08f;
        WorldDriver driver(config, 16);
        driver.create(makeFloor());
        BodyDesc box = makeBox(0.0f, 0.5f, 0.0f);
        box.allowSleeping = true;
        box.linearDamping = 0.2f;
        box.angularDamping = 0.2f;
        const EntityHandle body = driver.create(box);
        driver.step(0.0f, 1, dt);

        bool slept = false;
        FrameReport sleepReport;
        for (int i = 0; i < 300; ++i) {
            FrameReport report = driver.step(dt, 4, dt);
            if (report.status != StepStatus::Ok) break;
            if (report.stats.active_bodies == 0) {
                slept = true;
                sleepReport = report;
                break;
            }
        }
        runner.check(slept, "just-slept: body reaches sleep state");
        runner.check(slept && sleepReport.consumer.motions_committed == 2,
                     "just-slept: full extraction still includes the newly sleeping body");
        const EntityState *state = driver.entity(body);
        const Transform frozen = state ? state->transform : Transform{};
        bool present = true;
        bool contactsEmpty = true;
        bool sameTransform = true;
        for (int i = 0; i < 5; ++i) {
            FrameReport report = driver.step(dt, 4, dt);
            present = present && report.status == StepStatus::Ok && report.consumer.motions_committed == 2;
            contactsEmpty = contactsEmpty && report.stats.contacts == 0;
            const EntityState *current = driver.entity(body);
            sameTransform = sameTransform && current && current->transform == frozen;
        }
        runner.check(present && sameTransform, "just-slept: sleeping body stays in every motion batch");
        runner.check(contactsEmpty, "just-slept: no contacts are synthesized while asleep");
    }

    void testSerialParallelAndContactOrder(TestRunner &runner) {
        const float dt = 1.0f / 60.0f;
        auto makeScene = [&](WorldDriver &driver) {
            driver.create(makeFloor(20.0f, 20.0f));
            for (int i = 0; i < 32; ++i) {
                const float x = float(i % 8) * 1.5f - 5.0f;
                const float z = float(i / 8) * 1.5f - 3.0f;
                const float y = 0.5f + float(i % 3) * 0.05f;
                driver.create(makeBox(x, y, z));
            }
        };

        BackendConfig serialConfig = testConfig(64, 4, false);
        serialConfig.gravity = {0.0f, -9.81f, 0.0f};
        BackendConfig parallelConfig = serialConfig;
        parallelConfig.parallel_extract = true;
        WorldDriver serial(serialConfig, 64);
        WorldDriver parallel(parallelConfig, 64);
        makeScene(serial);
        makeScene(parallel);
        serial.step(0.0f, 1, dt);
        parallel.step(0.0f, 1, dt);

        FrameReport serialReport = serial.step(dt, 4, dt);
        FrameReport parallelReport = parallel.step(dt, 4, dt);
        runner.check(serialReport.status == StepStatus::Ok && parallelReport.status == StepStatus::Ok,
                     "extract: serial and parallel steps complete");
        runner.check(serialReport.stats.motions == parallelReport.stats.motions &&
                     serialReport.stats.contacts == parallelReport.stats.contacts &&
                     serialReport.motion_hash == parallelReport.motion_hash &&
                     serialReport.contact_hash == parallelReport.contact_hash,
                     "extract: same snapshot transforms and events for serial vs parallel");
        runner.check(parallelReport.stats.tasks > 1, "extract: parallel extraction schedules chunks");
        runner.check(parallelReport.stats.pending_tasks == 0,
                     "extract: no pending task at return");
        runner.check(serialReport.consumer.caller_thread_only && parallelReport.consumer.caller_thread_only,
                     "extract: all game-side writes stay on the caller thread");

        // Shuffled raw contact chunks must yield the same merged output.
        std::vector<RawContact> raw;
        std::mt19937_64 rng(7);
        for (int i = 0; i < 60; ++i) {
            RawContact contact;
            contact.substep = uint32_t(i % 3);
            const uint32_t s1 = uint32_t(rng() % 8) + 1;
            const uint32_t s2 = uint32_t(rng() % 8) + 1;
            if (s1 == s2) continue;
            contact.a = {s1, 1};
            contact.b = {s2, 1};
            contact.point = {float(int(rng() % 7) - 3) * 0.25f,
                             float(int(rng() % 5) - 2) * 0.5f,
                             float(int(rng() % 3) - 1) * 0.5f};
            contact.normal = {0.0f, 1.0f, 0.0f};
            raw.push_back(contact);
        }
        std::vector<RawContact> reference = raw;
        std::vector<RawContact> shuffled = raw;
        std::shuffle(shuffled.begin(), shuffled.end(), rng);
        std::vector<CollisionEvent> referenceOut;
        std::vector<CollisionEvent> shuffledOut;
        uint32_t growths = 0;
        std::string error;
        const StepStatus refStatus = mergeRawContacts(reference, referenceOut, 0, growths, error);
        const StepStatus shuffledStatus = mergeRawContacts(shuffled, shuffledOut, 0, growths, error);
        runner.check(refStatus == StepStatus::Ok && shuffledStatus == StepStatus::Ok &&
                     referenceOut == shuffledOut &&
                     hashCollisionEvents(referenceOut) == hashCollisionEvents(shuffledOut),
                     "extract: shuffled raw contact order merges identically");

        RawContact swapped{0, {7, 1}, {3, 1}, {1.0f, 2.0f, 3.0f}, {0.0f, 1.0f, 0.0f}};
        normalizeRawContact(swapped);
        runner.check(swapped.a == EntityHandle{3, 1} && swapped.b == EntityHandle{7, 1} &&
                     swapped.normal.x == 0.0f && swapped.normal.y == -1.0f && swapped.normal.z == 0.0f &&
                     swapped.point == Vec3{1.0f, 2.0f, 3.0f},
                     "contacts: swapping receivers swaps handles and flips the normal");
    }

    void testContactConvention(TestRunner &runner) {
        const float dt = 1.0f / 60.0f;
        auto runOne = [&](bool sphereFirst, CollisionEvent &out, EntityHandle &sphereHandle, EntityHandle &floorHandle) {
            BackendConfig config = testConfig(16);
            WorldDriver driver(config, 16);
            BodyDesc floor = makeFloor();
            BodyDesc sphere = makeSphere(0.0f, 0.5f, 0.0f);
            sphere.allowSleeping = false;
            if (sphereFirst) {
                sphereHandle = driver.create(sphere);
                floorHandle = driver.create(floor);
            } else {
                floorHandle = driver.create(floor);
                sphereHandle = driver.create(sphere);
            }
            std::vector<CollisionEvent> events;
            driver.setContactCallback([&](const CollisionEvent &event, WorldDriver &) {
                events.push_back(event);
                return true;
            });
            driver.step(0.0f, 1, dt);
            driver.step(dt, 4, dt);
            if (events.empty()) return false;
            out = events.front();
            return true;
        };

        CollisionEvent first;
        EntityHandle sphere1, floor1;
        bool ok1 = runOne(false, first, sphere1, floor1);
        const float expectedY = (first.a == sphere1) ? 1.0f : -1.0f;
        runner.check(ok1, "contacts: tangent floor contact reports an event");
        runner.check(ok1 && first.normal.y * expectedY > 0.999f &&
                     std::fabs(first.normal.x) < 1.0e-3f && std::fabs(first.normal.z) < 1.0e-3f,
                     "contacts: normal is unit and points from B to A");
        runner.check(ok1 && std::fabs(first.point.y) < 1.0e-3f,
                     "contacts: midpoint contact point lies on the floor plane");

        CollisionEvent second;
        EntityHandle sphere2, floor2;
        bool ok2 = runOne(true, second, sphere2, floor2);
        // First scene: floor is slot 0 (A) and sphere is slot 1 (B); second scene reverses
        // creation order, so sphere is slot 0 (A) and floor is slot 1 (B).
        const bool rolesMatch = first.a == floor1 && first.b == sphere1 &&
                                second.a == sphere2 && second.b == floor2;
        bool samePoint = false;
        if (ok1 && ok2) {
            const Vec3 delta = second.point - first.point;
            samePoint = std::fabs(delta.x) < 1.0e-6f && std::fabs(delta.y) < 1.0e-6f &&
                        std::fabs(delta.z) < 1.0e-6f;
        }
        runner.check(ok1 && ok2 && rolesMatch && samePoint &&
                     second.normal.y == -first.normal.y && first.normal.y < -0.999f &&
                     second.normal.y > 0.999f,
                     "contacts: swapping receiver objects swaps A/B and flips normal, point unchanged");
    }

    void testCallbacksAndCapacity(TestRunner &runner) {
        const float dt = 1.0f / 60.0f;
        BackendConfig config = testConfig(16);
        config.gravity = {0.0f, -9.81f, 0.0f};

        // Callback deletes the first receiver and reuses its slot with a new generation.
        {
            WorldDriver driver(config, 16);
            driver.create(makeFloor());
            BodyDesc box = makeBox(0.0f, 0.49f, 0.0f);
            const EntityHandle boxHandle = driver.create(box);
            driver.step(0.0f, 1, dt);
            EntityHandle created;
            uint32_t callbacks = 0;
            bool slotReused = false;
            driver.setContactCallback([&](const CollisionEvent &event, WorldDriver &world) {
                ++callbacks;
                (void)event;
                if (callbacks == 1) {
                    world.destroy(boxHandle);
                    created = world.create(box, 999);
                    slotReused = created.slot == boxHandle.slot && created.generation != boxHandle.generation;
                }
                return true;
            });
            FrameReport report = driver.step(dt, 4, dt);
            runner.check(report.status == StepStatus::Ok && callbacks == 1 && slotReused,
                         "callback: first receiver is destroyed and its slot is reused with a new generation");
            runner.check(report.consumer.contacts_skipped > 0 && !driver.isAlive(boxHandle) && driver.isAlive(created),
                         "callback: later events for the stale handle are skipped and counted");
            FrameReport next = driver.step(dt, 4, dt);
            runner.check(next.status == StepStatus::Ok && next.consumer.motions_committed >= 1,
                         "callback: queued destroy/create commands apply on the next step");
            bool staleSeen = false;
            driver.setContactCallback([&](const CollisionEvent &event, WorldDriver &) {
                staleSeen = staleSeen || event.a == boxHandle || event.b == boxHandle;
                return true;
            });
            driver.step(dt, 4, dt);
            runner.check(!staleSeen, "callback: old handle never appears in later contact batches");
        }

        // Callback failure reports the first failing index and stops dispatch.
        {
            WorldDriver driver(config, 16);
            driver.create(makeFloor());
            driver.create(makeBox(0.0f, 0.49f, 0.0f));
            driver.step(0.0f, 1, dt);
            uint32_t callbacks = 0;
            driver.setContactCallback([&](const CollisionEvent &, WorldDriver &) {
                ++callbacks;
                return callbacks < 2;
            });
            FrameReport report = driver.step(dt, 4, dt);
            runner.check(report.status == StepStatus::ConsumerCallbackFailed &&
                         report.consumer.callback_failed &&
                         report.consumer.first_failure_index == 1 &&
                         report.consumer.callbacks_invoked == 2 && callbacks == 2,
                         "callback: failure stops at the first failing index without replay");
        }

        // Recursive stepping is refused.
        {
            WorldDriver driver(config, 16);
            driver.create(makeFloor());
            driver.create(makeBox(0.0f, 0.49f, 0.0f));
            driver.step(0.0f, 1, dt);
            StepStatus nestedStatus = StepStatus::Ok;
            driver.setContactCallback([&](const CollisionEvent &, WorldDriver &world) {
                nestedStatus = world.step(0.0f, 1, dt).status;
                return true;
            });
            FrameReport report = driver.step(dt, 4, dt);
            runner.check(report.status == StepStatus::Ok && nestedStatus == StepStatus::RecursiveStep &&
                         driver.recursiveStepRefusals() >= 1,
                         "callback: recursive step during dispatch is refused");
        }

        // Capacity overflow is explicit, never truncated.
        {
            BackendConfig limited = config;
            limited.contact_capacity_limit = 2;
            WorldDriver driver(limited, 16);
            driver.create(makeFloor());
            driver.create(makeBox(0.0f, 0.49f, 0.0f));
            driver.step(0.0f, 1, dt);
            FrameReport report = driver.step(dt, 4, dt);
            runner.check(report.status == StepStatus::ContactCapacityExceeded &&
                         report.error.find("capacity") != std::string::npos &&
                         report.consumer.motions_committed == 0,
                         "capacity: overflow reports an explicit error instead of truncating");
        }

        // Filter changes apply on the next input and suppress events.
        {
            WorldDriver driver(config, 16);
            driver.create(makeFloor());
            const EntityHandle box = driver.create(makeBox(0.0f, 0.49f, 0.0f));
            driver.step(0.0f, 1, dt);
            FrameReport before = driver.step(dt, 4, dt);
            driver.setFilter(box, 1u, 0u);
            FrameReport disabled = driver.step(dt, 4, dt);
            driver.setFilter(box, 1u, 0xffffffffu);
            FrameReport restored = driver.step(dt, 4, dt);
            runner.check(before.stats.contacts > 0 && disabled.stats.contacts == 0 &&
                         restored.stats.contacts > 0,
                         "filter: mask change suppresses and restores contact notifications");
        }

        // Output views must be released before the next step.
        {
            JoltBackend backend(testConfig(16));
            std::vector<BodyCommand> commands;
            BodyCommand create;
            create.type = CommandType::Create;
            create.handle = {0, 1};
            create.body = makeSphere(0.0f, 0.0f, 0.0f);
            commands.push_back(create);
            StepInput input{commands, dt, 1};
            StepOutput output;
            StepTiming timing;
            StepStats stats;
            std::string error;
            const StepStatus first = backend.step(input, output, timing, stats, error);
            const StepStatus second = backend.step(StepInput{{}, dt, 0}, output, timing, stats, error);
            backend.releaseOutput();
            const StepStatus third = backend.step(StepInput{{}, dt, 0}, output, timing, stats, error);
            backend.releaseOutput();
            runner.check(first == StepStatus::Ok && second == StepStatus::OutputNotReleased &&
                         third == StepStatus::Ok,
                         "output: releasing the result view is required before the next step");
        }
    }

    void testWorldLifecycle(TestRunner &runner) {
        const float dt = 1.0f / 60.0f;
        BackendConfig config = testConfig(64);
        WorldDriver driver(config, 64);
        std::vector<EntityHandle> handles;
        for (int i = 0; i < 32; ++i) {
            handles.push_back(driver.create(makeBox(float(i) * 2.0f, 0.5f, 0.0f)));
        }
        FrameReport created = driver.step(0.0f, 1, dt);
        runner.check(created.status == StepStatus::Ok && created.consumer.motions_committed == 32 &&
                     created.stats.alive_bodies == 32,
                     "lifecycle: creation mapping is complete");
        for (EntityHandle handle : handles) driver.destroy(handle);
        FrameReport destroyed = driver.step(0.0f, 1, dt);
        runner.check(destroyed.status == StepStatus::Ok && destroyed.stats.motions == 0 &&
                     destroyed.stats.contacts == 0 && destroyed.stats.alive_bodies == 0,
                     "lifecycle: destroy removes all mappings and emits nothing");
        // Repeated create/destroy cycles keep maps clean.
        for (int cycle = 0; cycle < 5; ++cycle) {
            EntityHandle reused = driver.create(makeSphere(0.0f, 0.0f, 0.0f));
            driver.step(0.0f, 1, dt);
            driver.destroy(reused);
            FrameReport report = driver.step(0.0f, 1, dt);
            if (report.stats.alive_bodies != 0 || report.stats.motions != 0) {
                runner.check(false, "lifecycle: repeated create/destroy returns mappings to zero");
                return;
            }
        }
        runner.check(true, "lifecycle: repeated create/destroy returns mappings to zero");
    }

    void testScenarios(TestRunner &runner) {
        const float dt = 1.0f / 60.0f;
        {
            Scenario scenario("move_no_contact", 42);
            WorldDriver driver(scenario.backendConfig(1, false), scenario.info().max_entities);
            scenario.setup(driver);
            driver.step(0.0f, 1, dt);
            bool motions = true;
            bool contacts = true;
            for (int i = 0; i < 5; ++i) {
                scenario.beforeStep(driver, uint64_t(i));
                FrameReport report = driver.step(dt, 4, dt);
                motions = motions && report.status == StepStatus::Ok &&
                          report.consumer.motions_committed == report.stats.motions &&
                          report.consumer.motions_committed > 0;
                contacts = contacts && report.stats.contacts == 0;
            }
            runner.check(motions, "scenario: moving scene commits motion every step");
            runner.check(contacts, "scenario: moving scene produces no contacts");
        }
        {
            Scenario scenario("dense_contact", 42);
            WorldDriver driver(scenario.backendConfig(1, false), scenario.info().max_entities);
            scenario.setup(driver);
            driver.step(0.0f, 1, dt);
            bool sawContacts = false;
            for (int i = 0; i < 5; ++i) {
                FrameReport report = driver.step(dt, 4, dt);
                if (report.status == StepStatus::Ok && report.stats.contacts > 0 &&
                    report.consumer.contacts_processed == report.stats.contacts) {
                    sawContacts = true;
                }
            }
            runner.check(sawContacts, "scenario: dense contact scene consumes collision summaries");
        }
    }

}  // namespace

    int runSelfTests() {
        TestRunner runner;
        testScheduleAndZeroStep(runner);
        testZeroSubstepTeleport(runner);
        testListenerWindow(runner);
        testMultiSubstepContactThenSeparation(runner);
        testJustSlept(runner);
        testContactConvention(runner);
        testSerialParallelAndContactOrder(runner);
        testCallbacksAndCapacity(runner);
        testWorldLifecycle(runner);
        testScenarios(runner);
        std::printf("SELF-TEST %s: %d checks, %d failures\n",
                    runner.failures == 0 ? "PASSED" : "FAILED", runner.checks, runner.failures);
        return runner.failures == 0 ? 0 : 1;
    }

}  // namespace jolt_proto
