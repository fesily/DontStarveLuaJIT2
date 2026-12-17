#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btCollisionObjectWrapper.h"
#include "BulletCollision/CollisionDispatch/btCompoundCollisionAlgorithm.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionShapes/btCapsuleShape.h"
#include "BulletCollision/CollisionShapes/btCompoundShape.h"
#include "BulletCollision/CollisionShapes/btSphereShape.h"
#include "BulletCollision/CollisionShapes/btStaticPlaneShape.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>

extern void bt282EnablePlaneContacts(bool);
extern int bt282PlaneLeafCalls();
extern int bt282PlaneSupportCalls();

namespace {
    int frame;
    void check(bool ok, const char *what) {
        if (!ok) {
            std::fprintf(stderr, "frame %d: %s\n", frame, what);
            std::exit(EXIT_FAILURE);
        }
    }

    struct Trace {
        std::vector<btScalar> data;
        int processed = 0;
        int added = 0;
        bool reject = false;
        bool move = false;

        void point(int kind, const btManifoldPoint &p) {
            data.insert(data.end(), {btScalar(kind), btScalar(p.m_partId0), btScalar(p.m_index0),
                                     btScalar(p.m_partId1), btScalar(p.m_index1), btScalar(p.getLifeTime()),
                                     p.getDistance(), p.m_appliedImpulse, p.m_combinedFriction});
            for (const auto &v: {p.m_normalWorldOnB, p.m_positionWorldOnA, p.m_positionWorldOnB,
                                 p.m_localPointA, p.m_localPointB})
                data.insert(data.end(), {v.x(), v.y(), v.z()});
        }
    };
    Trace *trace;
    int marker;

    bool filter(const btCollisionShape *other, const btCollisionShape *child) {
        check(other->getShapeType() == STATIC_PLANE_PROXYTYPE, "filter operands");
        trace->data.push_back(btScalar(100 + child->getShapeType()));
        return !trace->reject;
    }

    bool added(btManifoldPoint &p, const btCollisionObjectWrapper *a, int partA, int indexA,
               const btCollisionObjectWrapper *b, int partB, int indexB) {
        check(a->m_parent && a->m_index == indexA && partA == -1 && partB == -1 && indexB == -1 &&
                      b->getCollisionShape()->getShapeType() == STATIC_PLANE_PROXYTYPE,
              "child or plane identifiers");
        ++trace->added;
        trace->point(1, p);
        p.m_userPersistentData = &marker;
        p.m_combinedFriction = btScalar(0.375);
        return true;
    }

    bool processed(btManifoldPoint &p, void *a, void *b) {
        auto *body = static_cast<btCollisionObject *>(a);
        check(body->getUserIndex() == 1 && static_cast<btCollisionObject *>(b)->getUserIndex() == 2,
              "manifold body order");
        trace->point(2, p);
        p.m_appliedImpulse += btScalar(0.125);
        if (++trace->processed == 1 && trace->move)
            body->getWorldTransform().getOrigin().setY(5);
        return false;
    }

    bool destroyed(void *data) {
        check(data == &marker, "lost persistent user data");
        trace->data.push_back(3);
        return true;
    }

    struct Scene {
        btDefaultCollisionConfiguration config;
        btCollisionDispatcher dispatcher{&config};
        btStaticPlaneShape ground{btVector3(0, 1, 0), 0};
        btCapsuleShape capsule{btScalar(0.5), 1};
        btSphereShape sphere{btScalar(0.5)};
        btCompoundShape compound;
        btCollisionObject body, plane;
        btCollisionAlgorithm *algo = nullptr;
        Trace log;

        explicit Scene(bool tree) : compound(tree) {
            compound.addChildShape(btTransform(btQuaternion::getIdentity(), btVector3(0, 1, 0)), &capsule);
            body.setCollisionShape(&compound);
            body.setCollisionFlags(btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK);
            body.setUserIndex(1);
            plane.setCollisionShape(&ground);
            plane.setUserIndex(2);
        }

        void step(bool enabled, bool swapped, btScalar height, btScalar tilt, bool reject) {
            trace = &log;
            log.data.clear();
            log.processed = log.added = 0;
            log.reject = reject;
            log.move = frame == 3;
            if (frame == 7)
                compound.addChildShape(btTransform(btQuaternion::getIdentity(), btVector3(2, 0.5, 0)), &sphere);
            if (frame == 9) compound.removeChildShape(&capsule);

            body.setWorldTransform(btTransform(btQuaternion(btVector3(0, 0, 1), tilt), btVector3(0, height, 0)));
            btCollisionObjectWrapper wc(nullptr, &compound, &body, body.getWorldTransform(), -1, -1);
            btCollisionObjectWrapper wp(nullptr, &ground, &plane, plane.getWorldTransform(), -1, -1);
            auto *a = swapped ? &wp : &wc;
            auto *b = swapped ? &wc : &wp;
            if (!algo) algo = dispatcher.findAlgorithm(a, b);
            btManifoldResult result(a, b);
            bt282EnablePlaneContacts(enabled);
            algo->processCollision(a, b, btDispatcherInfo(), &result);
            check(result.getBody0Wrap() == a && result.getBody1Wrap() == b, "wrapper restoration");
            const int children = compound.getNumChildShapes();
            check(bt282PlaneLeafCalls() == int(enabled && compound.getDynamicAabbTree() && children == 1),
                  "unexpected traversal path");
            check(bt282PlaneSupportCalls() == (enabled && !reject && !tilt ? children : 0),
                  "unexpected support path");
            log.data.push_back(body.getWorldTransform().getOrigin().y());
            log.data.push_back(btScalar(dispatcher.getNumManifolds()));
            for (int i = 0; i < dispatcher.getNumManifolds(); ++i) {
                auto *m = dispatcher.getManifoldByIndexInternal(i);
                log.data.push_back(btScalar(m->getNumContacts()));
                for (int j = 0; j < m->getNumContacts(); ++j) log.point(4, m->getContactPoint(j));
            }
            if (frame == 0) check(!log.processed && !log.added, "cold rejection");
            if (frame == 1) check(log.processed == 1 && log.added == 1, "cold contact");
            if (frame == 2) check(log.processed == 2 && log.added == 1, "warm double refresh");
            if (frame == 3) check(log.processed == 1 && !log.added, "callback move ignored");
            if (frame == 5) check(log.processed == 1 && !log.added, "warm rejection");
            if (frame == 6) check(!log.processed && !log.added, "separation");
            if (frame == 7 || frame == 9) check(log.added == children, "revision change");
        }

        void finish() {
            trace = &log;
            log.data.clear();
            algo->~btCollisionAlgorithm();
            dispatcher.freeCollisionAlgorithm(algo);
            check(dispatcher.getNumManifolds() == 0, "leaked child manifold");
        }
    };
}// namespace

int main(int argc, char **argv) {
    const int frames = argc == 2 && !std::strcmp(argv[1], "--stress") ? 32768 : 256;
    gCompoundChildShapePairCallback = filter;
    gContactAddedCallback = added;
    gContactProcessedCallback = processed;
    gContactDestroyedCallback = destroyed;
    for (bool tree: {false, true}) {
        for (bool swapped: {false, true}) {
            Scene stock(tree), fast(tree);
            std::mt19937 random(282);
            for (frame = 0; frame < frames; ++frame) {
                btScalar height = frame == 6 ? 2 : btScalar(-0.01);
                btScalar tilt = 0;
                bool reject = frame == 0 || frame == 5;
                if (frame >= 10 && frame + 1 < frames) {
                    height = (int(random() % 4001) - 2000) * btScalar(0.0001);
                    if (random() % 3 == 0) tilt = btScalar(0.35);
                    reject = random() % 11 == 0;
                }
                stock.step(false, swapped, height, tilt, reject);
                fast.step(true, swapped, height, tilt, reject);
                check(stock.log.data == fast.log.data, "ordered contact or manifold mismatch");
            }
            stock.finish();
            fast.finish();
            check(!stock.log.data.empty() && stock.log.data == fast.log.data, "final contact destruction");
        }
    }
    std::printf("compound-plane differential passed, %d frames\n", 4 * frames);
}
