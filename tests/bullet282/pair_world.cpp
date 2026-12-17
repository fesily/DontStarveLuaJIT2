#include "btBulletCollisionCommon.h"

#include <cstdio>
#include <cstdlib>
#include <vector>

extern int bt282IndexedProxyCleans();
extern int bt282IndexedProxyRemovals();

namespace {
    constexpr int groups = 2304;
    constexpr int batch = 32;
    constexpr int rounds = 48;

    void require(bool ok, const char *message) {
        if (!ok) {
            std::fprintf(stderr, "pair_world: %s\n", message);
            std::abort();
        }
    }

    struct SerialCache : btHashedOverlappingPairCache {};

    struct Scene {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btSphereShape shape{1};
        std::vector<btCollisionObject> objects{2 * groups};
        btCollisionWorld world{&dispatcher, &broadphase, &configuration};

        explicit Scene(btOverlappingPairCache &cache) : broadphase(&cache) {
            for (int i = 0; i < 2 * groups; ++i) {
                btCollisionObject &object = objects[i];
                object.setUserIndex(i);
                object.setCollisionShape(&shape);
                object.setCollisionFlags(0);
                object.getWorldTransform().setOrigin(btVector3(5 * ((i / 2) % 48), 5 * (i / 96), (i % 2) * 1.5f));
                world.addCollisionObject(&object);
            }
            world.performDiscreteCollisionDetection();
        }

        void churn(int round) {
            for (int pass = 0; pass < 2; ++pass) {
                for (int j = 0; j < batch; ++j) {
                    const int id = (round * batch + j) * 37 % groups;
                    auto &object = objects[2 * id + (round & 1)];
                    if (!pass)
                        world.removeCollisionObject(&object);
                    else
                        world.addCollisionObject(&object);
                }
                if (!pass)
                    require(dispatcher.getNumManifolds() == groups - batch, "manifold not released during removal");
            }
            world.performDiscreteCollisionDetection();
        }
    };

    void compare(Scene &a, Scene &b) {
        require(a.dispatcher.getNumManifolds() == groups && b.dispatcher.getNumManifolds() == groups,
                "unexpected manifold count");
        const auto &left = a.broadphase.getOverlappingPairCache()->getOverlappingPairArray();
        const auto &right = b.broadphase.getOverlappingPairCache()->getOverlappingPairArray();
        require(left.size() == groups && right.size() == groups, "unexpected pair count");
        for (int i = 0; i < groups; ++i) {
            require(left[i].m_pProxy0->getUid() == right[i].m_pProxy0->getUid() &&
                            left[i].m_pProxy1->getUid() == right[i].m_pProxy1->getUid(),
                    "DBVT pair order changed");
            const auto *x = a.dispatcher.getManifoldByIndexInternal(i);
            const auto *y = b.dispatcher.getManifoldByIndexInternal(i);
            require(x->getBody0()->getUserIndex() == y->getBody0()->getUserIndex() &&
                            x->getBody1()->getUserIndex() == y->getBody1()->getUserIndex(),
                    "manifold order changed");
            require(x->getNumContacts() == 1 && y->getNumContacts() == 1 &&
                            x->getContactPoint(0).getLifeTime() == y->getContactPoint(0).getLifeTime() &&
                            x->getContactPoint(0).getDistance() == y->getContactPoint(0).getDistance(),
                    "contact history changed");
        }
    }
}// namespace

int main() {
    btHashedOverlappingPairCache indexed;
    SerialCache serial;
    Scene a(indexed), b(serial);
    compare(a, b);
    const int cleans = bt282IndexedProxyCleans();
    const int removals = bt282IndexedProxyRemovals();
    for (int i = 0; i < rounds; ++i) {
        a.churn(i);
        b.churn(i);
        compare(a, b);
    }
    require(bt282IndexedProxyCleans() - cleans == rounds * batch, "unexpected indexed clean count");
    require(bt282IndexedProxyRemovals() - removals == rounds * batch, "unexpected indexed removal count");
}
