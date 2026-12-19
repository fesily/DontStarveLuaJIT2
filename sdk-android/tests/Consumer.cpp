#include "DstSdk.hpp"

#if !defined(__ANDROID__) || !defined(__aarch64__)
#error Expected Android ARM64
#endif

void consume(dst::btRigidBody &body, dst::cEntity &entity) {
    body.setDamping(0.1f, 0.2f);
    entity.SetPrefabName("fixture");
}
