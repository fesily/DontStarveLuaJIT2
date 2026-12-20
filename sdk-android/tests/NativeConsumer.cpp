#include "NativeModule.hpp"
#include "DstSdk.hpp"

NATIVE_SDK_DESCRIBE("example.android.native", "1.0.0", AUTOMATIC);

extern "C" void apply_damping(dst::btRigidBody *body, float linear, float angular) {
    body->setDamping(linear, angular);
}

extern "C" void set_distance(dst::cCameraInfo *camera, float distance) {
    camera->SetMaxDist(distance);
}
