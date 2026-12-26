// Business fixture that includes only the generated SimLagCompSdk provider
// header. The provider .so is co-located with the plugin package and declared
// through plugin.json native.providers; PluginHost/NativeModuleHost links it
// on demand and this module never dlopens it.
#include "SimLagCompSdk.hpp"
#include "DstSdk.hpp"
#include "NativeModule.hpp"

#include <cstddef>
#include <cstring>

NATIVE_SDK_MODULE("sim.consumer", "1.0.0");

namespace {

constexpr std::size_t kWorldPosX = offsetof(dst::cEntity, worldPosX);
constexpr std::size_t kWorldPosY = offsetof(dst::cEntity, worldPosY);
constexpr std::size_t kWorldPosZ = offsetof(dst::cEntity, worldPosZ);
static_assert(kWorldPosX == 0x1e8 && kWorldPosY == 0x1ec && kWorldPosZ == 0x1f0,
              "Linux cEntity worldPos layout must be 0x1e8/0x1ec/0x1f0");

constexpr std::size_t kEntityStorageSize = 512;
constexpr std::size_t kSentinelBefore = kWorldPosX - 4; // 0x1e4
constexpr std::size_t kSentinelAfter = kWorldPosZ + 4;  // 0x1f4 (active flag)
constexpr unsigned char kFill = 0xA5;
constexpr unsigned char kSentinelBeforeByte = 0x5A;
constexpr unsigned char kSentinelAfterByte = 0xC3;

bool sentinels_intact(const unsigned char *storage) {
    return storage[kSentinelBefore] == kSentinelBeforeByte &&
           storage[kSentinelAfter] == kSentinelAfterByte;
}

bool other_bytes_are_fill(const unsigned char *storage) {
    for (std::size_t i = 0; i < kEntityStorageSize; ++i) {
        if (i >= kWorldPosX && i < kWorldPosZ + sizeof(float)) continue;
        if (i == kSentinelBefore || i == kSentinelAfter) continue;
        if (storage[i] != kFill) return false;
    }
    return true;
}

float read_float(const unsigned char *storage, std::size_t offset) {
    float value = 0;
    std::memcpy(&value, storage + offset, sizeof(value));
    return value;
}

void write_float(unsigned char *storage, std::size_t offset, float value) {
    std::memcpy(storage + offset, &value, sizeof(value));
}

void reset_storage(unsigned char *storage) {
    std::memset(storage, kFill, kEntityStorageSize);
    storage[kSentinelBefore] = kSentinelBeforeByte;
    storage[kSentinelAfter] = kSentinelAfterByte;
}

} // namespace

extern "C" int sim_consumer_probe() {
    auto *sdk = SimLagCompSdk::GetSimLagComp();
    if (!sdk) return -1;
    alignas(8) unsigned char storage[512] = {};
    sdk->WriteWorldPos(storage, 1.5f, 2.5f, 3.5f);
    float x = 0, y = 0, z = 0;
    sdk->ReadWorldPos(storage, &x, &y, &z);
    if (x != 1.5f || y != 2.5f || z != 3.5f) return -2;
    sdk->WriteWorldPosXZ(storage, 4.0f, 6.0f);
    sdk->ReadWorldPos(storage, &x, &y, &z);
    if (x != 4.0f || y != 2.5f || z != 6.0f) return -3;
    return 0;
}

extern "C" int sim_consumer_sentinel_probe() {
    auto *sdk = SimLagCompSdk::GetSimLagComp();
    if (!sdk) return -1;
    alignas(8) unsigned char storage[kEntityStorageSize];
    reset_storage(storage);

    // WriteWorldPos must write exactly worldPosX/Y/Z.
    sdk->WriteWorldPos(storage, 1.5f, 2.5f, 3.5f);
    if (!sentinels_intact(storage)) return -4;
    if (!other_bytes_are_fill(storage)) return -5;
    if (read_float(storage, kWorldPosX) != 1.5f || read_float(storage, kWorldPosY) != 2.5f ||
        read_float(storage, kWorldPosZ) != 3.5f)
        return -6;

    // ReadWorldPos must read from exactly worldPosX/Y/Z.
    reset_storage(storage);
    write_float(storage, kWorldPosX, 7.5f);
    write_float(storage, kWorldPosY, 8.5f);
    write_float(storage, kWorldPosZ, 9.5f);
    float x = 0, y = 0, z = 0;
    sdk->ReadWorldPos(storage, &x, &y, &z);
    if (x != 7.5f || y != 8.5f || z != 9.5f) return -7;
    if (!sentinels_intact(storage) || !other_bytes_are_fill(storage)) return -8;

    // WriteWorldPosXZ must update X/Z only, leaving Y and both sentinels untouched.
    sdk->WriteWorldPosXZ(storage, 4.0f, 6.0f);
    if (!sentinels_intact(storage)) return -9;
    if (!other_bytes_are_fill(storage)) return -10;
    if (read_float(storage, kWorldPosX) != 4.0f || read_float(storage, kWorldPosY) != 8.5f ||
        read_float(storage, kWorldPosZ) != 6.0f)
        return -11;
    return 0;
}
