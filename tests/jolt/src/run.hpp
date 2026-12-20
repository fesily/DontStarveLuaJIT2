#pragma once

#include <cstdint>
#include <string>

namespace jolt_proto {

struct BenchOptions {
    std::string scenario;
    std::string config;
    std::string mode = "hash";
    uint32_t count = 0;
    uint32_t subscription = 100;
    uint32_t threads = 4;
    uint32_t warmup = 120;
    uint32_t sample = 600;
    uint32_t round = 0;
    uint64_t seed = 1234;
};

int runBench(const BenchOptions &options);
int runSelfTests();
int runBoats();
int replayWorlds();
int replayTrace(bool drops = false, bool productRestitution = false, bool productFriction = false);

}  // namespace jolt_proto
