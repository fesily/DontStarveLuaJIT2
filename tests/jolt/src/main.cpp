#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "run.hpp"
#include "scenario.hpp"

namespace {

    void printUsage(const char *program) {
        std::fprintf(stderr,
                     "Usage:\n"
                     "  %s --self-test\n"
                     "  %s --boats\n"
                     "  %s --scenario NAME --config <J1|JN|JN+|auto|fast>\n"
                     "     [--mode physics|collect|extract|merge|consume|hash] [--count N] [--subscription 0..100]\n"
                     "     [--threads N] [--warmup N] [--sample N] [--round N] [--seed N]\n",
                     program, program,
                     program);
    }

    bool parseU32(const char *text, uint32_t &out) {
        if (!text || *text == '\0') return false;
        char *end = nullptr;
        const unsigned long value = std::strtoul(text, &end, 10);
        if (!end || *end != '\0' || value > UINT32_MAX) return false;
        out = uint32_t(value);
        return true;
    }

    bool parseU64(const char *text, uint64_t &out) {
        if (!text || *text == '\0') return false;
        char *end = nullptr;
        const unsigned long long value = std::strtoull(text, &end, 10);
        if (!end || *end != '\0') return false;
        out = uint64_t(value);
        return true;
    }

}  // namespace

int main(int argc, char **argv) {
    if (argc == 2 && std::strcmp(argv[1], "--boats") == 0)
        return jolt_proto::runBoats();
    if (argc == 3 && std::strcmp(argv[1], "--drops-stdin") == 0) {
        const std::string mode = argv[2];
        if (mode != "native" && mode != "restitution" && mode != "product") return 2;
        return jolt_proto::replayTrace(true, mode != "native", mode == "product");
    }
    if (argc == 2 && std::strcmp(argv[1], "--trace-stdin") == 0)
        return jolt_proto::replayTrace();
    if (argc == 3 && std::strcmp(argv[1], "--trace-stdin") == 0 && std::strcmp(argv[2], "product") == 0)
        return jolt_proto::replayTrace(false, true, true);
    if (argc == 2 && std::strcmp(argv[1], "--world-stdin") == 0)
        return jolt_proto::replayWorlds();
    if (argc <= 1) {
        printUsage(argv[0]);
        return 2;
    }
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--self-test") == 0) {
            if (argc != 2) {
                printUsage(argv[0]);
                return 2;
            }
            return jolt_proto::runSelfTests();
        }
    }

    jolt_proto::BenchOptions options;
    bool hasScenario = false;
    bool hasConfig = false;
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (std::strncmp(arg, "--", 2) != 0 || i + 1 >= argc) {
            printUsage(argv[0]);
            return 2;
        }
        const char *value = argv[++i];
        if (std::strcmp(arg, "--scenario") == 0) {
            options.scenario = value;
            hasScenario = true;
        } else if (std::strcmp(arg, "--config") == 0) {
            options.config = value;
            hasConfig = true;
        } else if (std::strcmp(arg, "--mode") == 0) {
            options.mode = value;
        } else if (std::strcmp(arg, "--count") == 0) {
            if (!parseU32(value, options.count) || !options.count || options.count > 8192) return 2;
        } else if (std::strcmp(arg, "--subscription") == 0) {
            if (!parseU32(value, options.subscription) || options.subscription > 100) return 2;
        } else if (std::strcmp(arg, "--threads") == 0) {
            if (!parseU32(value, options.threads) || !options.threads || options.threads > 64) return 2;
        } else if (std::strcmp(arg, "--warmup") == 0) {
            if (!parseU32(value, options.warmup)) return 2;
        } else if (std::strcmp(arg, "--sample") == 0) {
            if (!parseU32(value, options.sample)) return 2;
        } else if (std::strcmp(arg, "--round") == 0) {
            if (!parseU32(value, options.round)) return 2;
        } else if (std::strcmp(arg, "--seed") == 0) {
            if (!parseU64(value, options.seed)) return 2;
        } else {
            printUsage(argv[0]);
            return 2;
        }
    }

    if (!hasScenario || !hasConfig || !options.sample || !jolt_proto::scenarioExists(options.scenario)
        || (options.count && !jolt_proto::isField(options.scenario))) {
        printUsage(argv[0]);
        return 2;
    }
    return jolt_proto::runBench(options);
}
