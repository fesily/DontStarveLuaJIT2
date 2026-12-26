// InjectorHost contract digest gate: a module descriptor carrying a stale
// InjectorHost digest must be excluded as Incompatible before any link/start,
// while the same module carrying the host's current digest is admitted.
// Uses the same native_sdk::host::prepare_modules() the Injector calls.
#include "ModuleDiscovery.hpp"

#include <cstdio>
#include <string>

using namespace native_sdk;
using namespace native_sdk::host;

namespace {

int g_failures = 0;

#define CHECK(expr)                                                              \
    do {                                                                         \
        if (!(expr)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

DiscoveredModule make_module(const std::string &id, const std::string &dst_digest,
                             const std::string &host_digest) {
    DiscoveredModule module{};
    module.format = PluginFormat::Pe;
    module.architecture = ModuleArch::X64;
    module.id = id;
    module.version = "1.0.0";
    module.contracts = {{"DstSDK", dst_digest}, {"InjectorHost", host_digest}};
    return module;
}

} // namespace

int main() {
    const std::string current_dst(64, 'a');
    const std::string current_host(64, 'b');
    const std::string stale_host(64, 'c');
    const ModuleContract contract{PluginFormat::Pe, ModuleArch::X64,
                                  {{"DstSDK", current_dst}, {"InjectorHost", current_host}}};
    const auto authorize = [](const DiscoveredModule &) -> decltype(CompiledProvider::check) {
        return [](std::string_view, const auto &) { return ProviderCheck::Verified; };
    };

    // Stale InjectorHost digest: excluded cleanly, never left in roots/link_only.
    {
        const auto stale = make_module("stale.host", current_dst, stale_host);
        const auto inputs = prepare_modules({stale}, contract, {"stale.host"}, authorize);
        CHECK(inputs.excluded.contains("stale.host"));
        if (inputs.excluded.contains("stale.host")) {
            const auto &issue = inputs.excluded.at("stale.host");
            CHECK(issue.reason == AdmissionFailure::Incompatible);
            CHECK(issue.detail.find("InjectorHost") != std::string::npos);
        }
        CHECK(inputs.roots.plugins.empty());
        CHECK(inputs.roots.on_demand_plugins.empty());
        CHECK(inputs.link_only.empty());
    }

    // Current digest: admitted as the requested root.
    {
        const auto fresh = make_module("fresh.host", current_dst, current_host);
        const auto inputs = prepare_modules({fresh}, contract, {"fresh.host"}, authorize);
        CHECK(!inputs.excluded.contains("fresh.host"));
        CHECK(inputs.roots.plugins.contains("fresh.host"));
    }

    // Stale and current siblings: only the stale one is excluded.
    {
        const auto stale = make_module("stale.host", current_dst, stale_host);
        const auto fresh = make_module("fresh.host", current_dst, current_host);
        const auto inputs =
                prepare_modules({stale, fresh}, contract, {"stale.host", "fresh.host"}, authorize);
        CHECK(inputs.excluded.contains("stale.host"));
        CHECK(!inputs.excluded.contains("fresh.host"));
        CHECK(inputs.roots.plugins.contains("fresh.host"));
    }

    if (g_failures == 0) {
        std::printf("InjectorHost contract digest gate tests passed\n");
        return 0;
    }
    std::fprintf(stderr, "%d InjectorHost digest check(s) failed\n", g_failures);
    return 1;
}
