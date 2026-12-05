#include "core/PluginHost.hpp"

#include <doctest/doctest.h>

using namespace ds::plugin;

namespace {

int answer() { return 42; }

PluginPackageSpec package(std::string id, std::vector<std::string> needs = {},
                          std::vector<std::string> provides = {}) {
    PluginPackageSpec spec;
    spec.info.ok = true;
    spec.info.plugin_id = std::move(id);
    spec.info.native.emplace();
    spec.info.native->requires_services = std::move(needs);
    spec.info.native->provides_services = std::move(provides);
    spec.module = "fixture";
    return spec;
}

bool open(PluginHost &host, const PluginPackageSpec &spec, PluginHost::NativeStart start) {
    if (!host.begin_module_registration(spec.info.plugin_id)) {
        return false;
    }
    for (const auto &name : spec.info.native->provides_services) {
        const GiType types[] = {GiType::I32};
        if (!host.register_service(name.c_str(), types, 1, reinterpret_cast<void *>(&answer))) {
            host.discard_module_registration();
            return false;
        }
    }
    return host.publish_module_registration(std::move(start));
}

} // namespace

TEST_CASE("native host orders declared services and latches startup") {
    PluginHost host;
    REQUIRE(host.register_package(package("a.consumer", {"graph.order"})));
    REQUIRE(host.register_package(package("z.provider", {}, {"graph.order"})));
    std::vector<std::string> mapped;
    const auto load = [&](const PluginPackageSpec &spec, std::string &) {
        mapped.push_back(spec.info.plugin_id);
        return open(host, spec, [](const PluginContext &, std::string &) { return true; });
    };
    const auto result = host.activate_native(true, load);
    const std::vector<std::string> expected{"z.provider", "a.consumer"};
    CHECK(result.ok);
    CHECK(result.loaded_order == expected);
    CHECK(host.activate_native(true, load).loaded_order == expected);
    CHECK(mapped == expected);
    CHECK_FALSE(host.register_package(package("late")));
}

TEST_CASE("native failure blocks dependents before mapping") {
    PluginHost host;
    REQUIRE(host.register_package(package("a.consumer", {"graph.missing"})));
    REQUIRE(host.register_package(package("z.provider", {}, {"graph.missing"})));
    REQUIRE(host.register_package(package("independent")));
    std::vector<std::string> mapped;
    const auto result = host.activate_native(true, [&](const auto &spec, auto &) {
        const bool succeeds = spec.info.plugin_id != "z.provider";
        mapped.push_back(spec.info.plugin_id);
        return open(host, spec, [succeeds](const PluginContext &, std::string &) { return succeeds; });
    });
    CHECK_FALSE(result.ok);
    CHECK(mapped == std::vector<std::string>{"independent", "z.provider"});
    CHECK(host.status("a.consumer") == PluginStatus::Failed);
    CHECK(host.status("z.provider") == PluginStatus::Failed);
}

TEST_CASE("native conflicts and cycles are rejected before mapping") {
    PluginHost host;
    REQUIRE(host.register_package(package("a", {}, {"graph.duplicate"})));
    REQUIRE(host.register_package(package("b", {}, {"graph.duplicate"})));
    REQUIRE(host.register_package(package("c", {"graph.d"}, {"graph.c"})));
    REQUIRE(host.register_package(package("d", {"graph.c"}, {"graph.d"})));
    REQUIRE(host.register_package(package("e", {"graph.duplicate"})));
    const auto result = host.activate_native(true, [](const auto &, auto &) {
        FAIL_CHECK("an invalid plugin was mapped");
        return false;
    });
    CHECK_FALSE(result.ok);
    CHECK(result.loaded_order.empty());
    for (const auto *id : {"a", "b", "c", "d", "e"}) {
        CHECK(host.status(id) == PluginStatus::Failed);
    }
}
