// Signature provider registration lifecycle (PluginHost staging/publish).
//
// Covers the boundaries that a failed registration must never cross:
//   * registration outside the module_init window is refused
//   * wrong struct_size / interface_version is refused
//   * an empty or duplicate name rejects the whole provider atomically
//   * a module whose init failed (or threw) publishes nothing
//   * the same name is allowed for disjoint platforms, rejected when they overlap
//
// The provider table is hand-built here on purpose: this test must not depend on
// frida-gum or the scan implementation, only on the POD contract.

#include "core/PluginHost.hpp"

#include <cstdio>
#include <cstring>
#include <doctest/doctest.h>

using namespace ds::plugin;
using namespace ds::sig;

namespace {

struct FakeProvider {
    const char *owner = "fake.owner";
    const char *name = "fake.owner.entry";
    uint32_t platform_mask = kPlatformWindowsX64;
    uint32_t entry_count_value = 1;
    uint8_t client_only = 0;
};

uint32_t fake_entry_count(void *self) {
    return static_cast<FakeProvider *>(self)->entry_count_value;
}

bool fake_entry_at(void *self, uint32_t index, EntryView *out) {
    auto *fake = static_cast<FakeProvider *>(self);
    if (!out || index >= fake->entry_count_value) {
        return false;
    }
    *out = EntryView{};
    std::snprintf(out->owner, sizeof(out->owner), "%s", fake->owner);
    std::snprintf(out->name, sizeof(out->name), "%s", fake->name);
    out->platform_mask = fake->platform_mask;
    out->client_only = fake->client_only;
    out->definition_revision = 1;
    return true;
}

bool fake_get_cached(void *, const char *, const ContextView *, CacheRecord *) {
    return false;
}

bool fake_extract_from_file(void *, const char *, const char *, const ContextView *, CacheRecord *) {
    return false;
}

bool fake_resolve(void *, const char *, const ContextView *, ResolveReport *) {
    return false;
}

ProviderV1 make_fake(FakeProvider &fake) {
    ProviderV1 provider{};
    provider.self = &fake;
    provider.entry_count = &fake_entry_count;
    provider.entry_at = &fake_entry_at;
    provider.get_cached = &fake_get_cached;
    provider.extract_from_file = &fake_extract_from_file;
    provider.resolve = &fake_resolve;
    return provider;
}

// Every module commits its plugin object plus whatever it registers; the window
// carries the package manifest projection. Each window needs its own id: a
// published id can never be registered again.
struct ProviderModulePlugin final : IPlugin {
    bool can_load(const PluginContext &) const override { return true; }
    void load(PluginContext &) override {}
    void unload(PluginContext &) override {}
};

ProviderModulePlugin g_provider_module_plugin;

PluginManifest next_module_manifest() {
    static int counter = 0;
    PluginManifest man;
    man.id = "provider.module." + std::to_string(++counter);
    man.version = "1.0.0";
    man.phases = PluginPhase::EarlyNative;
    return man;
}

// Mirrors DynamicPluginLoader: the plan registers the package, then open, run init,
// end, then publish/discard.
bool run_module(PluginHost &host, const ProviderV1 &provider, bool init_result) {
    bool ok = false;
    const auto manifest = next_module_manifest();
    if (!host.register_test_package(manifest)) {
        return false;
    }
    host.begin_module_registration(manifest, false);
    ok = init_result ? host.register_signature_provider(&provider) : false;
    host.register_plugin(&g_provider_module_plugin);
    host.end_module_registration();
    if (ok && init_result) {
        ok = host.publish_module_registration();
    } else {
        host.discard_module_registration();
    }
    return ok;
}

TEST_CASE("test_signature_provider_registration/window_and_versions") {
    PluginHost host; // DS_PLUGIN_HOST_STATIC: window starts open
    host.end_module_registration();
    FakeProvider fake;
    auto provider = make_fake(fake);
    REQUIRE_FALSE(host.register_signature_provider(&provider));
    REQUIRE_EQ(host.signature_provider_count(), 0);
    const auto manifest = next_module_manifest();
    REQUIRE(host.register_test_package(manifest));

    REQUIRE(host.begin_module_registration(manifest, false));
    host.register_plugin(&g_provider_module_plugin);
    auto wrong_size = provider;
    wrong_size.struct_size = sizeof(ProviderV1) - 8;
    REQUIRE_FALSE(host.register_signature_provider(&wrong_size));
    auto wrong_version = provider;
    wrong_version.interface_version = kProviderInterfaceVersion + 1;
    REQUIRE_FALSE(host.register_signature_provider(&wrong_version));
    auto missing_fn = provider;
    missing_fn.resolve = nullptr;
    REQUIRE_FALSE(host.register_signature_provider(&missing_fn));
    auto empty_count = provider;
    fake.entry_count_value = 0;
    REQUIRE_FALSE(host.register_signature_provider(&empty_count));
    fake.entry_count_value = 1;
    REQUIRE(host.register_signature_provider(&provider));
    host.end_module_registration();
    host.publish_module_registration();
    REQUIRE_EQ(host.signature_provider_count(), 1);
}

TEST_CASE("test_signature_provider_registration/failed_init_publishes_nothing") {
    PluginHost host;
    FakeProvider fake;
    auto provider = make_fake(fake);
    REQUIRE_FALSE(run_module(host, provider, /*init_result=*/false));
    REQUIRE_EQ(host.signature_provider_count(), 0);

    // A staged provider from a failed module must not leak into the next one.
    const auto manifest = next_module_manifest();
    REQUIRE(host.register_test_package(manifest));
    REQUIRE(host.begin_module_registration(manifest, false));
    host.register_plugin(&g_provider_module_plugin);
    REQUIRE(host.register_signature_provider(&provider));
    host.end_module_registration();
    host.discard_module_registration();
    REQUIRE_EQ(host.signature_provider_count(), 0);
}

TEST_CASE("test_signature_provider_registration/names") {
    PluginHost host;
    FakeProvider empty_name;
    empty_name.name = "";
    auto empty_provider = make_fake(empty_name);
    REQUIRE_FALSE(run_module(host, empty_provider, true));
    REQUIRE_EQ(host.signature_provider_count(), 0);

    FakeProvider first;
    auto first_provider = make_fake(first);
    REQUIRE(run_module(host, first_provider, true));
    REQUIRE_EQ(host.signature_provider_count(), 1);

    // Same name, overlapping platform: rejected.
    FakeProvider duplicate;
    duplicate.name = first.name;
    auto duplicate_provider = make_fake(duplicate);
    REQUIRE_FALSE(run_module(host, duplicate_provider, true));
    REQUIRE_EQ(host.signature_provider_count(), 1);

    // Same name, disjoint platform: a legitimate platform variant.
    FakeProvider variant;
    variant.name = first.name;
    variant.platform_mask = kPlatformLinuxX64;
    auto variant_provider = make_fake(variant);
    REQUIRE(run_module(host, variant_provider, true));
    REQUIRE_EQ(host.signature_provider_count(), 2);
}

} // namespace
