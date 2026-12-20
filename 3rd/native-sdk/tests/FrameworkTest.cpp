#include "ModuleRuntime.hpp"
#include "FixtureInspection.hpp"

using namespace native_sdk::host;
using namespace native_sdk;

static void check(bool ok) {
    if (!ok) throw std::runtime_error("framework invariant failed");
}

static void native_targets() {
    alignas(4) std::uint8_t bytes[16]{};
    bytes[5] = 0xab;
    bytes[6] = 0xcd;
    const std::string digest(64, 'b');
    RuntimeOptions options;
    options.platform = "mock";
    options.files = {"consumer"};
    options.roots = {"consumer"};
    PlatformBackend backend;
    backend.bindings.insert(BindingCapability::Native);
    backend.native.bytes = bytes;
    backend.native.executable = {{4, 12}};
    backend.native.callbacks.resolvers["find"] = [](Image) { return std::vector<Position>{8}; };
    backend.map = [](const ApprovedModule &) { throw std::logic_error("planning must not map"); };
    backend.link = [](const ApprovedModule &) { return ModuleEntrypoints{}; };
    auto expect = [&](ModuleArch arch, Locator locator, std::optional<Position> expected) {
        ContractCatalog catalog(PluginFormat::Elf, arch);
        BindingRule rule{"Run()", "mock", "test", 1, std::move(locator)};
        catalog.add("DstSDK", digest, {{"Run()", {{Kind::Function, "void", {}}, {}, {{"mock", rule}}, "run"}}});
        backend.inspect = [&, arch](const auto &, const auto *) {
            auto facts = fixture_image(PluginFormat::Elf, arch, "consumer", "DstSDK", digest);
            facts.symbols.imports.insert("run");
            return facts;
        };
        ModuleRuntime runtime(catalog, options, backend);
        check(runtime.rejected().empty());
        if (!expected) {
            check(runtime.excluded().contains("consumer") && runtime.plan().links().modules.empty());
            return;
        }
        const auto &links = runtime.plan().links().modules.at(0);
        check(std::get<NativeTarget>(links.imports.at("run").target).image_offset == *expected);
    };
    expect(ModuleArch::X64, {Pattern{"AB CD"}, {}}, 5);
    expect(ModuleArch::X64, {Resolver{"find"}, {}}, 8);
    expect(ModuleArch::Arm64, {Pattern{"AB CD"}, {}}, std::nullopt);
    expect(ModuleArch::Arm64, {Pattern{"AB CD"}, {Offset{3}}}, 8);
    expect(ModuleArch::Arm64, {Resolver{"find"}, {Offset{4}}}, std::nullopt);
    backend.native.executable = {{4, 11}};
    expect(ModuleArch::Arm64, {Resolver{"find"}, {}}, std::nullopt);
    backend.native.supports_call = [](const Signature &) { return false; };
    expect(ModuleArch::X64, {Resolver{"find"}, {}}, std::nullopt);

    ContractCatalog data(PluginFormat::Elf, ModuleArch::Arm64);
    data.add("Data", digest, {{"value", {{Kind::Global, "int", {}}, {{"mock", 12}}, {}, "value", {}, false, 4, 4}}});
    backend.inspect = [&](const auto &, const auto *) {
        auto facts = fixture_image(PluginFormat::Elf, ModuleArch::Arm64, "consumer", "Data", digest);
        facts.symbols.imports.insert("value");
        return facts;
    };
    backend.native.readable = {{12, 16}};
    try {
        ModuleRuntime unsupported(data, options, backend);
        check(false);
    } catch (const std::invalid_argument &error) {
        check(std::string_view(error.what()).starts_with("unsupported backend binding"));
    }
    backend.bindings.insert(BindingCapability::Data);
    ModuleRuntime runtime(data, options, backend);
    const auto &edge = runtime.plan().links().modules.at(0).imports.at("value");
    check(edge.kind == Kind::Global && std::get<NativeTarget>(edge.target).image_offset == 12);
    backend.native.readable = {{12, 15}};
    check(ModuleRuntime(data, options, backend).excluded().contains("consumer"));
    backend.native.readable = {{0, 16}};
    data.table.at("value").bindings["mock"] = 11;
    check(ModuleRuntime(data, options, backend).excluded().contains("consumer"));
}

int main() {
    native_targets();
    constexpr auto format = PluginFormat::Elf;
    constexpr auto arch = ModuleArch::Arm64;
    ContractCatalog catalog(format, arch);
    const std::string digest(64, 'a');
    catalog.add("Engine", digest, {{"Run()", {{Kind::Function, "void", {}}, {}, {}, "run"}}},
                [](std::string_view name) noexcept { return name.starts_with("engine_v"); });
    check(!catalog.symbols.recognizes("_ZN3dst6sdk_v13RunEv"));
    check(catalog.symbols.recognizes("_ZN10native_sdk6abi_v913LookupServiceEv"));
    check(catalog.symbols.recognizes("?LookupService@abi_v9@native_sdk@@YAXXZ"));
    RuntimeOptions options;
    options.platform = "mock";
    options.files = {"core", "client", "old", "bad", "abi", "half", "duplicate", "copy", "drift"};
    options.files.emplace_back("foreign");
    options.files.emplace_back("future");
    options.files.emplace_back("legacy");
    options.roots = {"client", "old", "duplicate", "drift"};
    options.authorize = [](const auto &module) {
        check(module.id == "core");
        return [](auto, const auto &) { return ProviderCheck::Verified; };
    };
    std::vector<std::string> events;
    PlatformBackend backend;
    backend.inspect = [&](const auto &path, const auto *symbols) {
        const auto id = path == "copy" ? "duplicate" : path.string();
        auto image = fixture_image(format, arch, id, id == "foreign" ? "DstSDK" : "Engine", digest);
        if (id == "legacy") image.descriptor.replace(0, 7, "DSTSDK\x05");
        if (id == "future" && symbols->recognizes("engine_v9_run")) image.symbols.imports.insert("engine_v9_run");
        if (id == "core") image.symbols.exports.insert("run");
        if (id == "client") image.symbols.imports.insert("run");
        if (id == "old") image.descriptor[239] = 'b';
        if (id == "bad") image.descriptor.resize(239);
        if (id == "abi") image.descriptor[13] = 1;
        if (id == "half") image.shutdown = false;
        return image;
    };
    backend.map = [&](const ApprovedModule &module) {
        check(module.image().path == module.links().consumer);
        events.push_back("map:" + module.image().id);
    };
    backend.link = [&](const ApprovedModule &module) -> ModuleEntrypoints {
        const auto id = module.image().id;
        events.push_back("link:" + id);
        if (id == "drift") return {};
        return {[&, id] { events.push_back("start:" + id); return true; },
                [&, id] { events.push_back("stop:" + id); }};
    };
    try {
        ModuleRuntime unsupported(catalog, options, backend);
        return 1;
    } catch (const std::invalid_argument &error) {
        check(std::string_view(error.what()).starts_with("unsupported backend binding"));
    }
    backend.bindings.insert(BindingCapability::Provider);
    ModuleRuntime runtime(catalog, options, backend);
    check(events.empty() && runtime.rejected().size() == 6);
    check(runtime.rejected().at("legacy") == "incompatible SDK descriptor");
    check(runtime.rejected().at("foreign") == "unknown SDK contract: DstSDK");
    check(runtime.rejected().at("future") == "unknown SDK symbol: engine_v9_run");
    check(runtime.excluded().at("old").reason == AdmissionFailure::Incompatible);
    check(runtime.excluded().at("duplicate").reason == AdmissionFailure::Rejected);
    check(!runtime.start() && runtime.failures().at("drift").attempted == ModulePhase::Linked);
    check(runtime.shutdown());
    check(events == std::vector<std::string>{"map:core", "map:drift", "map:client",
                                             "link:core", "link:drift", "link:client",
                                             "start:core", "start:client", "stop:client", "stop:core"});
}
