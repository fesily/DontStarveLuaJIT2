#include "ModuleLoader.hpp"
#include "FixtureInspection.hpp"

int events = 0;

native_sdk::host::LoaderConfig native_sdk::host::configure_loader() {
    using namespace native_sdk;
    LoaderConfig config{{PluginFormat::Elf, ModuleArch::Arm64}, {}, {}};
    const std::string digest(64, 'a');
    config.catalog.add("DstSDK", digest, {{"Run()", {{Kind::Function, "void", {}}, {}, {}, "run"}}});
    config.options.platform = "mock";
    config.options.files = {"1", "2", "3"};
    config.backend.inspect = [digest](const auto &path, const auto *) {
        auto image = fixture_image(PluginFormat::Elf, ModuleArch::Arm64, path.string(), "DstSDK", digest);
        image.descriptor[15] = 1;
        return image;
    };
    config.backend.map = [](const ApprovedModule &) {};
    config.backend.link = [](const ApprovedModule &module) {
        const int id = module.image().id.at(0) - '0';
        return ModuleEntrypoints{[id] {
                                     if (start_loader() || shutdown_loader()) throw std::logic_error("reentry");
                                     events = events * 10 + id;
                                     return id != 3;
                                 },
                                 [id] { events = events * 10 + id; }};
    };
    return config;
}
