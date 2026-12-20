#include "AndroidResident.hpp"
#include "DstBindings.hpp"
#include "DstSymbolNames.hpp"
#include "AndroidContractDigest.hpp"

#include <cstdlib>
#include <sstream>

native_sdk::host::LoaderConfig native_sdk::host::configure_loader() {
    using namespace native_sdk;
    LoaderConfig config{{PluginFormat::Elf, ModuleArch::Arm64}, {}, {}};
    config.catalog.add("DstSDK", DST_SDK_ANDROID_CONTRACT_DIGEST, generated::symbols(), dst_sdk_import);
    config.options.platform = "android64";
    const char *list = std::getenv("DST_SDK_ANDROID_MODULES");
    std::istringstream paths(list ? list : "");
    for (std::string path; std::getline(paths, path, ':');)
        if (!path.empty()) config.options.files.emplace_back(path);
    if (config.options.files.empty()) throw std::runtime_error("no Android SDK modules configured");
    elf::configure(config, android_sdk::resident("libDontStarve.so"), android_sdk::resident, android_sdk::game_symbol);
    return config;
}
