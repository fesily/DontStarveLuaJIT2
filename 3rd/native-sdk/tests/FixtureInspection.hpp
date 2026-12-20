#pragma once

#include "ModuleTypes.hpp"

inline native_sdk::ModuleInspection fixture_image(native_sdk::PluginFormat format, native_sdk::ModuleArch arch,
                                                const std::string &id, const std::string &contract,
                                                const std::string &digest, bool lifecycle = true) {
    using namespace native_sdk;
    ModuleInspection image{};
    image.format = format;
    image.architecture = arch;
    image.initialize = image.shutdown = lifecycle;
    auto &d = image.descriptor;
    d.assign("NATSDK\x06\x70\x80\x01\x00", 11);
    d.resize(240);
    d[11] = format == PluginFormat::Pe ? 1 : format == PluginFormat::Elf ? 2 : 3;
    d[12] = static_cast<char>(arch);
    d[13] = format == PluginFormat::Pe ? 1 : 2;
    id.copy(d.data() + 16, 63);
    d[80] = '1';
    contract.copy(d.data() + 112, 63);
    digest.copy(d.data() + 176, 64);
    return image;
}
