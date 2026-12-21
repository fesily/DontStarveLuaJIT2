#include "ModuleLoader.hpp"
#include "AndroidResident.hpp"
#include "GumElf.hpp"
#ifdef DST_COMPARE_GUM_INSPECTION
#include "GumImports.hpp"
#endif

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>

namespace {
    alignas(8) std::uint8_t game[0x80000]{};
    alignas(8) std::uint8_t consumer[1024 * 1024]{};
    void *target = game + 64;
    bool protected_slot = false;
}

namespace android_sdk {
    ResidentImage resident(const std::filesystem::path &path) {
        if (path == "libDontStarve.so") return {game, sizeof(game), {{32, 128}}, {}, {}, {{128, sizeof(game)}}};
        ResidentImage module{consumer, sizeof(consumer), {}, {{0, sizeof(consumer)}}, {}, {{0, sizeof(consumer)}}};
        if (protected_slot) module.relro = module.writable;
        return module;
    }

    void *game_symbol(const char *name) {
        if (std::strcmp(name, "_ZTV13cConsoleInput") == 0) return game + 128;
        if (std::strcmp(name, "_ZN11cSimulation30GetConsoleEnabledConfigurationEv") == 0) return game + 64;
        if (std::strcmp(name, "_ZN11cCameraInfo10SetMaxDistEf") == 0) return game + 96;
        return std::strcmp(name, "_ZN11btRigidBody10setDampingEff") == 0 ? target : nullptr;
    }
}

static void reject_invalid_elf(const native_sdk::host::LoaderConfig &config, bool native) {
    using namespace native_sdk::elf;
    std::ifstream file(config.options.files.at(0), std::ios::binary);
    ModuleImage original{};
    original.bytes.assign(std::istreambuf_iterator<char>(file), {});
    const auto facts = inspect(original, config.catalog.symbols);
    if (facts.file_sha256.size() != 64) throw std::runtime_error("missing module digest");
#ifdef DST_COMPARE_GUM_INSPECTION
    const auto offline = native_sdk::inspect_module(config.options.files.at(0), &config.catalog.symbols);
    if (offline.file_sha256 != facts.file_sha256 || offline.format != facts.format ||
        offline.architecture != facts.architecture || offline.descriptor != facts.descriptor ||
        offline.symbols.imports != facts.symbols.imports || offline.symbols.exports != facts.symbols.exports ||
        offline.initialize != facts.initialize || offline.shutdown != facts.shutdown || offline.legacy != facts.legacy)
        throw std::runtime_error("offline and loader inspection disagree");
#endif
    ModuleImage altered{};
    altered.bytes = original.bytes;
    if (native) {
        const auto &name = *facts.symbols.imports.begin();
        auto future = name;
        future.replace(future.find("sdk_v1"), 6, "sdk_v9");
        altered.bytes.replace(altered.bytes.find(name), name.size(), future);
        auto scan = native_sdk::host::discover_modules(config.options.files, [&](const auto &, const auto *symbols) {
            return inspect(altered, *symbols);
        }, &config.catalog.symbols);
        if (scan.rejected.at(config.options.files.front()) != "unknown SDK symbol: " + future)
            throw std::runtime_error("unknown SDK ABI was not rejected");
        altered = {};
        altered.bytes = original.bytes;
    }
    for (const auto &section: original.identity) {
        if (native && section.name == ".rela.plt") {
            altered.bytes.at(section.offset + 16) = 1; // Elf64_Rela::r_addend
        } else if (!native && section.name == ".dynsym") {
            for (std::size_t i = 24; i < section.size; i += 24)
                altered.bytes.at(section.offset + i + 5) = 2; // STV_HIDDEN
        }
    }
    try {
        inspect(altered, config.catalog.symbols);
    } catch (const std::runtime_error &error) {
        if (std::string_view(error.what()).starts_with(native ? "unsupported SDK relocation" : "invalid lifecycle export"))
            return;
        throw;
    }
    throw std::runtime_error("accepted invalid ELF metadata");
}

static int native_test() {
    using namespace native_sdk::host;
    using namespace native_sdk;
    constexpr auto id = "example.android.native";
    constexpr auto name = "_ZN3dst6sdk_v111btRigidBody10setDampingEff";
    // The fixture's first LOAD segment maps the descriptor and dynamic tables at file offsets.
    std::ifstream file(std::getenv("DST_SDK_ANDROID_MODULES"), std::ios::binary);
    file.read(reinterpret_cast<char *>(consumer), sizeof(consumer));
    if (!file.eof() || !file.gcount()) return 14;
    const std::vector<std::uint8_t> before(std::begin(consumer), std::end(consumer));
    for (auto address: {static_cast<std::uint8_t *>(nullptr), consumer, game + 8, game + 65, game + 64}) {
        target = address;
        auto config = configure_loader();
        unsigned mapped = 0;
        config.backend.map = [&](const ApprovedModule &) { ++mapped; };
        ModuleRuntime runtime(config.catalog, config.options, config.backend);
        if (!runtime.rejected().empty()) return 5;
        if (address != game + 64) {
            if (!runtime.excluded().contains(id) || !runtime.start() || !runtime.shutdown() || mapped) return 6;
            continue;
        }
        const auto &links = runtime.plan().links().modules.at(0);
        constexpr auto camera = "_ZN3dst6sdk_v111cCameraInfo10SetMaxDistEf";
        if (links.imports.size() != 2 || std::get<NativeTarget>(links.imports.at(name).target).image_offset != 64 ||
            std::get<NativeTarget>(links.imports.at(camera).target).image_offset != 96)
            return 7;
        auto symbol = std::search(std::begin(consumer), std::end(consumer), name, name + std::strlen(name));
        if (symbol == std::end(consumer)) return 15;
        *symbol ^= 1;
        ModuleRuntime changed(config.catalog, config.options, config.backend);
        if (changed.start() || !changed.failures().at(id).detail.starts_with("resident ELF differs") ||
            !changed.shutdown()) return 16;
        *symbol ^= 1;
        mapped = 0;
        protected_slot = true;
        if (runtime.start() || mapped != 1 || runtime.failures().at(id).attempted != ModulePhase::Linked ||
            !runtime.shutdown()) return 8;
        protected_slot = false;
        try {
            elf::bind_native(ModuleArch::Arm64, links, {{name, {8}}, {camera, {12}}}, android_sdk::resident("plugin"),
                                     android_sdk::resident("libDontStarve.so"));
            return 9;
        } catch (const std::runtime_error &) {}
        if (!std::equal(before.begin(), before.end(), consumer)) return 10;

        ModuleRuntime accepted(config.catalog, config.options, config.backend);
        if (!accepted.start() || !accepted.shutdown() || mapped != 2) return 11;
        unsigned bound = 0, cameras = 0;
        for (std::size_t offset = 0; offset < sizeof(consumer); offset += sizeof(void *)) {
            if (!std::memcmp(before.data() + offset, consumer + offset, sizeof(void *))) continue;
            void *value{};
            std::memcpy(&value, consumer + offset, sizeof(value));
            if (value == target) ++bound;
            else if (value == game + 96) ++cameras;
            else if (value) return 12;
        }
        if (bound != 1 || cameras != 1) return 13;
    }
    return 0;
}

int main(int argc, char **argv) {
    using namespace native_sdk::host;
    if (argc < 2 || setenv("DST_SDK_ANDROID_MODULES", argv[1], 1)) return 1;
    auto config = configure_loader();
    reject_invalid_elf(config, argc == 3);
    if (argc == 3) return native_test();
    if (config.options.files != std::vector<std::filesystem::path>{argv[1]} || !config.options.roots.empty()) return 2;
    auto inspect = config.backend.inspect;
    unsigned mapped = 0;
    config.backend.map = [&](const ApprovedModule &) { ++mapped; };
    config.backend.link = [](const ApprovedModule &) {
        return ModuleEntrypoints{[] { return true; }, [] {}};
    };
    for (int variant = 0; variant < 3; ++variant) {
        config.backend.inspect = [&](const auto &file, const auto *symbols) {
            auto facts = inspect(file, symbols);
            if (variant == 1) facts.descriptor.back() = facts.descriptor.back() == 'a' ? 'b' : 'a';
            if (variant == 2) facts.shutdown = false;
            return facts;
        };
        ModuleRuntime runtime(config.catalog, config.options, config.backend);
        constexpr auto id = "example.android.fixture-console";
        if (runtime.plan().initial().contains(id) != (variant == 0) ||
            runtime.excluded().contains(id) != (variant == 1) ||
            runtime.rejected().contains(argv[1]) != (variant == 2)) return 3;
        if (variant == 0) {
            // Data imports share the _ZTV anchor; the function import carries an address reference.
            const auto &imports = runtime.plan().links().modules.at(0).imports;
            auto matches = [&](const char *key, native_sdk::Kind kind, std::size_t offset) {
                return std::any_of(imports.begin(), imports.end(), [&](const auto &item) {
                    const auto &edge = item.second;
                    const auto *address = std::get_if<native_sdk::NativeTarget>(&edge.target);
                    return edge.key == key && edge.kind == kind && address && address->image_offset == offset;
                });
            };
            if (imports.size() != 3 || !matches("cConsoleInput::vtable", native_sdk::Kind::Global, 128 + 0x10) ||
                !matches("g_bLuaIoOpenWriteSandboxed", native_sdk::Kind::Global, 128 + 0x7e1a8) ||
                !matches("cSimulation::GetConsoleEnabledConfiguration()", native_sdk::Kind::Function, 64)) return 17;
        }
        if (!runtime.start() || !runtime.shutdown() || mapped != 1) return 4;
    }
}
