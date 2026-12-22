#include "DataDigest.hpp"
#include "DstBindings.hpp"
#include "GumElf.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>

using namespace native_sdk;
using namespace native_sdk::host;

namespace {
    alignas(8) std::uint8_t game[384]{};
    alignas(8) std::uint8_t consumer[1024 * 1024]{};
    elf::ResidentImage owner{consumer, sizeof(consumer), {}, {{0, sizeof(consumer)}}, {}, {{0, sizeof(consumer)}}};

    void *lookup(const char *symbol) {
        const std::string_view name(symbol);
        if (name == "tick") return game + 32;
        if (name == "tint") return game + 36;
        if (name == "entry") return game + 40;
        if (name == "create") return game + 44;
        if (name == "delete_sim") return game + 48;
        if (name == "destroy_sim" || name == "destroy_base") return game + 52;
        if (name == "label") return game + 199;
        if (name == "current_object") return game + 128;
        if (name == "table") return game + 160;
        if (name == "name3") return game + 136;
        if (name == "name6") return game + 144;
        if (name == "delete3") return game + 56;
        if (name == "delete6") return game + 60;
        if (name == "thunk3") return game + 64;
        if (name == "thunk6") return game + 68;
        if (name == "map_count") return game + 72;
        if (name == "bool_table") return game + 208;
        if (name == "int_table") return game + 304;
        if (name == "partial_table") return game + 336;
        return nullptr;
    }
}

int main(int argc, char **argv) {
    if (argc != 3) return 1;
    const bool mixed = std::string_view(argv[2]) == "mixed";
    LoaderConfig config{{PluginFormat::Elf, ModuleArch::Arm64}, {}, {}};
    const auto &table = generated::symbols();
    config.catalog.add("DataSDK", DATA_DIGEST, table);
    config.options.platform = "android64";
    config.options.files = {argv[1]};
    elf::configure(config, {game, sizeof(game), {{32, 76}}, {}, {}, {{128, 200}, {208, 384}}},
                   [](const std::filesystem::path &) { return owner; }, lookup);

    std::ifstream file(argv[1], std::ios::binary);
    elf::ModuleImage image{};
    image.bytes.assign(std::istreambuf_iterator<char>(file), {});
    elf::inspect(image, config.catalog.symbols);
    if (image.slots.size() != (mixed ? 21 : 3)) return 2;
    if (image.slots.contains(table.at("Simulation::Simulation(int)[C2]").link_name)) return 16;
    auto slot = [&](const char *key) {
        return image.slots.at(table.at(key).link_name).at(0);
    };
    const auto current = slot("current");
    const auto vtable = slot("Simulation::vtable");
    if (mixed) {
        // A function call relocation must not be accepted as a data import.
        auto mismatch = config.catalog.symbols;
        mismatch.globals.insert(table.at("Tick()").link_name);
        try {
            elf::ModuleImage bad{};
            bad.bytes = image.bytes;
            elf::inspect(bad, mismatch);
            return 10;
        } catch (const std::runtime_error &) {}
    }
    const auto rela = std::find_if(image.identity.begin(), image.identity.end(),
                                   [](const auto &s) { return s.name == ".rela.dyn"; });
    if (rela == image.identity.end()) return 11;
    for (auto field: {0, 8, 16}) {
        elf::ModuleImage bad{};
        bad.bytes = image.bytes;
        bad.bytes.at(rela->offset + field) ^= 1; // Misaligned slot, wrong relocation type, nonzero addend.
        try {
            elf::inspect(bad, config.catalog.symbols);
            return 3;
        } catch (const std::runtime_error &) {}
    }

    // Model the resident LOAD segments without executing guest instructions.
    for (const auto &s: image.identity) {
        if (s.address >= sizeof(consumer) || s.size > sizeof(consumer) - s.address) return 4;
        std::memcpy(consumer + s.address, image.bytes.data() + s.offset, s.size);
    }
    unsigned mapped = 0;
    config.backend.map = [&](const ApprovedModule &) { ++mapped; };
    auto runtime = [&] { return ModuleRuntime(config.catalog, config.options, config.backend); };
    const auto before = std::vector<std::uint8_t>(std::begin(consumer), std::end(consumer));
    constexpr auto id = "example.android.data";
    if (mixed) {
        auto missing = config.catalog;
        missing.table.at("Simulation::~Simulation()[D1]").rules.clear();
        if (!ModuleRuntime(missing, config.options, config.backend).excluded().contains(id)) return 17;
        config.backend.native.executable.front().end = 40;
        if (!runtime().excluded().contains(id)) return 14;
        config.backend.native.executable.front().end = 76;
        config.backend.native.supports_call = [](const Signature &s) { return !s.address_only; };
    }
    config.backend.native.readable.front().end = 199; // Last byte of the table is missing.
    auto truncated = runtime();
    if (!truncated.excluded().contains(id) || !truncated.start() || mapped || !truncated.shutdown()) return 5;
    config.backend.native.readable.front().end = 200;
    auto invalid = config.catalog;
    invalid.table.at("Simulation::count").rules.at("android64").implementation = Offset{3};
    ModuleRuntime unaligned(invalid, config.options, config.backend);
    if (!unaligned.excluded().contains(id) || !unaligned.start() || mapped || !unaligned.shutdown()) return 12;
    owner.relro = {{current, current + 8}};
    auto protected_data = runtime();
    if (protected_data.start() || !protected_data.failures().at(id).detail.starts_with("invalid or protected") ||
        !protected_data.shutdown() || !std::equal(before.begin(), before.end(), consumer)) return 6;
    owner.relro.clear();
    consumer[rela->address] ^= 1;
    auto changed = runtime();
    if (changed.start() || !changed.failures().at(id).detail.starts_with("resident ELF differs") ||
        !changed.shutdown()) return 7;
    consumer[rela->address] ^= 1;
    auto accepted = runtime();
    if (!accepted.start() || mapped != 3) return 8;
    auto value = [](std::size_t offset) {
        void *address{};
        std::memcpy(&address, consumer + offset, sizeof(address));
        return address;
    };
    if (value(current) != game + 128 || value(vtable) != game + 176 ||
        (mixed && value(slot("Tick()")) != game + 32)) return 9;
    if (mixed && value(slot("Simulation::Tint(Colour,Mode)")) != game + 36) return 19;
    if (mixed && value(slot("Map<RakNet::Replica3*,int,&DataStructures::compare<RakNet::Replica3*>>::count() const")) != game + 72)
        return 21;
    if (mixed && (value(slot("Variable<bool>::vtable")) != game + 208 + 16 ||
                  value(slot("Variable<int>::vtable")) != game + 304 + 16 ||
                  value(slot("Partial<(unsigned char)3>::vtable")) != game + 336 + 16 ||
                  value(slot("Partial<(unsigned char)3>::className")) != game + 136 ||
                  value(slot("Partial<(unsigned char)6>::className")) != game + 144 ||
                  value(slot("Partial<(unsigned char)3>::~Partial()[D0]")) != game + 56 ||
                  value(slot("Partial<(unsigned char)6>::~Partial()[D0]")) != game + 60 ||
                  value(slot("Lunar<Partial<(unsigned char)3>>::thunk(lua_State*)")) != game + 64 ||
                  value(slot("Lunar<Partial<(unsigned char)6>>::thunk(lua_State*)")) != game + 68)) return 20;
    if (mixed && (value(slot("Lunar<Proxy>::thunk")) != game + 40 || value(slot("Proxy::className")) != game + 199))
        return 15;
    if (mixed && (value(slot("Simulation::Simulation(int)[C1]")) != game + 44 ||
                  value(slot("Simulation::~Simulation()[D0]")) != game + 48 ||
                  value(slot("Simulation::~Simulation()[D1]")) != game + 52 ||
                  value(slot("Simulation::~Simulation()[D2]")) != game + 52)) return 18;
    const auto &links = accepted.plan().links().modules.at(0);
    const auto &edge = links.imports.at(table.at("Simulation::count").link_name);
    const auto &field = std::get<FieldTarget>(edge.target);
    if (value(slot("Simulation::count")) != &field.offset || field.offset != 0x240 || !accepted.shutdown()) return 13;
}
