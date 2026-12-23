#include "GumElf.hpp"
#include "GumImage.hpp"

#include <algorithm>
#include <cstring>
#include <dlfcn.h>

namespace native_sdk::elf {
    using namespace native_sdk::host;

    static void *entry(void *handle, ModuleArch arch, const ResidentImage &owner, const char *name) {
        void *address = dlsym(handle, name);
        const auto pc = reinterpret_cast<std::uintptr_t>(address);
        const auto base = reinterpret_cast<std::uintptr_t>(owner.base);
        if (address && (pc < base || !executable_target(arch, {owner.base, owner.size}, owner.executable, pc - base)))
            throw std::runtime_error(std::string("unexpected lifecycle owner: ") + name);
        return address;
    }

    void configure(LoaderConfig &config, const ResidentImage &game, FindResident resident, LookupSymbol lookup) {
        if (!resident || config.catalog.target.format != PluginFormat::Elf)
            throw std::invalid_argument("expected ELF target and resident image lookup");
        const auto arch = config.catalog.target.architecture;
        auto &backend = config.backend;
        if (game.base) {
            backend.native.bytes = {game.base, game.size};
            backend.native.executable = game.executable;
            backend.native.readable = game.readable;
            backend.bindings.insert(BindingCapability::Native);
            backend.bindings.insert(BindingCapability::Data);
            backend.bindings.insert(BindingCapability::FieldOffset);
            if (lookup) backend.native.callbacks.lookup_symbol = [lookup, game](Image image, std::string_view name) {
                std::vector<Position> result;
                if (image.data() != game.base || image.size() != game.size || name.find('\0') != name.npos) return result;
                const auto pc = reinterpret_cast<std::uintptr_t>(lookup(std::string(name).c_str()));
                const auto base = reinterpret_cast<std::uintptr_t>(game.base);
                if (pc >= base && pc - base < game.size) result.push_back(pc - base);
                return result;
            };
        }
        auto images = std::make_shared<std::map<std::filesystem::path, ModuleImage>>();
        backend.inspect = [images](const std::filesystem::path &path, const ContractSymbols *symbols) {
            ModuleImage image{};
            image.bytes = gum::read_file(path);
            image.soname = path.filename().string();
            const ContractSymbols empty;
            auto facts = inspect(image, symbols ? *symbols : empty);
            images->insert_or_assign(path, std::move(image));
            return facts;
        };
        backend.map = [images](const ApprovedModule &module) {
            const auto &path = module.image().path;
            auto &image = images->at(path);
            if (gum::read_file(path) != image.bytes) throw std::runtime_error("module changed after inspection");
            image.handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
            if (!image.handle) {
                const auto *message = dlerror();
                throw std::runtime_error(message ? message : "dlopen failed");
            }
        };
        backend.link = [images, game, resident, arch](const ApprovedModule &module) {
            auto &image = images->at(module.image().path);
            const auto owner = resident(image.soname);
            for (const auto &section: image.identity) {
                const bool readable = std::any_of(owner.readable.begin(), owner.readable.end(), [&](auto range) {
                    return range.end <= owner.size && section.address >= range.begin && section.address < range.end &&
                           section.size <= range.end - section.address;
                });
                if (!owner.base || !readable || image.bytes.empty() ||
                    std::memcmp(owner.base + section.address, image.bytes.data() + section.offset, section.size))
                    throw std::runtime_error("resident ELF differs from inspected " + section.name);
            }
            std::string{}.swap(image.bytes);
            ModuleEntrypoints entries{reinterpret_cast<bool (*)()>(entry(image.handle, arch, owner, "NativeModuleInitialize")),
                                      reinterpret_cast<void (*)()>(entry(image.handle, arch, owner, "NativeModuleShutdown"))};
            if (!module.links().imports.empty()) bind_native(arch, module.links(), image.slots, owner, game);
            return entries;
        };
    }
}// namespace native_sdk::elf
