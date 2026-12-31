#pragma once

#include "ModuleTypes.hpp"

#include <frida-gum.h>

#include <exception>
#include <fstream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <type_traits>

namespace native_sdk::gum {
    inline std::string read_file(const std::filesystem::path &path) {
        if (path.native().find(std::filesystem::path::value_type{}) != path.native().npos)
            throw std::invalid_argument("invalid plugin path");
        std::ifstream input(path, std::ios::binary);
        if (!input) throw std::runtime_error("cannot open SDK module");
        return {std::istreambuf_iterator<char>(input), {}};
    }

    template<class Open>
    auto open_module(Open open) {
        GError *error = nullptr;
        auto *module = open(&error);
        std::unique_ptr<GError, decltype(&g_error_free)> reason(error, g_error_free);
        if (!module) throw std::runtime_error(reason ? reason->message : "cannot inspect plugin");
        return std::unique_ptr<std::remove_pointer_t<decltype(module)>, decltype(&g_object_unref)>(module, g_object_unref);
    }

    // The caller retains the immutable file snapshot until all parsers are destroyed.
    class Image {
        std::unique_ptr<GBytes, decltype(&g_bytes_unref)> blob;

    public:
        explicit Image(std::string_view bytes) : blob(g_bytes_new_static(bytes.data(), bytes.size()), g_bytes_unref) {}

        std::string sha256() const {
            std::unique_ptr<gchar, decltype(&g_free)> hash(g_compute_checksum_for_bytes(G_CHECKSUM_SHA256, blob.get()), g_free);
            if (!hash) throw std::runtime_error("cannot hash SDK module");
            return hash.get();
        }

        auto elf() const {
            return open_module([&](GError **error) { return gum_elf_module_new_from_blob(blob.get(), error); });
        }
        auto pe() const {
            return open_module([&](GError **error) { return gum_pe_module_new_from_blob(blob.get(), error); });
        }
        auto macho(ModuleArch arch) const {
            return open_module([&](GError **error) {
                return gum_macho_module_new_from_blob(blob.get(), arch == ModuleArch::Arm64 ? GUM_CPU_ARM64 : GUM_CPU_AMD64,
                                                      GUM_PTRAUTH_UNSUPPORTED, GUM_MACHO_MODULE_FLAGS_NONE, error);
            });
        }
    };

    inline ModuleArch elf_architecture(GumElfModule *elf) {
        if (gum_elf_module_get_etype(elf) != GUM_ELF_DYN || gum_elf_module_get_interpreter(elf) ||
            gum_elf_module_get_pointer_size(elf) != 8 || gum_elf_module_get_byte_order(elf) != G_LITTLE_ENDIAN)
            throw std::runtime_error("expected a little-endian ELF64 shared object");
        switch (gum_elf_module_get_machine(elf)) {
            case GUM_ELF_MACHINE_AARCH64: return ModuleArch::Arm64;
            case GUM_ELF_MACHINE_X86_64: return ModuleArch::X64;
            default: throw std::runtime_error("unsupported ELF architecture");
        }
    }

    // Never unwind C++ exceptions through Gum's C callbacks.
    template<class Module, class Details, class Visit>
    void enumerate(Module *module, void (*walk)(Module *, gboolean (*)(const Details *, gpointer), gpointer), Visit visit) {
        struct Context {
            Visit &visitor;
            std::exception_ptr error;
        } context{visit, {}};
        walk(module, [](const Details *item, gpointer data) -> gboolean {
            auto &ctx = *static_cast<Context *>(data);
            try {
                ctx.visitor(*item);
                return TRUE;
            } catch (...) {
                ctx.error = std::current_exception();
                return FALSE;
            }
        }, &context);
        if (context.error) std::rethrow_exception(context.error);
    }
}// namespace native_sdk::gum
