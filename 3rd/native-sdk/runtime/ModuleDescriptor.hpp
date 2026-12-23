#pragma once

#include "ModuleTypes.hpp"
#include <stdexcept>
#include <string_view>

namespace native_sdk {
    inline DiscoveredModule decode_module(const std::filesystem::path &path, ModuleInspection image,
                                          const ContractSymbols &catalog) {
        constexpr std::size_t header = 112, record = 128;
        const std::string_view d = image.descriptor;
        if (d.size() < header + record || (d.size() - header) % record)
            throw std::runtime_error("expected one SDK descriptor v6 section");
        const char os = image.format == PluginFormat::Pe ? 1 : image.format == PluginFormat::Elf ? 2 : 3;
        if (d.substr(0, 11) != std::string_view("NATSDK\x06\x70\x80\x01\x00", 11) ||
            d[11] != os || d[12] != static_cast<char>(image.architecture) || d[13] != (os == 1 ? 1 : 2) ||
            d[14] != 0 || static_cast<unsigned char>(d[15]) > 2)
            throw std::runtime_error("incompatible SDK descriptor");
        if (image.legacy) throw std::runtime_error("legacy plugin entrypoint in SDK module");
        if (image.initialize != image.shutdown) throw std::runtime_error("SDK lifecycle entrypoint mismatch");
        DiscoveredModule result{};
        result.path = path;
        result.file_sha256 = std::move(image.file_sha256);
        result.format = image.format;
        result.architecture = image.architecture;
        result.plugin_lifecycle = image.initialize;
        const bool automatic = d[15] == 1 || (d[15] == 2 && result.plugin_lifecycle);
        result.startup = automatic ? StartupPolicy::Automatic : StartupPolicy::OnDemand;
        auto field = [](std::string_view value) {
            const auto end = value.find('\0');
            constexpr std::string_view allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-";
            if (!end || end == value.npos || value.find_first_not_of('\0', end) != value.npos ||
                value.substr(0, end).find_first_not_of(allowed) != value.npos)
                throw std::runtime_error("invalid SDK descriptor field");
            return value.substr(0, end);
        };
        result.id = field(d.substr(16, 64));
        result.version = field(d.substr(80, 32));
        for (auto pos = header; pos < d.size(); pos += record) {
            const std::string id(field(d.substr(pos, 64)));
            const auto digest = d.substr(pos + 64, 64);
            if (digest.find_first_not_of("0123456789abcdef") != digest.npos)
                throw std::runtime_error("invalid SDK contract digest");
            if (!result.contracts.emplace(id, digest).second)
                throw std::runtime_error("duplicate SDK contract");
            if (!catalog.ids.contains(id))
                throw std::runtime_error("unknown SDK contract: " + id);
        }
        auto validate = [&](const auto &names) {
            for (const auto &name: names) {
                const auto owner = catalog.owners.find(name);
                if (owner == catalog.owners.end())
                    throw std::runtime_error("unknown SDK symbol: " + name);
                if (!result.contracts.contains(owner->second))
                    throw std::runtime_error("undeclared SDK symbol: " + name);
            }
        };
        validate(image.symbols.imports);
        validate(image.symbols.exports);
        result.symbols = std::move(image.symbols);
        return result;
    }
}// namespace native_sdk
