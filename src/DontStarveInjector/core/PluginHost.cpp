#include "PluginHost.hpp"

#include "PluginServiceGraph.hpp"
#include "PluginServices.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace ds::plugin {
namespace {

bool provider_well_formed(const ds::sig::ProviderV1 *provider) {
    return provider && provider->struct_size == sizeof(ds::sig::ProviderV1) &&
           provider->interface_version == ds::sig::kProviderInterfaceVersion &&
           provider->entry_count && provider->entry_at && provider->get_cached &&
           provider->extract_from_file && provider->resolve &&
           provider->entry_count(provider->self) != 0;
}

bool matching_name(const ds::sig::EntryView &entry, const ds::sig::ProviderV1 &provider,
                   uint32_t count) {
    for (uint32_t i = 0; i < count; ++i) {
        ds::sig::EntryView candidate{};
        if (provider.entry_at(provider.self, i, &candidate) &&
            std::strcmp(entry.name, candidate.name) == 0 &&
            ds::sig::masks_overlap(entry.platform_mask, candidate.platform_mask)) {
            return true;
        }
    }
    return false;
}

} // namespace

bool PluginHost::register_package(PluginPackageSpec spec) {
    if (activation_ || !spec.info.ok || spec.info.plugin_id.empty()) {
        return false;
    }
    const auto id = spec.info.plugin_id;
    return entries_.try_emplace(id, Entry{.spec = std::move(spec)}).second;
}

bool PluginHost::begin_module_registration(std::string_view id) {
    const auto it = entries_.find(id);
    if (registration_ || it == entries_.end() || !it->second.spec.info.native ||
        it->second.status != PluginStatus::Registered || it->second.start) {
        return false;
    }
    registration_.emplace(Registration{.entry = &it->second});
    return true;
}

bool PluginHost::register_service(const char *name, const GiType *types, size_t ntypes,
                                  void *fn, ds_plugin_invoke_fn invoke) {
    if (!registration_) {
        return false;
    }
    auto &registration = *registration_;
    const auto &manifest = *registration.entry->spec.info.native;
    if (!name || !types || ntypes < 1 || ntypes > kGiMaxTypes || !fn ||
        std::ranges::find(manifest.provides_services, name) == manifest.provides_services.end() ||
        lookup_service(name) ||
        std::ranges::any_of(registration.services,
                           [&](const auto &entry) { return entry.name == name; })) {
        registration.rejected = true;
        return false;
    }
    const auto &lua_services = manifest.provides_lua_services;
    const bool expose_to_lua = std::ranges::find(lua_services, name) != lua_services.end();
    if (expose_to_lua && ((types[0] != GiType::LuaCFunction && !invoke) ||
                          game_injector_export_exists(name))) {
        registration.rejected = true;
        return false;
    }
    registration.services.push_back({name, {types, types + ntypes}, fn, invoke, expose_to_lua});
    return true;
}

bool PluginHost::register_signature_provider(const ds::sig::ProviderV1 *provider) {
    if (!registration_ || !provider_well_formed(provider)) {
        return false;
    }
    const auto &pending = registration_->providers;
    const auto count = provider->entry_count(provider->self);
    for (uint32_t i = 0; i < count; ++i) {
        ds::sig::EntryView entry{};
        const auto overlaps = [&](const ds::sig::ProviderV1 &other) {
            return matching_name(entry, other, other.entry_count(other.self));
        };
        if (!provider->entry_at(provider->self, i, &entry) ||
            !entry.name[0] || !entry.owner[0] ||
            matching_name(entry, *provider, i) ||
            std::ranges::any_of(providers_, overlaps) || std::ranges::any_of(pending, overlaps)) {
            return false;
        }
    }
    registration_->providers.push_back(*provider);
    return true;
}

bool PluginHost::publish_module_registration(NativeStart start) {
    if (!registration_) {
        return false;
    }
    auto registration = std::move(*registration_);
    registration_.reset();
    auto &entry = *registration.entry;
    if (!start || registration.rejected ||
        registration.services.size() != entry.spec.info.native->provides_services.size()) {
        return false;
    }
    for (const auto &provider : registration.providers) {
        providers_.push_back(provider);
        if (provider_sink_) {
            provider_sink_(&providers_.back());
        }
    }
    entry.start = std::move(start);
    entry.services = std::move(registration.services);
    return true;
}

void PluginHost::discard_module_registration() {
    registration_.reset();
}

void PluginHost::set_provider_sink(std::function<void(const ds::sig::ProviderV1 *)> sink) {
    provider_sink_ = std::move(sink);
}

LoadResult PluginHost::activate_native(bool is_client, const NativeLoader &load) {
    if (activation_) {
        return *activation_;
    }
    auto &result = activation_.emplace();
    std::vector<ServiceGraphEntry> candidates;
    std::set<std::string> reserved;
    for (auto &[id, entry] : entries_) {
        const auto &spec = entry.spec;
        if (!spec.info.native || spec.module.empty()) {
            continue;
        }
        const auto &manifest = *spec.info.native;
        if (manifest.enabled_by) {
            const auto option = spec.config.find(*manifest.enabled_by);
            if (option == spec.config.end() || option->second.type != ConfigValueType::Bool ||
                !option->second.b) {
                entry.status = PluginStatus::Disabled;
                continue;
            }
        }
        candidates.push_back({id, &manifest.provides_services, &manifest.requires_services});
        for (const auto &name : manifest.provides_services) {
            if (lookup_service(name) || game_injector_export_exists(name.c_str())) {
                reserved.insert(name);
            }
        }
    }

    const auto order = order_service_entries(candidates, reserved);
    const auto fail = [&](const std::string &id, const std::string &reason) {
        std::fprintf(stderr, "[plugin] native %s: %s\n", id.c_str(), reason.c_str());
        entries_.at(id).status = PluginStatus::Failed;
        result.ok = false;
    };
    for (const auto &[id, detail] : order.conflicts) {
        fail(id, detail);
    }
    for (const auto &id : order.blocked) {
        fail(id, "service dependency cycle or blocked by cycle");
    }
    for (const auto &id : order.ready) {
        auto &entry = entries_.at(id);
        const auto &required = entry.spec.info.native->requires_services;
        const auto missing = std::ranges::find_if(required, [](const auto &service) {
            return lookup_service(service) == nullptr;
        });
        if (missing != required.end()) {
            fail(id, "required service unavailable: " + *missing);
            continue;
        }
        std::string detail;
        if (!entry.start && (!load(entry.spec, detail) || !entry.start)) {
            fail(id, detail.empty() ? "module registration failed" : detail);
            continue;
        }
        const PluginContext ctx{.is_client = is_client, .config = &entry.spec.config,
                                .required_services = &required};
        if (!entry.start(ctx, detail)) {
            fail(id, detail.empty() ? "plugin startup failed" : detail);
            continue;
        }
        for (const auto &service : entry.services) {
            if (!ds::plugin::register_service(service.name, service.types.data(),
                                              service.types.size(), service.fn) ||
                (service.expose_to_lua && !register_game_injector_export(
                    service.name.c_str(), service.types.data(), service.types.size(),
                    service.fn, service.invoke))) {
                std::fprintf(stderr, "[plugin] %s: failed to publish %s after startup\n",
                             id.c_str(), service.name.c_str());
                std::exit(EXIT_FAILURE);
            }
        }
        entry.services.clear();
        entry.status = PluginStatus::Loaded;
        result.loaded_order.push_back(id);
    }
    return result;
}

std::optional<PluginPackageSpec> PluginHost::package(std::string_view id) const {
    const auto it = entries_.find(id);
    return it == entries_.end() ? std::nullopt : std::optional{it->second.spec};
}

std::vector<std::string> PluginHost::package_ids() const {
    std::vector<std::string> ids;
    ids.reserve(entries_.size());
    for (const auto &[id, entry] : entries_) {
        ids.push_back(id);
    }
    return ids;
}

PluginStatus PluginHost::status(std::string_view id) const {
    const auto it = entries_.find(id);
    return it == entries_.end() ? PluginStatus::Failed : it->second.status;
}

} // namespace ds::plugin
