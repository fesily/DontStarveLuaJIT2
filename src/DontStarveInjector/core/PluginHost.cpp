#include "PluginHost.hpp"

#include "PluginServiceGraph.hpp"
#include "PluginServices.hpp"
#if defined(DS_NATIVE_SDK_HOST_ENABLED)
#  include "NativeModuleHost.hpp"
#  include "PackagedModule.hpp"
#  include "PluginPath.hpp"
#  include "PluginServiceManifest.hpp"
#  include "util/PathText.hpp"
#  include <fstream>
#  include <iterator>
#endif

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

#if defined(DS_NATIVE_SDK_HOST_ENABLED)
#if defined(_WIN32)
constexpr const char *kProviderExtensions[] = {".dll"};
#elif defined(__APPLE__)
constexpr const char *kProviderExtensions[] = {".dylib", ".so"};
#else
constexpr const char *kProviderExtensions[] = {".so"};
#endif

// Absent entries come back from ExternalPackFs as not_found / component_missing /
// root_open_failed; everything else is a security/containment rejection.
bool provider_probe_missing(const std::string &reason) {
    return reason == "not_found" || reason == "component_missing" ||
           reason == "root_open_failed";
}

std::filesystem::path provider_file_key(const std::filesystem::path &path) {
    std::error_code ec;
    const auto resolved = std::filesystem::weakly_canonical(path, ec);
    return ec ? path.lexically_normal() : resolved;
}
#endif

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

#if defined(DS_NATIVE_SDK_HOST_ENABLED)
bool PluginHost::publish_native_module_service(const std::string &module_id, const char *name,
                                               const GiType *types, size_t count, void *fn,
                                               ds_plugin_invoke_fn invoke) {
    if (!name || !types || count < 1 || count > kGiMaxTypes || !fn) return false;
    const auto it = entries_.find(module_id);
    if (it == entries_.end() || !it->second.spec.info.native) return false;
    const auto &manifest = *it->second.spec.info.native;
    if (std::ranges::find(manifest.provides_services, name) == manifest.provides_services.end())
        return false;
    const bool expose = std::ranges::find(manifest.provides_lua_services, name) !=
                        manifest.provides_lua_services.end();
    if (expose && types[0] != GiType::LuaCFunction && !invoke) return false;
    std::vector<NativeModuleServicePublication> publications{
        {name, types, count, fn, invoke}};
    std::vector<std::string> lua_exports;
    if (expose) lua_exports.emplace_back(name);
    return ds::plugin::commit_native_module_publications(publications, lua_exports);
}

bool PluginHost::publish_native_module_services(
    const std::string &module_id,
    const std::vector<NativeModuleServicePublication> &publications) {
    const auto it = entries_.find(module_id);
    if (it == entries_.end() || !it->second.spec.info.native) return false;
    const auto &manifest = *it->second.spec.info.native;
    std::set<std::string> declared(manifest.provides_services.begin(),
                                   manifest.provides_services.end());
    std::set<std::string> seen;
    std::vector<std::string> lua_exports;
    for (const auto &pub : publications) {
        if (!pub.name || !pub.name[0] || !pub.types || pub.count < 1 ||
            pub.count > kGiMaxTypes || !pub.fn) return false;
        if (!seen.emplace(pub.name).second) return false;
        if (!declared.contains(pub.name)) return false;
        const bool expose = std::ranges::find(manifest.provides_lua_services, pub.name) !=
                            manifest.provides_lua_services.end();
        if (expose && pub.types[0] != GiType::LuaCFunction && !pub.invoke) return false;
        if (expose) lua_exports.emplace_back(pub.name);
    }
    if (seen != declared) return false;
    return ds::plugin::commit_native_module_publications(publications, lua_exports);
}

std::map<std::string, const ConfigView *> PluginHost::native_sdk_module_configs() const {
    std::map<std::string, const ConfigView *> result;
    for (const auto &[id, entry] : entries_) {
        if (entry.spec.info.native) result.emplace(id, &entry.spec.config);
    }
    return result;
}
#endif

LoadResult PluginHost::activate_native(bool is_client, const NativeLoader &load) {
#if defined(DS_NATIVE_SDK_HOST_ENABLED)
    if (native_sdk_starter_ && native_sdk_host_) {
        auto &result = activation_.emplace();
        std::set<std::string> roots;
        std::map<std::string, native_sdk::host::ModulePolicy> policies;
        std::vector<std::filesystem::path> files;
        std::set<std::filesystem::path> seen_files;
        const auto add_file = [&](const std::filesystem::path &path) {
            if (seen_files.insert(provider_file_key(path)).second) {
                files.push_back(path);
            }
        };
        for (auto &[id, entry] : entries_) {
            const auto &spec = entry.spec;
            if (!spec.info.native || spec.module.empty()) continue;
            const auto &manifest = *spec.info.native;
            if (manifest.enabled_by) {
                const auto option = spec.config.find(*manifest.enabled_by);
                if (option == spec.config.end() || option->second.type != ConfigValueType::Bool ||
                    !option->second.b) {
                    entry.status = PluginStatus::Disabled;
                    continue;
                }
            }
            std::filesystem::path module = spec.module;
            if (module.extension() == ".pkg") {
                module.replace_extension();
            }
            (void)ds::packaged::exists_or_materialize(module);
            add_file(module);
            roots.insert(id);
            native_sdk::host::ModulePolicy policy;
            policy.enabled = true;
            policy.provides_services = manifest.provides_services;
            policy.requires_services = manifest.requires_services;
            policy.sdk_exports_require_start = true;
            policies.emplace(id, std::move(policy));

            // Providers are co-located beside their owning plugin (or in an
            // external plugin's mod root). Nothing is scanned from a legacy
            // Mod/sdk directory; every file must be declared and must resolve
            // inside package_dir without following a symlink or reparse point.
            const std::filesystem::path package_dir =
                !spec.root.empty() ? spec.root : module.parent_path();
            const std::string entry_stem = ds::util::path_to_utf8(module.stem());
            for (const auto &provider_name : manifest.providers) {
                const auto reject_provider = [&](const std::string &reason) {
                    std::fprintf(stderr,
                                 "[native-sdk] plugin %s: declared provider '%s' rejected (%s)\n",
                                 id.c_str(), provider_name.c_str(), reason.c_str());
                };
                if (!provider_module_name_is_safe(provider_name)) {
                    reject_provider("invalid_name");
                    continue;
                }
                if (provider_name == entry_stem) {
                    reject_provider("entry_module");
                    continue;
                }
                bool collected = false;
                bool rejected = false;
                for (const char *ext : kProviderExtensions) {
                    const std::string canonical_name = provider_name + ext;
                    const std::string twin_name =
                        canonical_name + ds::packaged::kPackageSuffix;
                    std::string twin_reason;
                    if (external_pack_file_is_regular(package_dir, twin_name, &twin_reason,
                                                      &spec.root_id)) {
                        std::string canonical_reason;
                        const bool canonical_regular = external_pack_file_is_regular(
                            package_dir, canonical_name, &canonical_reason, &spec.root_id);
                        if (!canonical_regular &&
                            !provider_probe_missing(canonical_reason)) {
                            reject_provider(canonical_reason);
                            rejected = true;
                            break;
                        }
                        const auto canonical_path =
                            package_dir / util::path_from_utf8(canonical_name);
                        if (!ds::packaged::materialize_in_root(
                                    package_dir, util::path_from_utf8(canonical_name),
                                    &spec.root_id)) {
                            reject_provider("materialize_failed");
                            rejected = true;
                            break;
                        }
                        std::string verify_reason;
                        if (!external_pack_file_is_regular(package_dir, canonical_name,
                                                           &verify_reason, &spec.root_id)) {
                            reject_provider(verify_reason.empty() ? "materialize_failed"
                                                                  : verify_reason);
                            rejected = true;
                            break;
                        }
                        add_file(canonical_path);
                        collected = true;
                        break;
                    }
                    if (!provider_probe_missing(twin_reason)) {
                        reject_provider(twin_reason);
                        rejected = true;
                        break;
                    }
                    std::string canonical_reason;
                    if (external_pack_file_is_regular(package_dir, canonical_name,
                                                      &canonical_reason, &spec.root_id)) {
                        add_file(package_dir / util::path_from_utf8(canonical_name));
                        collected = true;
                        break;
                    }
                    if (!provider_probe_missing(canonical_reason)) {
                        reject_provider(canonical_reason);
                        rejected = true;
                        break;
                    }
                }
                if (!collected && !rejected) {
                    std::fprintf(stderr,
                                 "[native-sdk] plugin %s: declared provider '%s' missing in %s\n",
                                 id.c_str(), provider_name.c_str(),
                                 ds::util::path_to_utf8(package_dir).c_str());
                }
            }
        }
        set_native_sdk_policies(std::move(policies));
        std::set<std::string> available{"ds_lua_puc51_dump"};
        set_native_sdk_available_services(std::move(available));
        std::string detail;
        const bool started = native_sdk_starter_(is_client, files, roots, detail);
        if (!started) {
            std::fprintf(stderr, "[native-sdk] startup failed: %s (files=%zu roots=%zu)\n",
                         detail.c_str(), files.size(), roots.size());
            for (const auto &f : files)
                std::fprintf(stderr, "[native-sdk] candidate: %s\n",
                             ds::util::path_to_utf8(f).c_str());
            if (const auto *rt = native_sdk_host_->runtime()) {
                for (const auto &[p, why] : rt->rejected())
                    std::fprintf(stderr, "[native-sdk] rejected %s: %s\n",
                                 ds::util::path_to_utf8(p).c_str(), why.c_str());
                for (const auto &[id, why] : rt->excluded())
                    std::fprintf(stderr, "[native-sdk] excluded %s: %s\n", id.c_str(), why.detail.c_str());
                for (const auto &[id, why] : rt->failures())
                    std::fprintf(stderr, "[native-sdk] failure %s: %s\n", id.c_str(), why.detail.c_str());
            }
            std::fflush(stderr);
        }
        const auto *runtime = native_sdk_host_->runtime();
        const auto *plan = native_sdk_host_->plan();
        for (const auto &id : roots) {
            auto &entry = entries_.at(id);
            const bool failed = native_sdk_host_->module_failed(id);
            if (failed) {
                entry.status = PluginStatus::Failed;
                result.ok = false;
            } else {
                entry.status = PluginStatus::Loaded;
            }
        }
        if (plan) {
            for (const auto &id : plan->startup_order()) result.loaded_order.push_back(id);
            for (const auto &module : plan->links().modules) {
                // Only modules reachable from a surviving root are loaded. The link
                // plan also carries unmapped virtual query consumers (the synthetic
                // injector.host service lookup); reporting those when zero real
                // roots survive would claim a load that never happened.
                if (!plan->initial().contains(module.consumer)) continue;
                if (std::ranges::find(result.loaded_order, module.consumer) == result.loaded_order.end())
                    result.loaded_order.push_back(module.consumer);
            }
        } else if (native_sdk_host_) {
            for (const auto &id : roots) {
                if (!native_sdk_host_->module_failed(id)) result.loaded_order.push_back(id);
            }
        }
        if (!started) result.ok = false;
        return result;
    }
#endif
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

 const ConfigView *PluginHost::package_config(std::string_view id) const {
    const auto it = entries_.find(id);
    return it == entries_.end() ? nullptr : &it->second.spec.config;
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
