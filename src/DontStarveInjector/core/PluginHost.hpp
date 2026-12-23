#pragma once

#include "ExternalPackFs.hpp"
#include "GameInjectorLuaRegistry.hpp"
#include "PluginModinfo.hpp"
#include "SignatureProvider.hpp"

#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#if defined(DS_PLUGIN_HOST_STATIC)
#  define DS_PLUGIN_HOST_API
#else
#  define DS_PLUGIN_HOST_API DS_INJECTOR_CXX_API
#endif

namespace ds::plugin {

class NativeModuleHost;

struct PluginPackageSpec {
    PluginModinfo info;
    std::filesystem::path root;
    std::string stem;
    std::string owner_modname;
    std::filesystem::path module;
    std::filesystem::path lua_entry;
    ConfigView config;
    bool external = false;
    PackRootIdentity root_id{};
};

struct LoadResult {
    std::vector<std::string> loaded_order;
    bool ok = true;
};

class PluginHost {
public:
    using NativeLoader = std::function<bool(const PluginPackageSpec &, std::string &)>;
    using NativeStart = std::function<bool(const PluginContext &, std::string &)>;

    bool register_package(PluginPackageSpec spec);
    LoadResult activate_native(bool is_client, const NativeLoader &load);

    bool begin_module_registration(std::string_view id);
    bool register_service(const char *name, const GiType *types, size_t ntypes, void *fn,
                          ds_plugin_invoke_fn invoke = nullptr);
    bool register_signature_provider(const ds::sig::ProviderV1 *provider);
    bool publish_module_registration(NativeStart start);
    void discard_module_registration();
    void set_provider_sink(std::function<void(const ds::sig::ProviderV1 *)> sink);
    size_t signature_provider_count() const { return providers_.size(); }

    DS_PLUGIN_HOST_API std::optional<PluginPackageSpec> package(std::string_view id) const;
    DS_PLUGIN_HOST_API std::vector<std::string> package_ids() const;
    DS_PLUGIN_HOST_API PluginStatus status(std::string_view id) const;

    using NativeSdkStarter = std::function<bool(
        bool is_client, const std::vector<std::filesystem::path> &files,
        const std::set<std::string> &roots, std::string &detail)>;
    void set_native_sdk_starter(NativeSdkStarter starter) { native_sdk_starter_ = std::move(starter); }
    const NativeSdkStarter &native_sdk_starter() const { return native_sdk_starter_; }
    void set_native_sdk_host(NativeModuleHost *host) { native_sdk_host_ = host; }
    NativeModuleHost *native_sdk_host() const { return native_sdk_host_; }

private:
    struct Service {
        std::string name;
        std::vector<GiType> types;
        void *fn;
        ds_plugin_invoke_fn invoke;
        bool expose_to_lua;
    };
    struct Entry {
        PluginPackageSpec spec;
        PluginStatus status = PluginStatus::Registered;
        NativeStart start;
        std::vector<Service> services;
    };
    struct Registration {
        Entry *entry;
        std::vector<Service> services;
        std::vector<ds::sig::ProviderV1> providers;
        bool rejected = false;
    };

    std::map<std::string, Entry, std::less<>> entries_;
    std::optional<Registration> registration_;
    std::vector<ds::sig::ProviderV1> providers_;
    std::function<void(const ds::sig::ProviderV1 *)> provider_sink_;
    std::optional<LoadResult> activation_;
    NativeSdkStarter native_sdk_starter_;
    NativeModuleHost *native_sdk_host_ = nullptr;
};

} // namespace ds::plugin
