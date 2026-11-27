#include "PluginApply.hpp"
#include "PluginDownloadUrl.hpp"
#include "PluginHash.hpp"
#include "PluginHttp.hpp"
#include "PluginZipExtract.hpp"
#include "util/PathText.hpp"

#include "core/PackagedModule.hpp"
#include "core/PluginModinfo.hpp"
#include "core/PluginModuleAbi.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <cstdio>
#include <fstream>
#include <system_error>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif
namespace ds::plugin_manager {
namespace {

constexpr int kHttpTimeoutMs = 60000;
constexpr int kAutoDirectTimeoutMs = 3000;

std::string github_api_base_from_github_base(std::string_view github_base) {
    // https://github.com → https://api.github.com
    // Custom GHES-style bases: {base}/api/v3 (best-effort; default path is fine for github.com).
    const std::string_view base = trim_trailing_slashes(github_base);
    if (base == "https://github.com" || base == "http://github.com") {
        return "https://api.github.com";
    }
    std::string out(base);
    out.append("/api/v3");
    return out;
}

// Single-segment basename only: reject absolute, drive, `..`, separators, empty.
bool is_single_safe_segment(std::string_view name) {
    if (name.empty() || name == "." || name == "..") {
        return false;
    }
    for (unsigned char c : name) {
        if (c == '/' || c == '\\' || c == '\0') {
            return false;
        }
    }
    if (zip_entry_is_unsafe(name)) {
        return false;
    }
    // Must be one path segment (no separators / nested components).
    return zip_entry_safe_basename(name) == std::string(name);
}

// Single path segment usable as a package directory name.
bool is_safe_segment(std::string_view name) {
    return is_single_safe_segment(name) && name != "." && name != "..";
}

// Workshop layout: the item publishes "<module>.pkg" and the runtime materializes the
// canonical name from it at boot (core/PackagedModule.hpp). The twin is therefore the
// durable install target: a canonical write here would be reverted by the next
// materialize pass, silently losing the update.
std::filesystem::path durable_install_target(const std::filesystem::path &dest) {
    std::filesystem::path twin = dest;
    twin += ".pkg";
    std::error_code ec;
    if (std::filesystem::is_regular_file(twin, ec)) {
        return twin;
    }
    return dest;
}

bool file_looks_locked_or_unwritable(const std::filesystem::path &path) {
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        return false;
    }
    // Try open for write without truncating first via rename probe:
    // open with app mode to check share/lock.
    std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
    if (!f.is_open()) {
        return true;
    }
    return false;
}

bool try_write_bytes(const std::filesystem::path &path, const std::string &bytes, std::string *err) {
    std::error_code ec;
    if (!path.parent_path().empty()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        if (err) {
            *err = "cannot open for write: " + ds::util::path_to_utf8_generic(path);
        }
        return false;
    }
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (!out) {
        if (err) {
            *err = "write failed: " + ds::util::path_to_utf8_generic(path);
        }
        return false;
    }
    return true;
}

// Write sibling temp first; only replace dest after new bytes are durable.
// Never remove a live module before the replacement content exists.
bool copy_file_overwrite(const std::filesystem::path &from, const std::filesystem::path &to,
                         std::string *err) {
    std::error_code ec;
    if (!to.parent_path().empty()) {
        std::filesystem::create_directories(to.parent_path(), ec);
    }

    const auto parent = to.parent_path().empty() ? std::filesystem::path(".") : to.parent_path();
    auto staged = to.filename();
    staged += ".ds_tmp_";
#if defined(_WIN32)
    staged += std::to_string(GetCurrentProcessId());
#else
    staged += std::to_string(static_cast<unsigned>(::getpid()));
#endif
    const auto tmp = parent / staged;

    std::filesystem::remove(tmp, ec);
    ec.clear();
    // Prefer copy so `from` remains available for pending fallback.
    std::filesystem::copy_file(from, tmp, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
        if (err) {
            *err = "temp write failed: " + ds::util::path_to_utf8_generic(from) + " -> " +
                   ds::util::path_to_utf8_generic(tmp) + " (" + ec.message() + ")";
        }
        return false;
    }

    // Publish in one step. Never fall back to an in-place overwrite: a peer boot could
    // LoadLibrary the target while it is half-written. A mapped target simply fails here
    // and the caller routes the whole package to update_pending/.
    if (ds::packaged::atomic_replace(tmp, to)) {
        return true;
    }
    std::error_code rm_ec;
    std::filesystem::remove(tmp, rm_ec);
    if (err) {
        *err = "replace failed (target mapped by another process?): " +
               ds::util::path_to_utf8_generic(to);
    }
    return false;
}


} // namespace

std::string current_platform_key() {
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__)
    return "macos";
#else
    return "linux";
#endif
}

std::optional<std::string> resolve_release_tag(const ds::plugin::PluginPinConfig &cfg,
                                               const char *release_tag_or_null, std::string *err) {
    if (release_tag_or_null && release_tag_or_null[0]) {
        return std::string(release_tag_or_null);
    }
    if (!cfg.release_tag.empty()) {
        return cfg.release_tag;
    }
    if (!cfg.follow_latest) {
        if (err) {
            *err = "resolve_release_tag: no release_tag and follow_latest=false";
        }
        return std::nullopt;
    }

    // GitHub API: GET /repos/{repo}/releases/latest → tag_name
    const std::string api = github_api_base_from_github_base(cfg.github_base) + "/repos/" +
                            cfg.repo + "/releases/latest";
    std::string body;
    std::string http_err;
    if (!http_get_with_proxy(api, cfg.gh_proxy_base, cfg.prefer_proxy, kHttpTimeoutMs, &body,
                             &http_err, kAutoDirectTimeoutMs)) {
        if (err) {
            *err = "resolve_release_tag: " + http_err;
        }
        return std::nullopt;
    }
    try {
        auto j = nlohmann::json::parse(body);
        if (!j.contains("tag_name") || !j["tag_name"].is_string()) {
            if (err) {
                *err = "resolve_release_tag: latest response missing tag_name";
            }
            return std::nullopt;
        }
        return j["tag_name"].get<std::string>();
    } catch (const std::exception &ex) {
        if (err) {
            *err = std::string("resolve_release_tag: parse error: ") + ex.what();
        }
        return std::nullopt;
    }
}

// Release catalogue asset name and format. Schema 2 moved package identity into
// modinfo.lua; the module ABI is part of the contract, so a catalogue built for a
// different ABI is refused outright instead of installing incompatible modules.
constexpr const char *kPluginAssetsAssetName = "plugin-assets.json";
constexpr int kPluginCatalogueSchemaVersion = 2;

bool catalogue_compatible(const nlohmann::json &manifest, std::string *error) {
    auto set_error = [&](const std::string &text) {
        if (error != nullptr) {
            *error = text;
        }
        return false;
    };
    if (!manifest.contains("schema_version") || !manifest["schema_version"].is_number_integer()) {
        return set_error("schema_version missing");
    }
    const int schema = manifest["schema_version"].get<int>();
    if (schema != kPluginCatalogueSchemaVersion) {
        return set_error("schema_version " + std::to_string(schema) + " != " +
                         std::to_string(kPluginCatalogueSchemaVersion));
    }
    if (!manifest.contains("abi_version") || !manifest["abi_version"].is_string()) {
        return set_error("abi_version missing");
    }
    const std::string abi = manifest["abi_version"].get<std::string>();
    if (abi != DS_PLUGIN_ABI_VERSION) {
        return set_error("abi_version " + abi + " != " + DS_PLUGIN_ABI_VERSION);
    }
    return true;
}

std::optional<nlohmann::json> fetch_plugins_manifest(const ds::plugin::PluginPinConfig &cfg,
                                                     std::string_view release_tag,
                                                     std::string *err) {
    if (release_tag.empty()) {
        if (err) {
            *err = "fetch_manifest: empty release_tag";
        }
        return std::nullopt;
    }
    const std::string direct =
        release_asset_url(cfg.github_base, cfg.repo, release_tag, kPluginAssetsAssetName);
    std::string body;
    std::string http_err;
    if (!http_get_with_proxy(direct, cfg.gh_proxy_base, cfg.prefer_proxy, kHttpTimeoutMs, &body,
                             &http_err, kAutoDirectTimeoutMs)) {
        if (err) {
            // 404 usually means the release exists but CI has not uploaded the catalogue.
            *err = std::string("fetch_manifest: missing ") + kPluginAssetsAssetName + " for tag '" +
                   std::string(release_tag) + "' (" + http_err + ") url=" + direct +
                   " - local plugins still listed; publish a Release asset named " +
                   kPluginAssetsAssetName + " to enable channel updates";
        }
        return std::nullopt;
    }
    try {
        auto j = nlohmann::json::parse(body);
        if (!j.is_object()) {
            if (err) {
                *err = "fetch_manifest: root not object";
            }
            return std::nullopt;
        }
        std::string catalog_error;
        if (!catalogue_compatible(j, &catalog_error)) {
            if (err) {
                *err = "manifest: incompatible plugin catalog (" + catalog_error + ")";
            }
            return std::nullopt;
        }
        return j;
    } catch (const std::exception &ex) {
        if (err) {
            *err = std::string("fetch_manifest: parse error: ") + ex.what();
        }
        return std::nullopt;
    }
}

ds::plugin::ChannelVersionCache channel_cache_from_manifest(const nlohmann::json &manifest) {
    ds::plugin::ChannelVersionCache cache;
    if (!manifest.contains("plugins") || !manifest["plugins"].is_array()) {
        return cache;
    }
    for (const auto &p : manifest["plugins"]) {
        if (!p.is_object()) {
            continue;
        }
        if (!p.contains("id") || !p["id"].is_string()) {
            continue;
        }
        if (!p.contains("version") || !p["version"].is_string()) {
            continue;
        }
        cache[p["id"].get<std::string>()] = p["version"].get<std::string>();
    }
    return cache;
}

std::optional<ManifestPluginAsset> lookup_manifest_asset(const nlohmann::json &manifest,
                                                         std::string_view plugin_id,
                                                         std::string_view platform_key,
                                                         std::string *err) {
    std::string catalog_error;
    if (!catalogue_compatible(manifest, &catalog_error)) {
        if (err) {
            *err = "manifest: incompatible plugin catalog (" + catalog_error + ")";
        }
        return std::nullopt;
    }
    if (!manifest.contains("plugins") || !manifest["plugins"].is_array()) {
        if (err) {
            *err = "manifest: missing plugins[]";
        }
        return std::nullopt;
    }
    const nlohmann::json *entry = nullptr;
    for (const auto &p : manifest["plugins"]) {
        if (!p.is_object() || !p.contains("id") || !p["id"].is_string()) {
            continue;
        }
        if (p["id"].get<std::string>() == plugin_id) {
            entry = &p;
            break;
        }
    }
    if (!entry) {
        if (err) {
            *err = "manifest: plugin not found: " + std::string(plugin_id);
        }
        return std::nullopt;
    }

    ManifestPluginAsset out;
    out.id = (*entry)["id"].get<std::string>();
    if (entry->contains("version") && (*entry)["version"].is_string()) {
        out.version = (*entry)["version"].get<std::string>();
    }

    if (!entry->contains("platforms") || !(*entry)["platforms"].is_object()) {
        if (err) {
            *err = "manifest: no platforms for " + out.id;
        }
        return std::nullopt;
    }
    const auto &plats = (*entry)["platforms"];
    const std::string plat_key(platform_key);
    if (!plats.contains(plat_key) || !plats[plat_key].is_object()) {
        if (err) {
            *err = "manifest: platform '" + plat_key + "' missing for " + out.id;
        }
        return std::nullopt;
    }
    const nlohmann::json *slot = &plats[plat_key];

    if (slot->contains("available") && (*slot)["available"].is_boolean() &&
        !(*slot)["available"].get<bool>()) {
        if (err) {
            *err = "manifest: platform unavailable for " + out.id;
        }
        return std::nullopt;
    }
    auto req_str = [&](const char *key, std::string &dst) -> bool {
        if (!slot->contains(key) || !(*slot)[key].is_string() || (*slot)[key].get<std::string>().empty()) {
            if (err) {
                *err = std::string("manifest: missing ") + key + " for " + out.id;
            }
            return false;
        }
        dst = (*slot)[key].get<std::string>();
        return true;
    };
    // Every slot field is explicit: the catalogue is generated, and an inferred
    // `package` or `build_config` is exactly the kind of guess that installs a
    // package into the wrong directory or across a CRT boundary.
    if (!req_str("asset", out.asset) || !req_str("sha256", out.sha256) ||
        !req_str("module", out.module) || !req_str("package", out.package) ||
        !req_str("build_config", out.build_config)) {
        return std::nullopt;
    }
    if (!is_safe_segment(out.package)) {
        if (err) {
            *err = "manifest: unsafe package dir for " + out.id + ": " + out.package;
        }
        return std::nullopt;
    }
    if (!zip_entry_is_safe_relative(out.module)) {
        if (err) {
            *err = "manifest: unsafe module member for " + out.id + ": " + out.module;
        }
        return std::nullopt;
    }
    // The loader only finds plugins/<package>/<package><ext>.
    {
        const std::string expected_dll = out.package + ".dll";
        const std::string expected_so = out.package + ".so";
        const std::string expected_dylib = out.package + ".dylib";
        if (out.module != expected_dll && out.module != expected_so &&
            out.module != expected_dylib) {
            if (err) {
                *err = "manifest: module '" + out.module + "' must be <package><ext> for " +
                       out.id + " (expected " + expected_dll + "/" + expected_so + "/" +
                       expected_dylib + ")";
            }
            return std::nullopt;
        }
    }
    if (slot->contains("files") && (*slot)["files"].is_array()) {
        for (const auto &f : (*slot)["files"]) {
            if (!f.is_string()) {
                continue;
            }
            const std::string name = f.get<std::string>();
            if (!zip_entry_is_safe_relative(name)) {
                if (err) {
                    *err = "manifest: unsafe files[] entry for " + out.id + ": " + name;
                }
                return std::nullopt;
            }
            // The old identity sidecar is gone: a catalogue that still lists one was
            // generated by a pre-switch release.
            if (name.size() > 10 && name.ends_with(".meta.json")) {
                if (err) {
                    *err = "manifest: stale identity sidecar in files[] for " + out.id + ": " +
                           name;
                }
                return std::nullopt;
            }
            out.files.push_back(name);
        }
    }
    // A package's manifest is part of the package: an update that ships a module
    // without its modinfo.lua cannot be installed.
    const bool lists_module = std::find(out.files.begin(), out.files.end(), out.module) !=
                              out.files.end();
    const bool lists_manifest =
        std::find(out.files.begin(), out.files.end(), std::string{"modinfo.lua"}) !=
        out.files.end();
    if (!lists_module || !lists_manifest) {
        if (err) {
            *err = "manifest: files[] for " + out.id + " must list " + out.module +
                   " and modinfo.lua";
        }
        return std::nullopt;
    }
    return out;
}

bool install_extracted_files(const std::filesystem::path &staging_dir,
                             const std::filesystem::path &plugins_dir, std::string_view package,
                             const std::vector<std::string> &members, bool *used_pending,
                             std::string *err) {
    if (used_pending) {
        *used_pending = false;
    }
    if (!is_safe_segment(package)) {
        if (err) {
            *err = "install: unsafe package dir: " + std::string(package);
        }
        return false;
    }
    std::error_code ec;
    std::filesystem::create_directories(plugins_dir, ec);
    // Package layout only: members land under <plugins_dir>/<package>/; the pending
    // mirror keeps the same relative shape so the pre-LoadLibrary mover can restore it.
    const auto package_dir = plugins_dir / std::string(package);
    const auto pending_dir = plugins_dir / "update_pending" / std::string(package);

    // A package update is one unit: if ANY member cannot be written in place (the
    // module is loaded/locked), route every member to update_pending/. Otherwise the
    // running boot would mix a new Lua face / meta with the old module.
    bool force_pending = false;
    for (const auto &name : members) {
        const auto src = staging_dir / name;
        if (!std::filesystem::is_regular_file(src, ec)) {
            continue;
        }
        const auto dest = durable_install_target(package_dir / name);
        if (std::filesystem::exists(dest, ec) && file_looks_locked_or_unwritable(dest)) {
            force_pending = true;
            break;
        }
    }
    if (force_pending) {
        std::fprintf(stderr,
                     "[plugin_manager] install pending: %s (package kept together)\n",
                     ds::util::path_to_utf8(package_dir / members.front()).c_str());
    }

    for (const auto &name : members) {
        if (!zip_entry_is_safe_relative(name)) {
            if (err) {
                *err = "install: unsafe member: " + name;
            }
            return false;
        }
        const auto src = staging_dir / name;
        if (!std::filesystem::is_regular_file(src, ec)) {
            continue; // optional meta may be absent
        }

        const auto dest = durable_install_target(package_dir / name);
        bool go_pending = force_pending;
        if (go_pending) {
            // already routed to update_pending below
        } else if (std::filesystem::exists(dest, ec) && file_looks_locked_or_unwritable(dest)) {
            go_pending = true;
        } else {
            std::string copy_err;
            if (!copy_file_overwrite(src, dest, &copy_err)) {
                // Fall back to pending on any write failure (DLL lock common on Windows).
                go_pending = true;
            }
        }
        if (go_pending) {
            std::filesystem::create_directories(pending_dir, ec);
            const auto pend = pending_dir / name;
            std::string copy_err;
            // Re-copy from staging (src may already have been moved).
            if (!std::filesystem::exists(src, ec)) {
                // Already moved? try dest was partial - read from pending fail.
                if (err) {
                    *err = "install: staging missing after failed direct write: " + name;
                }
                return false;
            }
            // If direct copy partially removed src via rename, recover from dest? Prefer copy.
            // copy_file_overwrite may have removed src on success only; on failure src remains.
            if (!copy_file_overwrite(src, pend, &copy_err)) {
                if (err) {
                    *err = "install: pending write failed for " + name + ": " + copy_err;
                }
                return false;
            }
            if (used_pending) {
                *used_pending = true;
            }
            std::fprintf(stderr, "[plugin_manager] install pending: %s\n",
                         ds::util::path_to_utf8(pend).c_str());
        } else {
            std::fprintf(stderr, "[plugin_manager] install: %s\n",
                         ds::util::path_to_utf8(dest).c_str());
        }
    }
    return true;
}

ApplyOneOutcome apply_one_plugin(const ds::plugin::PluginPinConfig &cfg,
                                 const nlohmann::json &manifest,
                                 const ManifestPluginAsset &asset,
                                 const std::filesystem::path &plugins_dir, bool *needs_restart,
                                 std::string *err) {
    (void)manifest;
    if (asset.asset.empty() || asset.module.empty()) {
        if (err) {
            *err = "apply: incomplete asset for " + asset.id;
        }
        return ApplyOneOutcome::Failed;
    }

    // Build stamp: refuse assets built for an INCOMPATIBLE configuration BEFORE
    // downloading (see build_config_compatible: Debug vs Release family on MSVC).
    if (!build_config_compatible(asset.build_config, DS_PLUGIN_BUILD_CONFIG)) {
        if (err) {
            *err = "build mismatch for " + asset.id + " (asset=" + asset.build_config +
                   ", this build=" + DS_PLUGIN_BUILD_CONFIG + ")";
        }
        return ApplyOneOutcome::Refused;
    }
    // Tag for download: prefer manifest release_tag field if present, else cfg.
    std::string tag = cfg.release_tag;
    // Caller should have set cfg.release_tag / resolved; also accept top-level later via
    // apply_plan which patches tag into a local cfg copy.

    if (tag.empty()) {
        if (err) {
            *err = "apply: empty release_tag for download of " + asset.id;
        }
        return ApplyOneOutcome::Failed;
    }

    const std::string direct =
        release_asset_url(cfg.github_base, cfg.repo, tag, asset.asset);
    std::string zip_bytes;
    std::string http_err;
    if (!http_get_with_proxy(direct, cfg.gh_proxy_base, cfg.prefer_proxy, kHttpTimeoutMs, &zip_bytes,
                             &http_err, kAutoDirectTimeoutMs)) {
        if (err) {
            *err = "apply download: " + http_err;
        }
        return ApplyOneOutcome::Failed;
    }
    if (zip_bytes.size() < 4 || zip_bytes[0] != 'P' || zip_bytes[1] != 'K') {
        if (err) {
            *err = "apply: downloaded asset is not a zip for " + asset.id;
        }
        return ApplyOneOutcome::Failed;
    }

    std::error_code ec;
    const auto staging =
        std::filesystem::temp_directory_path(ec) /
        ("ds_plugin_apply_" + asset.id + "_" + std::to_string(
#ifdef _WIN32
                                                   GetCurrentProcessId()
#else
                                                   static_cast<unsigned>(::getpid())
#endif
                                                       ));
    std::filesystem::remove_all(staging, ec);
    std::filesystem::create_directories(staging, ec);

    std::string zerr;
    auto extracted =
        extract_plugin_zip_memory(zip_bytes.data(), zip_bytes.size(), staging, asset.files, &zerr);
    if (!extracted.has_value()) {
        std::filesystem::remove_all(staging, ec);
        if (err) {
            *err = "apply extract: " + zerr;
        }
        return ApplyOneOutcome::Failed;
    }
    if (*extracted == 0) {
        std::filesystem::remove_all(staging, ec);
        if (err) {
            *err = "apply: no allowlisted files extracted for " + asset.id;
        }
        return ApplyOneOutcome::Failed;
    }

    // Module must be a single safe basename under staging and among extracted members.
    if (!zip_entry_is_safe_relative(asset.module)) {
        std::filesystem::remove_all(staging, ec);
        if (err) {
            *err = "apply: unsafe module path: " + asset.module;
        }
        return ApplyOneOutcome::Failed;
    }
    const std::string module_base = asset.module;
    const auto module_path = staging / module_base;
    if (!std::filesystem::is_regular_file(module_path, ec)) {
        std::filesystem::remove_all(staging, ec);
        if (err) {
            *err = "apply: module missing after extract: " + module_base;
        }
        return ApplyOneOutcome::Failed;
    }
    auto digest = sha256_file_hex(module_path);
    if (!digest.has_value() || !sha256_hex_equal(*digest, asset.sha256)) {
        std::filesystem::remove_all(staging, ec);
        if (err) {
            *err = "apply: sha256 mismatch for " + module_base +
                   " (got " + digest.value_or("<read-error>") + ", expected " + asset.sha256 + ")";
        }
        return ApplyOneOutcome::Failed;
    }

    // Production apply requires explicit files[] (CI always emits it). Default
    // extract allowlist remains for fixtures/tests only via extract_* helpers.
    if (asset.files.empty()) {
        std::filesystem::remove_all(staging, ec);
        if (err) {
            *err = "apply: files[] is required and must be non-empty for " + asset.id;
        }
        return ApplyOneOutcome::Failed;
    }

    // Collect members actually present in staging (allowlist ∩ extracted).
    // Re-validate files[] as safe package-relative members.
    std::vector<std::string> basenames;
    bool module_listed = false;
    for (const auto &f : asset.files) {
        if (!zip_entry_is_safe_relative(f)) {
            std::filesystem::remove_all(staging, ec);
            if (err) {
                *err = "apply: unsafe files[] entry: " + f;
            }
            return ApplyOneOutcome::Failed;
        }
        basenames.push_back(f);
        if (f == module_base) {
            module_listed = true;
        }
    }
    if (!module_listed) {
        std::filesystem::remove_all(staging, ec);
        if (err) {
            *err = "apply: module not listed in files[]: " + module_base;
        }
        return ApplyOneOutcome::Failed;
    }

    // The extracted package must describe exactly the package the catalogue
    // announced. A mismatch (stale zip, hand-edited manifest, wrong asset) aborts
    // before anything reaches the plugins tree: the staging copy is dropped and no
    // target file is written.
    const auto staged_manifest = ds::plugin::parse_plugin_modinfo(staging / "modinfo.lua");
    if (!staged_manifest.ok) {
        std::filesystem::remove_all(staging, ec);
        if (err) {
            *err = "apply: modinfo mismatch for " + asset.id + " (" + staged_manifest.parse_error +
                   ")";
        }
        return ApplyOneOutcome::Failed;
    }
    if (!staged_manifest.native.has_value() || staged_manifest.plugin_id != asset.id ||
        (!asset.version.empty() && staged_manifest.version != asset.version) ||
        (staged_manifest.build_config.has_value() &&
         staged_manifest.build_config != asset.build_config)) {
        std::filesystem::remove_all(staging, ec);
        if (err) {
            *err = "apply: modinfo mismatch for " + asset.id + " (package declares id='" +
                   staged_manifest.plugin_id + "' version='" + staged_manifest.version +
                   "' build_config='" + staged_manifest.build_config.value_or("<none>") + "')";
        }
        return ApplyOneOutcome::Failed;
    }

    bool used_pending = false;
    std::string ierr;
    if (!install_extracted_files(staging, plugins_dir, asset.package, basenames, &used_pending,
                                 &ierr)) {
        std::filesystem::remove_all(staging, ec);
        if (err) {
            *err = ierr;
        }
        return ApplyOneOutcome::Failed;
    }
    std::filesystem::remove_all(staging, ec);

    if (needs_restart && used_pending) {
        *needs_restart = true;
    }
    // Replacing a module that may already be loaded also warrants restart.
    if (needs_restart) {
        *needs_restart = true;
    }
    return ApplyOneOutcome::Installed;
}

ApplyResult apply_plan(const ds::plugin::PluginPinConfig &cfg, const nlohmann::json &manifest,
                       const std::vector<ds::plugin::PlanAction> &actions,
                       const std::filesystem::path &plugins_dir,
                       std::string_view only_id_or_empty, ApplyProgressFn progress,
                       void *progress_user) {
    ApplyResult result;
    auto report = [&](std::string phase, size_t cur, size_t tot, std::string id, std::string msg) {
        if (!progress) {
            return;
        }
        ApplyProgress p;
        p.phase = std::move(phase);
        p.current = cur;
        p.total = tot;
        p.plugin_id = std::move(id);
        p.message = std::move(msg);
        progress(p, progress_user);
    };

    if (plugins_dir.empty()) {
        result.last_error = "apply: empty plugins_dir";
        report("error", 0, 0, "", result.last_error);
        return result;
    }

    // Resolve tag once: manifest.release_tag or cfg.
    ds::plugin::PluginPinConfig cfg_local = cfg;
    if (cfg_local.release_tag.empty() && manifest.contains("release_tag") &&
        manifest["release_tag"].is_string()) {
        cfg_local.release_tag = manifest["release_tag"].get<std::string>();
    }
    if (cfg_local.release_tag.empty()) {
        result.last_error = "apply: cannot determine release_tag";
        report("error", 0, 0, "", result.last_error);
        return result;
    }

    const std::string platform = current_platform_key();

    // Count matching actions first for percent denominator.
    size_t planned = 0;
    for (const auto &action : actions) {
        if (!only_id_or_empty.empty() && action.id != only_id_or_empty) {
            continue;
        }
        ++planned;
    }
    if (planned == 0) {
        result.last_error = "apply: no matching actions";
        report("done", 0, 0, "", result.last_error);
        return result;
    }

    size_t step = 0;
    for (const auto &action : actions) {
        if (!only_id_or_empty.empty() && action.id != only_id_or_empty) {
            continue;
        }
        ++step;
        ++result.attempted;
        report("download", step, planned, action.id,
               "download " + action.id + " (" + std::to_string(step) + "/" +
                   std::to_string(planned) + ")");

        std::string lerr;
        auto asset = lookup_manifest_asset(manifest, action.id, platform, &lerr);
        if (!asset) {
            result.last_error = lerr;
            std::fprintf(stderr, "[plugin_manager] apply skip %s: %s\n", action.id.c_str(),
                         lerr.c_str());
            report("error", step, planned, action.id, lerr);
            continue;
        }
        // Spec "Cross-tag pin (v1)": refuse when the manifest slot is not the version this
        // action asked for (an override pin the current tag does not publish) — before any
        // download, so nothing is fetched and nothing is installed under the wrong version.
        if (!action.to.empty() && !asset->version.empty() && asset->version != action.to) {
            lerr = "pinned " + action.to + " is not on this release tag (manifest has " +
                   asset->version + "); switch channel/tag first";
            result.last_error = lerr;
            std::fprintf(stderr, "[plugin_manager] apply refused %s: %s\n", action.id.c_str(),
                         lerr.c_str());
            report("error", step, planned, action.id, lerr);
            continue;
        }

        bool nr = false;
        const auto outcome = apply_one_plugin(cfg_local, manifest, *asset, plugins_dir, &nr, &lerr);
        if (outcome == ApplyOneOutcome::Refused) {
            // Build-configuration mismatch: deliberate skip, not a failure.
            ++result.refused;
            std::fprintf(stderr, "[plugin_manager] apply refused %s: %s\n", action.id.c_str(),
                         lerr.c_str());
            report("skipped", step, planned, action.id, lerr);
            continue;
        }
        if (outcome == ApplyOneOutcome::Failed) {
            result.last_error = lerr;
            std::fprintf(stderr, "[plugin_manager] apply fail %s: %s\n", action.id.c_str(),
                         lerr.c_str());
            report("error", step, planned, action.id, lerr);
            continue;
        }
        ++result.succeeded;
        if (nr) {
            result.needs_restart = true;
        }
        report("install", step, planned, action.id,
               "ok " + action.id + " (" + std::to_string(step) + "/" + std::to_string(planned) +
                   ")");
    }

    if (result.attempted > 0 && result.succeeded == 0 && result.refused == 0 &&
        result.last_error.empty()) {
        result.last_error = "apply: no matching actions";
    }
    std::string summary;
    if (result.succeeded > 0) {
        summary = "applied " + std::to_string(result.succeeded) + "/" +
                  std::to_string(result.attempted);
    } else if (result.refused > 0) {
        summary = "refused " + std::to_string(result.refused) + "/" +
                  std::to_string(result.attempted) + " (build config mismatch)";
    } else {
        summary = result.last_error;
    }
    if (result.refused > 0 && result.succeeded > 0) {
        summary += "; refused " + std::to_string(result.refused) + " (build config mismatch)";
    }
    report("done", planned, planned, "", summary);
    return result;
}

} // namespace ds::plugin_manager
