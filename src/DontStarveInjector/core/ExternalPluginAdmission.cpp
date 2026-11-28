#include "ExternalPluginAdmission.hpp"

#include "EnabledDstMods.hpp"
#include "util/PathText.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace ds::plugin {
namespace {

std::string lower_ascii(std::string text) {
    for (auto &c : text) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return text;
}

bool matches_current_platform_extension(const std::filesystem::path &path) {
    const auto ext = lower_ascii(util::path_to_utf8(path.extension()));
#if defined(_WIN32)
    return ext == ".dll";
#elif defined(__APPLE__)
    return ext == ".dylib" || ext == ".so";
#else
    return ext == ".so";
#endif
}

struct ReviewedManifest {
    bool valid = false;
    std::shared_ptr<const std::string> bytes;
    PluginModinfo info;
};

std::mutex g_mu;
std::unordered_map<std::string, ReviewedManifest> g_review_cache;

std::string root_key(const std::filesystem::path &root) {
    return util::path_to_utf8_generic(root);
}

// Requires g_mu. Reads (and therefore jails) the manifest once; a cache hit with
// identical on-disk bytes reuses the earlier sandbox result and byte snapshot.
PluginModinfo review_locked(const std::filesystem::path &root,
                                    const PackRootIdentity *expected,
                                    std::shared_ptr<const std::string> *snapshot_out) {
    if (snapshot_out != nullptr) {
        snapshot_out->reset();
    }
    ReviewedManifest &entry = g_review_cache[root_key(root)];
    const auto read =
        external_pack_read_file(root, "modinfo.lua", kPluginModinfoMaxBytes, expected);
    if (read.status != PackFileStatus::Ok) {
        entry = ReviewedManifest{};
        entry.info.parse_error = read.status == PackFileStatus::NotFound
                                     ? "open_failed"
                                     : (read.status == PackFileStatus::TooLarge
                                            ? "too_large"
                                            : "read:" + read.reason);
        return entry.info;
    }
    if (!entry.valid || entry.bytes == nullptr || *entry.bytes != read.bytes) {
        entry.valid = true;
        entry.bytes = std::make_shared<const std::string>(read.bytes);
        entry.info = parse_plugin_modinfo_bytes(
            *entry.bytes, util::path_to_utf8(root.filename()));
    }
    if (snapshot_out != nullptr) {
        *snapshot_out = entry.bytes;
    }
    return entry.info;
}

bool has_lua_face_with_identity(const std::filesystem::path &root,
                                const PackRootIdentity *expected) {
    return external_pack_file_is_regular(root, "plugin_main.lua", nullptr, expected);
}

} // namespace

const std::vector<BuiltinPluginIdentity> &builtin_plugin_identities() {
    // Every built-in package's identity, generated from the packages' own
    // modinfo.lua files (ds_plugin_modinfo_tool reserve, see CMakeLists.txt).
    // An external candidate may not take an id or a stem from this list.
    static const std::vector<BuiltinPluginIdentity> kIdentities = {
#include "generated/BuiltinPluginIdentities.inc"
    };
    return kIdentities;
}

ExternalPackModuleScan list_pack_modules_under(const std::filesystem::path &root,
                                               const PackRootIdentity &root_id) {
    ExternalPackModuleScan scan;
    if (root.empty()) {
        return scan;
    }
    if (!root_id.valid) {
        scan.rejected.push_back("<root>: root_unverifiable");
        return scan;
    }
    std::error_code ec;
    std::filesystem::directory_iterator it(root, ec);
    const std::filesystem::directory_iterator end;
    if (ec) {
        scan.rejected.push_back("<root>: list_failed");
        return scan;
    }
    for (; it != end; it.increment(ec)) {
        if (ec) {
            scan.rejected.push_back("<root>: list_failed");
            break;
        }
        const auto filename = util::path_to_utf8(it->path().filename());
        if (filename.rfind("plugin_", 0) != 0 || !matches_current_platform_extension(it->path())) {
            continue;
        }
        std::error_code status_ec;
        const auto status = it->symlink_status(status_ec);
        if (status_ec || !std::filesystem::is_regular_file(status)) {
            scan.rejected.push_back(filename + ": not_regular");
            continue;
        }
        std::string reason;
        if (!external_pack_file_is_regular(root, filename, &reason, &root_id)) {
            scan.rejected.push_back(filename + ": " + reason);
            continue;
        }
        std::error_code canon_ec;
        auto canonical = std::filesystem::weakly_canonical(it->path(), canon_ec);
        scan.modules.push_back(canon_ec ? it->path() : std::move(canonical));
    }
    std::sort(scan.modules.begin(), scan.modules.end());
    if (scan.modules.size() >= 2) {
        scan.count = ExternalModuleCount::Ambiguous;
    } else if (scan.modules.size() == 1) {
        scan.count = ExternalModuleCount::One;
    }
    return scan;
}

ExternalPackModuleScan list_pack_modules_at_root(const std::filesystem::path &root) {
    if (root.empty()) {
        return ExternalPackModuleScan{};
    }
    // Pin the directory object for the whole scan: a root swapped mid-listing
    // turns every candidate into a rejected entry (and rejects the pack).
    return list_pack_modules_under(root, external_pack_root_identity(root));
}

ExternalPackReview review_external_pack(const std::filesystem::path &root) {
    ExternalPackReview review;
    review.root_id = external_pack_root_identity(root);
    if (!review.root_id.valid) {
        review.info.parse_error = "root_unverifiable";
        return review;
    }
    review.root_ok = true;
    {
        std::lock_guard lock(g_mu);
        std::shared_ptr<const std::string> snapshot;
        review.info = review_locked(root, &review.root_id, &snapshot);
        if (snapshot != nullptr) {
            review.modinfo_bytes = *snapshot;
        }
    }
    review.has_lua_entry = has_lua_face_with_identity(root, &review.root_id);
    return review;
}

PluginModinfo review_external_pack_modinfo(const std::filesystem::path &root,
                                                   std::string *reviewed_bytes) {
    std::lock_guard lock(g_mu);
    const auto root_id = external_pack_root_identity(root);
    const PackRootIdentity *expected = root_id.valid ? &root_id : nullptr;
    std::shared_ptr<const std::string> snapshot;
    auto info = review_locked(root, expected, &snapshot);
    if (reviewed_bytes != nullptr) {
        *reviewed_bytes = snapshot != nullptr ? *snapshot : std::string{};
    }
    return info;
}

bool external_pack_has_lua_face(const std::filesystem::path &root) {
    return has_lua_face_with_identity(root, nullptr);
}

void clear_external_review_cache_for_test() {
    std::lock_guard lock(g_mu);
    g_review_cache.clear();
}

} // namespace ds::plugin
