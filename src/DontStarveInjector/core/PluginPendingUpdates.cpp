#include "PluginPendingUpdates.hpp"
#include "util/PathText.hpp"

#include "PackagedModule.hpp"
#include "PluginProcessLock.hpp"

#include <cstdio>
#include <cstring>
#include <system_error>
#include <vector>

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

namespace ds::plugin {
namespace {

// Shared plugins tree: another process may be mid-apply (plugin.manager) or
// moving its own pending set. Wait briefly, then defer to the next inject —
// pending files stay, so nothing is lost.
constexpr int kPendingMoveLockTimeoutMs = 5000;

std::filesystem::path sibling_temp_path(const std::filesystem::path &dest) {
    const auto parent = dest.parent_path().empty() ? std::filesystem::path(".") : dest.parent_path();
#if defined(_WIN32)
    const auto tag = std::to_string(GetCurrentProcessId());
#else
    const auto tag = std::to_string(static_cast<unsigned>(::getpid()));
#endif
    auto staged = dest.filename();
    staged += ".ds_pending_tmp_";
    staged += tag;  // ASCII digits
    return parent / staged;
}

// Replace dest in one step (atomic on POSIX and on NTFS). When dest is mapped by another
// process the replace fails and the pending file is kept for the next inject — never fall
// back to an in-place overwrite, which would expose a half-written module to a peer boot.
bool apply_one(const std::filesystem::path &from, const std::filesystem::path &to) {
    std::error_code ec;
    // Package members land in <plugins>/<package>/…: make the parent exist first
    // (rename does not create intermediate directories).
    if (!to.parent_path().empty()) {
        std::filesystem::create_directories(to.parent_path(), ec);
        ec.clear();
    }

    // Fast path: publish the pending file straight onto dest.
    if (ds::packaged::atomic_replace(from, to)) {
        return true;
    }

    // Stage durable content beside dest, then replace. Keep `from` until success.
    const auto tmp = sibling_temp_path(to);
    std::filesystem::remove(tmp, ec);
    ec.clear();
    std::filesystem::copy_file(from, tmp, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
        std::fprintf(stderr, "[PluginPendingUpdates] stage_failed: %s -> %s (%s)\n",
                     util::path_to_utf8(from).c_str(), util::path_to_utf8(tmp).c_str(),
                     ec.message().c_str());
        return false;
    }

    if (ds::packaged::atomic_replace(tmp, to)) {
        std::error_code rm_ec;
        std::filesystem::remove(from, rm_ec);
        if (rm_ec) {
            std::fprintf(stderr, "[PluginPendingUpdates] remove_pending_failed: %s (%s)\n",
                         util::path_to_utf8(from).c_str(), rm_ec.message().c_str());
        }
        return true;
    }

    std::error_code rm_tmp;
    std::filesystem::remove(tmp, rm_tmp);
    std::fprintf(stderr, "[PluginPendingUpdates] apply_deferred: %s -> %s (target mapped)\n",
                 util::path_to_utf8(from).c_str(), util::path_to_utf8(to).c_str());
    // Leave pending file for retry; do not touch the working module.
    return false;
}

} // namespace

size_t apply_pending_plugin_updates(const std::filesystem::path &plugins_dir) {
    const auto pending_dir = plugins_dir / "update_pending";
    std::error_code ec;
    if (!std::filesystem::is_directory(pending_dir, ec)) {
        return 0;
    }

    // Serialize with any other process mutating this shared tree (see header).
    PluginProcessLock tree_lock;
    std::string lock_err;
    std::string holder;
    const auto lock_state =
        tree_lock.acquire(plugins_dir, kPendingMoveLockTimeoutMs, &lock_err, &holder);
    if (lock_state == LockResult::Busy) {
        std::string detail = lock_err;
        if (!holder.empty()) {
            detail += " [" + holder + "]";
        }
        std::fprintf(stderr,
                     "[PluginPendingUpdates] deferred: %s; pending files kept for the next inject\n",
                     detail.c_str());
        return 0;
    }
    if (lock_state == LockResult::Unavailable) {
        // No usable exclusive locking (odd filesystem/permissions): keep the legacy
        // behavior — moves are rename-atomic and fail soft per file.
        std::fprintf(stderr,
                     "[PluginPendingUpdates] note: %s; applying without cross-process exclusion\n",
                     lock_err.c_str());
    }

    // Pending mirrors the install layout: package members under
    // update_pending/<package>/. Walk recursively and rebuild the same relative path
    // inside plugins_dir. A leftover root-level member from the old flat installer
    // has no package to belong to and is never applied.
    std::vector<std::filesystem::path> pending_files;
    for (std::filesystem::recursive_directory_iterator it(pending_dir, ec), end;
         it != end && !ec; it.increment(ec)) {
        std::error_code probe_ec;
        if (!it->is_regular_file(probe_ec)) {
            continue;
        }
        const auto name = util::path_to_utf8(it->path().filename());
        if (name.find(".ds_pending_tmp_") != std::string::npos) {
            continue; // our own staging leftover
        }
        pending_files.push_back(it->path());
    }

    size_t applied = 0;
    for (const auto &from : pending_files) {
        std::error_code rel_ec;
        const auto rel = std::filesystem::relative(from, pending_dir, rel_ec);
        if (rel_ec || rel.empty() || util::path_to_utf8_generic(rel).starts_with("..")) {
            continue; // outside the pending root (should not happen)
        }
        // Root-level member: the old flat installer's layout. Plugins live in
        // plugins/<package>/, so there is no target for it — leave it alone.
        if (rel.parent_path().empty()) {
            std::fprintf(stderr,
                         "[PluginPendingUpdates] ignoring flat pending member %s "
                         "(plugins must live in plugins/<package>/)\n",
                         util::path_to_utf8(rel).c_str());
            continue;
        }
        const auto to = plugins_dir / rel;
        if (apply_one(from, to)) {
            ++applied;
            std::fprintf(stderr, "[PluginPendingUpdates] applied: %s\n",
                         util::path_to_utf8(to).c_str());
        }
    }
    return applied;
}

} // namespace ds::plugin
