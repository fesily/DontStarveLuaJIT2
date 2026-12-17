#pragma once
// The process' command line on Darwin.
//
// There is no /proc on macOS, so the /proc/self/cmdline readers used on Linux
// return nothing here - and silently: every `-option=value` (force_enable_mods,
// lua_vm_type, -DST_Master, -enable_lua_debugger, ...) disappears, which makes
// the injector take its defaults instead of failing loudly. The process' own
// argv comes from <crt_externs.h>; another process' argv from
// sysctl(KERN_PROCARGS2).
//
// Header-only on purpose: the bootstrap is a static library that does not link
// util/platform.cpp, and both must read the same tokens.

#if defined(__APPLE__)

#include <crt_externs.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include <cstring>
#include <string>
#include <vector>

namespace ds::util {
    inline std::vector<std::string> darwin_cmdline_tokens(int pid = 0) {
        std::vector<std::string> out;
        if (pid == 0 || pid == static_cast<int>(getpid())) {
            const int count = *_NSGetArgc();
            char *const *argv = *_NSGetArgv();
            if (count <= 0 || argv == nullptr) {
                return out;
            }
            out.reserve(static_cast<size_t>(count));
            for (int i = 0; i < count; ++i) {
                if (argv[i] != nullptr) {
                    out.emplace_back(argv[i]);
                }
            }
            return out;
        }

        int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
        size_t size = 0;
        if (sysctl(mib, 3, nullptr, &size, nullptr, 0) != 0 || size <= sizeof(int)) {
            return out;
        }
        std::string blob(size, '\0');
        if (sysctl(mib, 3, blob.data(), &size, nullptr, 0) != 0 || size <= sizeof(int)) {
            return out;
        }
        blob.resize(size);
        int argc = 0;
        std::memcpy(&argc, blob.data(), sizeof(argc));
        if (argc <= 0) {
            return out;
        }
        // Layout: argc, exec path (NUL), NUL padding, then argc NUL-separated args.
        size_t pos = sizeof(argc);
        while (pos < blob.size() && blob[pos] != '\0') ++pos;
        while (pos < blob.size() && blob[pos] == '\0') ++pos;
        for (int i = 0; i < argc && pos < blob.size(); ++i) {
            const size_t end = blob.find('\0', pos);
            if (end == std::string::npos) {
                break;
            }
            out.emplace_back(blob.substr(pos, end - pos));
            pos = end + 1;
        }
        return out;
    }
}// namespace ds::util

#endif
