#include "ctx.hpp"
#include "config.hpp"
#include <cstdlib>
#include <filesystem>
#include <system_error>
#include <frida-gum.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/spdlog.h>

namespace function_relocation {
    Ctx &get_ctx() {
        static Ctx ctx;
        return ctx;
    }

    bool init_ctx() {
        auto &ctx = get_ctx();
        if (ctx.hcs) {
            ++ctx.ref;
            return true;
        }
        cs_arch_register_x86();
        static_assert(sizeof(csh) == sizeof(uintptr_t));
        auto ec = cs_open(CS_ARCH_X86, CS_MODE_64, &ctx.hcs);
        if (ec != CS_ERR_OK)
            return false;
        cs_option(ctx.hcs, CS_OPT_DETAIL, CS_OPT_ON);
#ifndef __APPLE__
        const auto real_log_path = std::filesystem::absolute(gum_module_get_path(gum_process_get_main_module())).parent_path() / log_path;
        auto logger = spdlog::create<spdlog::sinks::rotating_file_sink_st>(logger_name, real_log_path.string(), 1048576*10, 1);
#else
        // macOS: LaunchServices discards the process' stderr, so a fault during
        // scanning left no trace at all. Keep the stderr sink for terminal use
        // and add a file sink - but NOT inside the .app: every file under
        // Contents/ is sealed by the bundle signature, so a log written next to
        // the executable invalidates that seal on the first run and the next
        // launch is refused as "damaged". ~/Library/Logs is the standard place
        // for this and stays writable for both the client and the dedicated
        // server.
        const auto log_dir = [] {
            if (const char *home = std::getenv("HOME"); home != nullptr && *home != '\0') {
                return std::filesystem::path{home} / "Library" / "Logs" / "DontStarveLuaJIT";
            }
            return std::filesystem::temp_directory_path() / "DontStarveLuaJIT";
        }();
        std::error_code dir_ec;
        std::filesystem::create_directories(log_dir, dir_ec);
        const auto real_log_path = log_dir / log_path;
        auto logger = spdlog::create<spdlog::sinks::basic_file_sink_st>(logger_name, real_log_path.string(), false);
        logger->sinks().push_back(std::make_shared<spdlog::sinks::ansicolor_stderr_sink_st>());
        logger->flush_on(spdlog::level::info);
#endif
        ++ctx.ref;
        logger->info("init ctx");
        return true;
    }

    void deinit_ctx() {
        auto &ctx = get_ctx();
        --ctx.ref;
        if (ctx.ref.load() == 0) {
            cs_close(&ctx.hcs);
            ctx.hcs = 0;
        }
    }

}// namespace function_relocation