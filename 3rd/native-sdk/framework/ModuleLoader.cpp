#include "ModuleLoader.hpp"

#include <cstdio>

namespace native_sdk::host {
    namespace {
        enum class Phase { Idle, Starting, Active, Closed };
        constinit Phase phase = Phase::Idle;
        // Platform events can bracket C++ static initialization/destruction.
        constinit ModuleRuntime *session = nullptr;
    }

    bool start_loader() noexcept {
        if (phase != Phase::Idle) return false;
        phase = Phase::Starting;
        try {
            auto config = configure_loader();
            auto runtime = std::make_unique<ModuleRuntime>(config.catalog, std::move(config.options),
                                                           std::move(config.backend));
            for (const auto &[path, issue]: runtime->rejected())
                std::fprintf(stderr, "[native-sdk] rejected %s: %s\n", path.string().c_str(), issue.c_str());
            for (const auto &[id, issue]: runtime->excluded())
                std::fprintf(stderr, "[native-sdk] excluded %s: %s\n", id.c_str(), issue.detail.c_str());
            const bool started = runtime->start();
            session = runtime.release();
            phase = Phase::Active;
            for (const auto &[id, failure]: session->failures())
                std::fprintf(stderr, "[native-sdk] failed %s: %s\n", id.c_str(), failure.detail.c_str());
            return started && session->rejected().empty() && session->excluded().empty();
        } catch (const std::exception &error) {
            std::fprintf(stderr, "[native-sdk] startup: %s\n", error.what());
        } catch (...) {
            std::fprintf(stderr, "[native-sdk] startup failed\n");
        }
        phase = Phase::Closed;
        return false;
    }

    bool shutdown_loader() noexcept {
        if (phase != Phase::Active) return false;
        phase = Phase::Closed;
        try {
            const bool stopped = session->shutdown();
            std::unique_ptr<ModuleRuntime> runtime(session);
            session = nullptr;
            if (stopped) return true;
            const auto &failure = runtime->shutdown_failure();
            if (failure)
                std::fprintf(stderr, "[native-sdk] shutdown %s: %s\n", failure->id.c_str(), failure->detail.c_str());
        } catch (...) {
            phase = Phase::Active;
            std::fprintf(stderr, "[native-sdk] shutdown failed\n");
        }
        return false;
    }
}// namespace native_sdk::host
