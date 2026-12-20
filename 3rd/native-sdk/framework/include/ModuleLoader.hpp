#pragma once

#include "ModuleRuntime.hpp"

namespace native_sdk::host {
    struct LoaderConfig {
        ContractCatalog catalog;
        RuntimeOptions options;
        PlatformBackend backend;
    };

    // Implemented once by the platform. Called inside the startup exception boundary.
    LoaderConfig configure_loader();

    // One attempt per loader image, on the session thread. Always deliver shutdown,
    // even after partial startup. No unload or retry after a shutdown failure.
    bool start_loader() noexcept;
    bool shutdown_loader() noexcept;
}// namespace native_sdk::host
