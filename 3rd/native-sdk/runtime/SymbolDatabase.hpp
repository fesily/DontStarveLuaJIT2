#pragma once

#include "BindingRuntime.hpp"
#include <set>

namespace native_sdk {
    // Import only functions already declared in the public SDK. RVAs are relative to image[0].
    std::map<std::string, BindingState> load_symbols(const DatabaseInput &input, const std::string &platform,
                                                     std::size_t image_size, const BindingTable &table,
                                                     const std::set<std::string> *requested = nullptr);
}// namespace native_sdk
