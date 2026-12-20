#pragma once

#include "CppGenerator.hpp"

namespace native_sdk {
    LinkNames clang_link_names(const std::string &triple, const std::string &header, const NameOffsets &offsets);
    CppHeaders clang_extension(const std::string &id, const std::string &triple, const std::string &header);
}
