#pragma once

#include "CppGenerator.hpp"

namespace dst::sdk {
    LinkNames clang_link_names(const std::string &triple, const std::string &header, const NameOffsets &offsets);
}
