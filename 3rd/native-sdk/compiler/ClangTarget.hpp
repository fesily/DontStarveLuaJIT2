#pragma once

#include "CppGenerator.hpp"

namespace native_sdk {
    CppDeclarations::Index clang_declaration_index(const std::string &triple, const Product &product, const std::string &source,
                                                   const std::map<std::string, std::string> &members = {});
    LinkNames clang_link_names(const std::string &triple, const std::string &header, const NameOffsets &offsets);
    CppHeaders clang_extension(const std::string &id, const std::string &triple, const std::string &header);
}
