#pragma once

#include "BindingTypes.hpp"

#include <string_view>

namespace native_sdk {
    enum class CppAbi { Unknown, Itanium, Msvc };

    inline CppAbi cpp_abi(std::string_view target) {
        if (target == "win" || target.find("-windows-msvc") != target.npos) return CppAbi::Msvc;
        if (target == "m1" || target == "imac" || target == "ios" || target == "linux" ||
            target == "android32" || target == "android64" || target.find("-apple-") != target.npos ||
            target.find("-linux-") != target.npos || target.find("-windows-gnu") != target.npos)
            return CppAbi::Itanium;
        return CppAbi::Unknown;
    }

    inline bool supports_entry(CppAbi abi, Kind kind, std::string_view variant) {
        if (abi == CppAbi::Itanium) {
            if (kind == Kind::Constructor) return variant == "C1" || variant == "C2";
            if (kind == Kind::Destructor) return variant == "D0" || variant == "D1" || variant == "D2";
        }
        if (abi == CppAbi::Msvc) {
            if (kind == Kind::Constructor) return variant == "ctor";
            if (kind == Kind::Destructor)
                return variant == "dtor" || variant == "scalar_deleting" || variant == "vector_deleting";
        }
        return false;
    }
}// namespace native_sdk
