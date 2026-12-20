#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <variant>
#include <vector>

namespace native_sdk {
    inline constexpr char service_lookup_key[] = "LookupService(const char*,const char*,const char*,unsigned,void(**)())";

    enum class Kind { Record,
                      Field,
                      Function,
                      Constructor,
                      Destructor,
                      Global };

    struct Signature {
        Kind kind;
        std::string type;
        std::vector<std::string> parameters;
        bool is_const, variadic;
        bool is_static, is_virtual, is_callback;
        std::size_t array_count;
        bool operator==(const Signature &) const = default;
        bool importable() const { return kind == Kind::Function || kind == Kind::Global; }
        bool supports_adapter() const { return kind == Kind::Function && !variadic && !is_callback; }
    };

    struct Pattern {
        std::string bytes;
    };
    struct Resolver {
        std::string callback;
    };
    struct SymbolName {
        std::string name;
    };
    struct Offset {
        std::int32_t value;
    };
    struct Transform {
        std::string callback;
    };
    struct Filter {
        std::string callback;
    };

    struct Locator {
        std::variant<Pattern, Resolver, SymbolName> origin;
        std::vector<std::variant<Offset, Transform, Filter>> steps;
    };
    struct CustomImplementation {};

    struct BindingRule {
        std::string target, platform, source;
        std::size_t line = 0;
        std::variant<Locator, CustomImplementation> implementation;
    };
}// namespace native_sdk
