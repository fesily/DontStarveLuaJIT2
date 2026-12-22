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
                      Global,
                      Alias,
                      Value,
                      Enum };

    struct Signature {
        Kind kind;
        std::string type;
        std::vector<std::string> parameters;
        bool is_const, variadic;
        bool is_static, is_virtual, is_callback;
        std::size_t array_count;
        bool dynamic_field = false;
        bool address_only = false;
        bool operator==(const Signature &) const = default;
        bool importable() const { return kind == Kind::Function || kind == Kind::Global || (kind == Kind::Field && dynamic_field); }
        bool supports_adapter() const { return kind == Kind::Function && !address_only && !variadic && !is_callback; }
        bool data_import() const { return kind == Kind::Global || dynamic_field || address_only; }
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
    struct StaticFieldOffset {
        std::int32_t value;
    };
    struct BaseOffset {
        std::string name;
        std::int32_t value;
    };

    // Source annotation consumed by the compiler; generated locators use ordinary offsets.
    enum class VTableAddress { Automatic, AbiSymbol, AddressPoint };

    struct BindingRule {
        std::string target, platform, source;
        std::size_t line = 0;
        std::variant<Locator, CustomImplementation, StaticFieldOffset, Offset, BaseOffset> implementation;
        VTableAddress vtable_address = VTableAddress::Automatic;
        // Compiler annotations. The runtime receives a separate ordinary locator per entry.
        std::string abi_variant{}, entry_alias{};
    };
}// namespace native_sdk
