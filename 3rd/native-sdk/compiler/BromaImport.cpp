#include "SdkIR.hpp"

#include <broma.hpp>

#include <cstddef>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>

namespace native_sdk {
    namespace {

        void import_function(Declaration &decl, const broma::FunctionProto &proto,
                             const broma::PlatformNumber &binds, const std::string &body) {
            decl.kind = Kind::Function;
            decl.name = proto.name;
            decl.type = proto.ret.name;
            decl.variadic = proto.is_variadic;
            decl.body = body;
            for (const auto &[type, name]: proto.args) {
                decl.parameters.push_back(type.name);
                decl.parameter_names.push_back(name);
            }

            // Broma already expands platform groups and resolves inline (-2) vs default (-1).
            auto add = [&](const char *key, std::ptrdiff_t offset) {
                if (offset != -1) {
                    decl.binds.emplace(key, offset);
                }
            };
            add("win", binds.win);
            add("imac", binds.imac);
            add("m1", binds.m1);
            add("ios", binds.ios);
            add("android32", binds.android32);
            add("android64", binds.android64);
        }

    }// namespace

    std::vector<Declaration> import_broma(const std::filesystem::path &path) {
        auto parsed = broma::parse_file(path);
        if (parsed.isErr()) {
            std::string message = "Failed to parse Broma file: " + path.string();
            const auto &error = parsed.unwrapErr();
            for (const auto &detail: error.messages) {
                message += "\n" + detail;
            }
            throw std::runtime_error(message);
        }

        const auto &root = parsed.unwrap();
        std::vector<Declaration> declarations;
        for (const auto &cls: root.classes) {
            auto &record = declarations.emplace_back();
            record.kind = Kind::Record;
            record.name = cls.name;
            record.source = cls.source;
            record.line = cls.line;

            for (const auto &field: cls.fields) {
                const auto *member = field.get_as<broma::MemberField>();
                const auto *method = field.get_as<broma::FunctionBindField>();
                if (!member && !method) {
                    continue;
                }

                auto &decl = declarations.emplace_back();
                decl.owner = cls.name;
                decl.source = cls.source;
                decl.line = field.line;
                if (member) {
                    decl.kind = Kind::Field;
                    decl.name = member->name;
                    decl.type = member->type.name;
                    decl.array_count = member->count;
                    continue;
                }

                const auto &proto = method->prototype;
                import_function(decl, proto, method->binds, method->inner);
                if (proto.type == broma::FunctionType::Ctor) {
                    decl.kind = Kind::Constructor;
                } else if (proto.type == broma::FunctionType::Dtor) {
                    decl.kind = Kind::Destructor;
                }
                decl.is_const = proto.is_const;
                decl.is_static = proto.is_static;
                decl.is_virtual = proto.is_virtual;
                decl.is_callback = proto.is_callback;
            }
        }

        for (const auto &function: root.functions) {
            auto &decl = declarations.emplace_back();
            import_function(decl, function.prototype, function.binds, function.inner);
            decl.source = function.source;
            decl.line = function.line;
        }
        return declarations;
    }

}// namespace native_sdk
