#include "ClangImport.hpp"

#include <clang-c/Index.h>

#include <memory>
#include <stdexcept>

namespace native_sdk {
    namespace {
        std::string text(CXString value) {
            const auto *raw = clang_getCString(value);
            std::string result = raw ? raw : "";
            clang_disposeString(value);
            return result;
        }

        std::string name(CXCursor cursor) {
            return text(clang_getCursorSpelling(cursor));
        }

        // Keep AST traversal and exceptions outside the C callback.
        std::vector<CXCursor> children(CXCursor cursor) {
            std::vector<CXCursor> result;
            clang_visitChildren(cursor, [](CXCursor child, CXCursor, CXClientData data) {
                static_cast<std::vector<CXCursor> *>(data)->push_back(child);
                return CXChildVisit_Continue; }, &result);
            return result;
        }

        bool supported(const std::string &type) {
            return !type.empty() && type.find_first_of("()[]") == std::string::npos &&
                   type.find("volatile") == std::string::npos && type.find("::*") == std::string::npos;
        }

        bool read_member(CXCursor cursor, Declaration &d) {
            const auto type = clang_getCursorType(cursor);
            if (cursor.kind == CXCursor_FieldDecl) {
                if (clang_Cursor_isBitField(cursor)) return false;
                d.kind = Kind::Field;
                auto element = type;
                if (type.kind == CXType_ConstantArray) {
                    const auto count = clang_getArraySize(type);
                    if (count <= 0) return false;
                    d.array_count = static_cast<std::size_t>(count);
                    element = clang_getArrayElementType(type);
                }
                d.type = text(clang_getTypeSpelling(element));
                return supported(d.type);
            }
            if (clang_Type_getCXXRefQualifier(type) != CXRefQualifier_None ||
                text(clang_getTypeSpelling(type)).find("volatile") != std::string::npos)
                return false;
            d.kind = Kind::Function;
            if (cursor.kind == CXCursor_Constructor) d.kind = Kind::Constructor;
            if (cursor.kind == CXCursor_Destructor) d.kind = Kind::Destructor;
            if (d.kind == Kind::Function) {
                d.type = text(clang_getTypeSpelling(clang_getCursorResultType(cursor)));
                if (!supported(d.type)) return false;
            }
            if (cursor.kind == CXCursor_CXXMethod) {
                d.is_const = clang_CXXMethod_isConst(cursor);
                d.is_static = clang_CXXMethod_isStatic(cursor);
            }
            if (cursor.kind == CXCursor_CXXMethod || cursor.kind == CXCursor_Destructor)
                d.is_virtual = clang_CXXMethod_isVirtual(cursor);
            d.variadic = clang_isFunctionTypeVariadic(type);
            const int count = clang_Cursor_getNumArguments(cursor);
            if (count < 0) return false;
            for (int i = 0; i < count; ++i) {
                const auto param = clang_Cursor_getArgument(cursor, i);
                auto spelling = text(clang_getTypeSpelling(clang_getCursorType(param)));
                if (!supported(spelling)) return false;
                d.parameters.push_back(std::move(spelling));
                d.parameter_names.push_back(name(param));
            }
            return true;
        }

        void collect(ClangUnit &unit, CXCursor parent, const std::string &owner, const std::string &path) {
            for (auto cursor: children(parent)) {
                const auto location = clang_getCursorLocation(cursor);
                if (!clang_Location_isFromMainFile(location)) continue;
                unsigned line = 0;
                clang_getExpansionLocation(location, nullptr, &line, nullptr, nullptr);
                const auto local = name(cursor);
                const auto key = owner.empty() ? local : owner + "::" + local;
                auto skip = [&] { unit.skipped.push_back(path + ":" + std::to_string(line) + " " + key); };
                switch (cursor.kind) {
                    case CXCursor_Namespace:
                    case CXCursor_StructDecl:
                    case CXCursor_ClassDecl: {
                        if (local.empty()) {
                            skip();
                            continue;
                        }
                        if (cursor.kind != CXCursor_Namespace) {
                            const bool definition = clang_isCursorDefinition(cursor);
                            if (!definition && unit.records.contains(key)) continue;
                            unit.records[key] = {{path, {}, line}, definition, {}};
                            if (!definition) continue;
                        }
                        collect(unit, cursor, key, path);
                        break;
                    }
                    case CXCursor_CXXBaseSpecifier:
                        unit.records.at(owner).bases.push_back(text(clang_getTypeSpelling(clang_getCursorType(cursor))));
                        break;
                    case CXCursor_FunctionDecl:
                    case CXCursor_CXXMethod:
                    case CXCursor_Constructor:
                    case CXCursor_Destructor:
                    case CXCursor_FieldDecl: {
                        Declaration d{};
                        d.source = path;
                        d.line = line;
                        d.owner = owner;
                        d.name = local;
                        if (local.empty() || !read_member(cursor, d)) skip();
                        else
                            unit.declarations.push_back(std::move(d));
                        break;
                    }
                    case CXCursor_ClassTemplate:
                    case CXCursor_FunctionTemplate:
                    case CXCursor_UnionDecl:
                    case CXCursor_ConversionFunction:
                        skip();
                        break;
                    default:
                        break;
                }
            }
        }
    }// namespace

    ClangUnit import_android_header(const std::filesystem::path &path) {
        const auto file = std::filesystem::absolute(path).string();
        std::unique_ptr<void, decltype(&clang_disposeIndex)> index(clang_createIndex(0, 0), clang_disposeIndex);
        if (!index) throw std::runtime_error("cannot create Clang index");
        const char *args[]{"-x", "c++-header", "-std=c++17", "--target=aarch64-linux-android21", "-ffreestanding",
                           "-nostdinc", "-isystem", DST_CLANG_RESOURCES "/include"};
        std::unique_ptr<CXTranslationUnitImpl, decltype(&clang_disposeTranslationUnit)> tu(
                clang_parseTranslationUnit(index.get(), file.c_str(), args, std::size(args), nullptr, 0, CXTranslationUnit_SkipFunctionBodies),
                clang_disposeTranslationUnit);
        if (!tu) throw std::runtime_error("cannot parse header: " + file);
        for (unsigned i = 0; i < clang_getNumDiagnostics(tu.get()); ++i) {
            std::unique_ptr<void, decltype(&clang_disposeDiagnostic)> diagnostic(clang_getDiagnostic(tu.get(), i), clang_disposeDiagnostic);
            if (clang_getDiagnosticSeverity(diagnostic.get()) >= CXDiagnostic_Error)
                throw std::runtime_error(text(clang_formatDiagnostic(diagnostic.get(), clang_defaultDiagnosticDisplayOptions())));
        }
        ClangUnit result;
        collect(result, clang_getTranslationUnitCursor(tu.get()), {}, file);
        return result;
    }

    void ClangUnit::observe(TypeKnowledge &types, std::optional<BuildScope> scope, const std::string &revision) const {
        if (scope && scope->platform != "android64") throw std::invalid_argument("expected android64 build");
        types.observe(declarations, scope, revision, "clang:android64", {"__ret", "auto"});
    }
}// namespace native_sdk
