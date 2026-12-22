#include "ClangTarget.hpp"

#include "ClangParse.hpp"
#include "ClangAnalysis.hpp"

#include <algorithm>
#include <cctype>

namespace native_sdk {
    using clang_detail::text;
    using clang_detail::children;

    CppDeclarations::Index clang_declaration_index(const std::string &triple, const Product &product, const std::string &source) {
        const auto version = "sdk_v" + product.abi;
        const auto prefix = product.ns + "::" + version + "::";
        const auto header = "namespace " + product.ns + " { inline namespace " + version + " {\n" + source + "\n}}";
        // SDK dependencies may only become visible in the final header. Use names
        // for declaration planning, then require a clean parse in clang_link_names.
        const auto analysis = analyze_cpp(triple, header);
        CppDeclarations::Index index;
        using Kind = CppDeclaration::Kind;
        for (const auto &[name, entries]: analysis.declarations) {
            if (!name.starts_with(prefix)) continue;
            for (const auto &entry: entries) {
                if (entry.invalid) continue;
                if (entry.kind == Kind::ClassTemplate || entry.kind == Kind::AliasTemplate)
                    index.templates.insert(name.substr(prefix.size()));
                else if (entry.kind == Kind::Record || entry.kind == Kind::Alias || entry.kind == Kind::Enum)
                    index.types.insert(name.substr(prefix.size()));
            }
        }
        return index;
    }

    static auto parse_header(const std::string &triple, const std::string &header, const char *filename, auto process) {
        return clang_detail::parse(triple, header, filename, CXTranslationUnit_None, [&](CXTranslationUnit unit) {
            for (unsigned i = 0; i < clang_getNumDiagnostics(unit); ++i) {
                clang_detail::Diagnostic diagnostic(clang_getDiagnostic(unit, i), clang_disposeDiagnostic);
                if (clang_getDiagnosticSeverity(diagnostic.get()) >= CXDiagnostic_Error)
                    throw std::runtime_error(triple + ": " + text(clang_formatDiagnostic(diagnostic.get(), clang_defaultDiagnosticDisplayOptions())));
            }
            return process(unit);
        });
    }

    static std::string mangling(CXCursor cursor) {
        auto name = text(clang_Cursor_getMangling(cursor));
        // Match Gum and dlsym, not the extra Mach-O object-file prefix.
        if (name.starts_with("__Z")) name.erase(0, 1);
        return name;
    }

    LinkNames clang_link_names(const std::string &triple, const std::string &header, const NameOffsets &offsets) {
        return parse_header(triple, header, "DstSdk.hpp", [&](CXTranslationUnit unit) {
            const auto file = clang_getFile(unit, "DstSdk.hpp");
            LinkNames result;
            for (const auto &[key, offset]: offsets) {
                const auto cursor = clang_getCursor(unit, clang_getLocationForOffset(unit, file, offset));
                if (cursor.kind != CXCursor_FunctionDecl && cursor.kind != CXCursor_CXXMethod && cursor.kind != CXCursor_VarDecl)
                    throw std::runtime_error("no import declaration for " + key);
                result.emplace(key, mangling(cursor));
            }
            return result;
        });
    }

    static void validate_record(CXCursor record, const std::string &name) {
        const bool interface = clang_CXXRecord_isAbstract(record);
        for (auto member: children(record)) {
            if (member.kind == CXCursor_CXXAccessSpecifier) continue;
            if (!interface && member.kind == CXCursor_FieldDecl) continue;
            if (interface && member.kind == CXCursor_CXXMethod && clang_CXXMethod_isPureVirtual(member) &&
                clang_getCXXAccessSpecifier(member) == CX_CXXPublic && !clang_Cursor_isVariadic(member)) continue;
            if (interface && member.kind == CXCursor_Destructor && clang_CXXMethod_isDefaulted(member) &&
                clang_getCXXAccessSpecifier(member) == CX_CXXProtected && !clang_CXXMethod_isVirtual(member)) continue;
            throw std::runtime_error("expected data-only record or pure virtual interface: " + name);
        }
    }

    static std::string service_type(CXCursor fn, const std::string &id, const std::string &name) {
        if (!name.starts_with("Get") || name.size() == 3 || clang_Cursor_getNumArguments(fn) != 0) return {};
        auto result = clang_getCanonicalType(clang_getCursorResultType(fn));
        if (result.kind != CXType_Pointer) return {};
        auto type = clang_getPointeeType(result);
        if (type.kind != CXType_Record || clang_isConstQualifiedType(type) || clang_isVolatileQualifiedType(type)) return {};
        auto record = clang_getCursorDefinition(clang_getTypeDeclaration(type));
        if (clang_Cursor_isNull(record) || !clang_CXXRecord_isAbstract(record)) return {};
        auto expected = id + "::I" + name.substr(3);
        if (text(clang_getTypeSpelling(type)) != expected) return {};
        if (clang_getFunctionTypeCallingConv(clang_getCursorType(fn)) != CXCallingConv_C)
            throw std::runtime_error("unsupported service calling convention: " + name);
        return expected;
    }

    CppHeaders clang_extension(const std::string &id, const std::string &triple, const std::string &header) {
        auto lower = id;
        std::ranges::transform(lower, lower.begin(), [](unsigned char c) { return std::tolower(c); });
        if (lower.empty() || lower.size() > 63 || lower.front() < 'a' || lower.front() > 'z' ||
            lower.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") != lower.npos ||
            lower == "dst" || lower == "dstsdk" || lower == "native_sdk" || lower == "nativemodule" ||
            lower == "nativeservice" || lower == "std")
            throw std::runtime_error("invalid or reserved extension namespace: " + id);
        return parse_header(triple, header, (id + ".hpp").c_str(), [&](CXTranslationUnit unit) {
            // Only the published header is covered by the contract digest.
            bool included = false;
            clang_getInclusions(unit, [](CXFile, CXSourceLocation *, unsigned depth, CXClientData data) {
                if (depth) *static_cast<bool *>(data) = true;
            }, &included);
            if (included) throw std::runtime_error("extension header must be self-contained without includes");
            std::vector<ImportContract> contracts;
            std::set<std::string> names;
            for (const auto ns: children(clang_getTranslationUnitCursor(unit))) {
                if (ns.kind != CXCursor_Namespace || text(clang_getCursorSpelling(ns)) != id)
                    throw std::runtime_error("expected top-level namespace " + id);
                for (const auto cursor: children(ns)) {
                    const auto name = text(clang_getCursorSpelling(cursor));
                    if (cursor.kind == CXCursor_StructDecl || cursor.kind == CXCursor_ClassDecl) {
                        if (clang_isCursorDefinition(cursor)) validate_record(cursor, name);
                        continue;
                    }
                    if (cursor.kind == CXCursor_EnumDecl || cursor.kind == CXCursor_TypeAliasDecl ||
                        cursor.kind == CXCursor_TypedefDecl) continue;
                    if (cursor.kind != CXCursor_FunctionDecl || clang_isCursorDefinition(cursor) ||
                        clang_getCursorLinkage(cursor) != CXLinkage_External || clang_Cursor_isFunctionInlined(cursor) ||
                        clang_Cursor_isVariadic(cursor) || clang_getCursorVisibility(cursor) == CXVisibility_Hidden)
                        throw std::runtime_error("expected external function declaration: " + name);
                    if (!clang_equalCursors(cursor, clang_getCanonicalCursor(cursor))) continue;
                    auto symbol = mangling(cursor);
                    if ((!symbol.starts_with("_Z") && !symbol.starts_with('?')) || !names.insert(symbol).second)
                        throw std::runtime_error("invalid or duplicate extension symbol: " + name);
                    Signature signature{};
                    signature.kind = Kind::Function;
                    signature.type = text(clang_getTypeSpelling(clang_getCanonicalType(clang_getCursorResultType(cursor))));
                    std::string key = id + "::" + name + "(";
                    for (int i = 0; i < clang_Cursor_getNumArguments(cursor); ++i) {
                        const auto type = clang_getCursorType(clang_Cursor_getArgument(cursor, i));
                        signature.parameters.push_back(text(clang_getTypeSpelling(clang_getCanonicalType(type))));
                        if (i) key += ",";
                        key += signature.parameters.back();
                    }
                    contracts.push_back({key + ")", CallForm::Free, std::move(signature), std::move(symbol),
                                         service_type(cursor, id, name)});
                }
            }
            if (contracts.empty()) throw std::runtime_error("no extension functions in " + id);
            std::ranges::sort(contracts, {}, &ImportContract::key);
            return generate_extension(id, triple, header, contracts);
        });
    }
}// namespace native_sdk
