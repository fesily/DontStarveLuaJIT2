#include "ClangAnalysis.hpp"
#include "ClangParse.hpp"

#include <algorithm>
#include <optional>

namespace native_sdk {
    namespace {
        using clang_detail::text;
        using Kind = CppDeclaration::Kind;

        CppLocation location(CXSourceLocation source) {
            CXFile file = nullptr;
            CppLocation result{};
            clang_getExpansionLocation(source, &file, &result.line, &result.column, &result.offset);
            if (file) result.file = text(clang_getFileName(file));
            return result;
        }

        CppRange range(CXSourceRange source) {
            return {location(clang_getRangeStart(source)), location(clang_getRangeEnd(source))};
        }

        CppDiagnostic diagnostic(CXDiagnostic source) {
            CppDiagnostic result{};
            result.severity = static_cast<CppDiagnostic::Severity>(clang_getDiagnosticSeverity(source));
            result.category = text(clang_getDiagnosticCategoryText(source));
            result.message = text(clang_getDiagnosticSpelling(source));
            result.location = location(clang_getDiagnosticLocation(source));
            for (unsigned i = 0; i < clang_getDiagnosticNumRanges(source); ++i)
                result.ranges.push_back(range(clang_getDiagnosticRange(source, i)));
            for (unsigned i = 0; i < clang_getDiagnosticNumFixIts(source); ++i) {
                CXSourceRange edit{};
                auto replacement = text(clang_getDiagnosticFixIt(source, i, &edit));
                result.fixes.push_back({range(edit), std::move(replacement)});
            }
            if (auto notes = clang_getChildDiagnostics(source)) {
                for (unsigned i = 0; i < clang_getNumDiagnosticsInSet(notes); ++i) {
                    clang_detail::Diagnostic note(clang_getDiagnosticInSet(notes, i), clang_disposeDiagnostic);
                    result.notes.push_back(diagnostic(note.get()));
                }
            }
            return result;
        }

        std::optional<Kind> kind(CXCursorKind cursor) {
            switch (cursor) {
                case CXCursor_Namespace: return Kind::Namespace;
                case CXCursor_ClassDecl:
                case CXCursor_StructDecl:
                case CXCursor_UnionDecl: return Kind::Record;
                case CXCursor_ClassTemplate:
                case CXCursor_ClassTemplatePartialSpecialization: return Kind::ClassTemplate;
                case CXCursor_EnumDecl: return Kind::Enum;
                case CXCursor_TypeAliasDecl:
                case CXCursor_TypedefDecl: return Kind::Alias;
                case CXCursor_TypeAliasTemplateDecl: return Kind::AliasTemplate;
                case CXCursor_FunctionDecl:
                case CXCursor_CXXMethod:
                case CXCursor_Constructor:
                case CXCursor_Destructor:
                case CXCursor_ConversionFunction: return Kind::Function;
                case CXCursor_FunctionTemplate: return Kind::FunctionTemplate;
                case CXCursor_VarDecl: return Kind::Variable;
                case CXCursor_FieldDecl: return Kind::Field;
                default: return {};
            }
        }

        // Semantic parents keep out-of-line members in their declaring class.
        std::string qualified_name(CXCursor cursor) {
            std::string key;
            while (!clang_Cursor_isNull(cursor) && cursor.kind != CXCursor_TranslationUnit) {
                if (cursor.kind != CXCursor_LinkageSpec && cursor.kind != CXCursor_UnexposedDecl) {
                    auto name = text(clang_getCursorSpelling(cursor));
                    if (name.empty()) return {};
                    if (cursor.kind == CXCursor_ClassTemplatePartialSpecialization ||
                        (kind(cursor.kind) == Kind::Record && !clang_Cursor_isNull(clang_getSpecializedCursorTemplate(cursor))))
                        name = text(clang_getCursorDisplayName(cursor));
                    key = key.empty() ? name : name + "::" + key;
                }
                cursor = clang_getCursorSemanticParent(cursor);
            }
            return key;
        }

        void collect(CXCursor parent, ClangAnalysis &result) {
            for (auto cursor: clang_detail::children(parent)) {
                auto source = clang_getCursorLocation(cursor);
                if (!clang_Location_isFromMainFile(source)) continue;
                if (cursor.kind == CXCursor_LinkageSpec || cursor.kind == CXCursor_UnexposedDecl) {
                    collect(cursor, result);
                    continue;
                }
                auto category = kind(cursor.kind);
                if (!category) continue;
                auto key = qualified_name(cursor);
                if (key.empty()) continue;
                result.declarations[key].push_back({*category, location(source), range(clang_getCursorExtent(cursor)),
                                                    clang_isCursorDefinition(cursor) != 0, clang_isInvalidDeclaration(cursor) != 0});
                if (*category == Kind::Namespace || *category == Kind::Record || *category == Kind::ClassTemplate)
                    collect(cursor, result);
            }
        }
    }// namespace

    bool ClangAnalysis::has_errors() const {
        return std::ranges::any_of(diagnostics, [](const auto &d) { return d.severity >= CppDiagnostic::Severity::Error; });
    }

    ClangAnalysis analyze_cpp(const std::string &triple, const std::string &header, const std::string &filename) {
        return clang_detail::parse(triple, header, filename.c_str(), CXTranslationUnit_KeepGoing, [](CXTranslationUnit unit) {
            ClangAnalysis result;
            for (unsigned i = 0; i < clang_getNumDiagnostics(unit); ++i) {
                clang_detail::Diagnostic item(clang_getDiagnostic(unit, i), clang_disposeDiagnostic);
                result.diagnostics.push_back(diagnostic(item.get()));
            }
            collect(clang_getTranslationUnitCursor(unit), result);
            return result;
        });
    }
}// namespace native_sdk
