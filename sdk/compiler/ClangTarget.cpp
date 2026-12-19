#include "ClangTarget.hpp"

#include <clang-c/Index.h>

#include <memory>
#include <stdexcept>

namespace dst::sdk {
    namespace {
        std::string text(CXString value) {
            const auto *raw = clang_getCString(value);
            std::string result = raw ? raw : "";
            clang_disposeString(value);
            return result;
        }
    }// namespace

    LinkNames clang_link_names(const std::string &triple, const std::string &header, const NameOffsets &offsets) {
        std::unique_ptr<void, decltype(&clang_disposeIndex)> index(clang_createIndex(0, 0), clang_disposeIndex);
        if (!index) throw std::runtime_error("cannot initialize libclang");
        CXUnsavedFile source{"DstSdk.hpp", header.data(), static_cast<unsigned long>(header.size())};
        const char *args[]{"-x", "c++-header", "-std=c++20", "-target", triple.c_str(), "-resource-dir", DST_CLANG_RESOURCES};
        std::unique_ptr<CXTranslationUnitImpl, decltype(&clang_disposeTranslationUnit)> unit(
                clang_parseTranslationUnit(index.get(), source.Filename, args, std::size(args), &source, 1, 0),
                clang_disposeTranslationUnit);
        if (!unit) throw std::runtime_error("cannot parse SDK for target " + triple);
        for (unsigned i = 0; i < clang_getNumDiagnostics(unit.get()); ++i) {
            std::unique_ptr<void, decltype(&clang_disposeDiagnostic)> diagnostic(
                    clang_getDiagnostic(unit.get(), i), clang_disposeDiagnostic);
            if (clang_getDiagnosticSeverity(diagnostic.get()) >= CXDiagnostic_Error)
                throw std::runtime_error(triple + ": " + text(clang_formatDiagnostic(diagnostic.get(), clang_defaultDiagnosticDisplayOptions())));
        }
        const auto file = clang_getFile(unit.get(), source.Filename);
        LinkNames result;
        for (const auto &[key, offset]: offsets) {
            const auto location = clang_getLocationForOffset(unit.get(), file, offset);
            const auto cursor = clang_getCursor(unit.get(), location);
            if (cursor.kind != CXCursor_FunctionDecl && cursor.kind != CXCursor_CXXMethod)
                throw std::runtime_error("no function declaration for " + key);
            auto name = text(clang_Cursor_getMangling(cursor));
            // Match Gum and dlsym, not the extra Mach-O object-file prefix.
            if (name.starts_with("__Z")) name.erase(0, 1);
            result.emplace(key, std::move(name));
        }
        return result;
    }
}// namespace dst::sdk
