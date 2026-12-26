#pragma once

#include <clang-c/Index.h>

#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace native_sdk::clang_detail {
    using Diagnostic = std::unique_ptr<void, decltype(&clang_disposeDiagnostic)>;

    inline std::vector<CXCursor> children(CXCursor parent) {
        std::vector<CXCursor> result;
        clang_visitChildren(parent, [](CXCursor child, CXCursor, CXClientData data) {
            static_cast<std::vector<CXCursor> *>(data)->push_back(child);
            return CXChildVisit_Continue;
        }, &result);
        return result;
    }

    inline std::string text(CXString value) {
        const auto *raw = clang_getCString(value);
        std::string result = raw ? raw : "";
        clang_disposeString(value);
        return result;
    }

    inline auto parse(const std::string &triple, const std::string &header, const char *filename, unsigned flags, auto process) {
        std::unique_ptr<void, decltype(&clang_disposeIndex)> index(clang_createIndex(0, 0), clang_disposeIndex);
        if (!index) throw std::runtime_error("cannot initialize libclang");
        CXUnsavedFile source{filename, header.data(), static_cast<unsigned long>(header.size())};
        std::vector<const char *> args{"-x", "c++-header", "-std=c++20", "-target", triple.c_str(), "-resource-dir", DST_CLANG_RESOURCES};
        if (triple.find("android") != std::string::npos)
            args.insert(args.end(), {"-ffreestanding", "-nostdinc++"});
        if (triple.find("msvc") != std::string::npos)
            args.insert(args.end(), {"-D_CRT_USE_BUILTIN_OFFSETOF"});
        std::unique_ptr<CXTranslationUnitImpl, decltype(&clang_disposeTranslationUnit)> unit(
                clang_parseTranslationUnit(index.get(), source.Filename, args.data(), args.size(), &source, 1, flags),
                clang_disposeTranslationUnit);
        if (!unit) throw std::runtime_error("cannot parse SDK for target " + triple);
        return process(unit.get());
    }
}// namespace native_sdk::clang_detail
