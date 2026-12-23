#pragma once

#include <map>
#include <string>
#include <vector>

namespace native_sdk {
    struct CppLocation {
        std::string file;
        unsigned line, column, offset; // One-based line/column, zero-based byte offset.
    };

    struct CppRange {
        CppLocation begin, end; // Half-open.
    };

    struct CppFixIt {
        CppRange range;
        std::string replacement;
    };

    struct CppDiagnostic {
        enum class Severity { Ignored, Note, Warning, Error, Fatal };
        Severity severity;
        std::string category, message;
        CppLocation location;
        std::vector<CppRange> ranges;
        std::vector<CppFixIt> fixes;
        std::vector<CppDiagnostic> notes;
    };

    // A recovered declaration is a source observation, never an ABI signature.
    struct CppDeclaration {
        enum class Kind { Namespace, Record, ClassTemplate, Enum, Alias, AliasTemplate, Function, FunctionTemplate, Variable, Field };
        Kind kind;
        CppLocation location;
        CppRange extent;
        bool definition, invalid;
    };

    struct ClangAnalysis {
        std::map<std::string, std::vector<CppDeclaration>> declarations;
        std::vector<CppDiagnostic> diagnostics;
        bool has_errors() const;
    };

    ClangAnalysis analyze_cpp(const std::string &triple, const std::string &header, const std::string &filename = "DstSdk.hpp");
}// namespace native_sdk
