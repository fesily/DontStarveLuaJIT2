#include "ClangLayout.hpp"

#include <clang/AST/DeclTemplate.h>
#include <clang/AST/RecordLayout.h>
#include <clang/Frontend/ASTUnit.h>
#include <clang/Tooling/Tooling.h>
#include <llvm/Support/MemoryBuffer.h>

#include <stdexcept>

namespace native_sdk {
    namespace {
        void collect(AndroidLayouts &result, const clang::DeclContext &parent, clang::ASTContext &context,
                     const std::string &path) {
            auto &sources = context.getSourceManager();
            auto source = [&](clang::SourceLocation loc) -> SourceRef {
                return {path, {}, sources.getExpansionLineNumber(loc)};
            };
            for (const auto *decl: parent.decls()) {
                if (decl->isImplicit() || !sources.isWrittenInMainFile(sources.getExpansionLoc(decl->getLocation()))) continue;
                if (const auto *ns = llvm::dyn_cast<clang::NamespaceDecl>(decl)) {
                    if (!ns->isAnonymousNamespace()) collect(result, *ns, context, path);
                    continue;
                }
                const auto *record = llvm::dyn_cast<clang::CXXRecordDecl>(decl);
                if (!record || !record->isCompleteDefinition() || record->isDependentType() || !record->getIdentifier() ||
                    record->isUnion() || llvm::isa<clang::ClassTemplateSpecializationDecl>(record))
                    continue;
                const auto &layout = context.getASTRecordLayout(record);
                RecordLayout item{source(record->getLocation()), static_cast<std::uint64_t>(layout.getSize().getQuantity()), static_cast<std::uint64_t>(layout.getAlignment().getQuantity()), {}};
                for (const auto &base: record->bases()) {
                    const auto *target = base.getType()->getAsCXXRecordDecl();
                    const auto offset = base.isVirtual() ? layout.getVBaseClassOffset(target) : layout.getBaseClassOffset(target);
                    item.offsets.push_back({base.getType().getAsString(),
                                            base.isVirtual() ? TypeProperty::VirtualBaseOffset : TypeProperty::BaseOffset,
                                            static_cast<std::uint64_t>(offset.getQuantity()), source(base.getBeginLoc())});
                }
                for (const auto *field: record->fields()) {
                    if (!field->getIdentifier()) continue;
                    const auto bits = layout.getFieldOffset(field->getFieldIndex());
                    std::optional<std::uint64_t> bytes;
                    if (!field->isBitField() && bits % 8 == 0) bytes = bits / 8;
                    item.offsets.push_back({field->getNameAsString(), TypeProperty::FieldOffset, bytes, source(field->getLocation())});
                }
                result.records.emplace(record->getQualifiedNameAsString(), std::move(item));
                collect(result, *record, context, path);
            }
        }
    }// namespace

    AndroidLayouts import_android_layouts(const std::filesystem::path &path) {
        const auto file = std::filesystem::absolute(path).string();
        auto input = llvm::MemoryBuffer::getFile(file);
        if (!input) throw std::runtime_error("cannot open header: " + file);
        auto ast = clang::tooling::buildASTFromCodeWithArgs((*input)->getBuffer(),
                                                            {"-x", "c++-header", "-std=c++17", "--target=aarch64-linux-android21", "-ffreestanding",
                                                             "-nostdinc", "-isystem", DST_CLANG_RESOURCES "/include", "-Wno-inconsistent-missing-override"},
                                                            file);
        if (!ast || ast->getDiagnostics().hasErrorOccurred()) throw std::runtime_error("invalid layout header: " + file);
        AndroidLayouts result;
        auto &context = ast->getASTContext();
        collect(result, *context.getTranslationUnitDecl(), context, file);
        return result;
    }

    void AndroidLayouts::observe(TypeKnowledge &types, const BuildScope &scope, const std::string &revision) const {
        if (scope.platform != "android64") throw std::invalid_argument("expected android64 build");
        auto add = [&](TypeSubject subject, std::optional<std::uint64_t> bytes, SourceRef source) {
            source.revision = revision;
            TypeValue value;
            if (bytes) value = *bytes;
            types.add(std::move(subject), {value, bytes ? std::to_string(*bytes) : "?", {std::move(source), {}, "clang:android64:layout", {}}, scope});
        };
        for (const auto &[key, record]: records) {
            add({key, TypeProperty::Size}, record.size, record.source);
            add({key, TypeProperty::Alignment}, record.alignment, record.source);
            for (const auto &entry: record.offsets)
                add({key + "::" + entry.name, entry.property}, entry.bytes, entry.source);
        }
    }
}// namespace native_sdk
