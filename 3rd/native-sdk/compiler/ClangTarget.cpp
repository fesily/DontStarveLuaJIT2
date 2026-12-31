#include "ClangTarget.hpp"

#include "ClangParse.hpp"
#include "ClangAnalysis.hpp"
#include "CppAbi.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace native_sdk {
    using clang_detail::text;
    using clang_detail::children;

    static CppDeclarations::Resolved resolve_imports(const std::string &, const std::string &,
                                                     const std::vector<CppDeclarations::Reference> &);

    static unsigned file_offset(CXSourceLocation location) {
        unsigned offset = 0;
        clang_getSpellingLocation(location, nullptr, nullptr, nullptr, &offset);
        return offset;
    }

    static void index_members(CppDeclarations::Index &index, const std::string &triple, const std::string &owner,
                              const std::string &body) {
        const auto primary = owner.substr(0, owner.find('<'));
        const auto scope = primary.rfind("::");
        const auto id = primary.substr(scope == primary.npos ? 0 : scope + 2);
        const auto local = owner.substr(primary.size() - id.size());
        const auto prefix = (primary == owner ? "struct " : "template<class...> struct ") + id + " {\n";
        const auto fragment = prefix + body + "\n};";
        auto &result = index.members[owner];
        clang_detail::parse(triple, fragment, "Members.hpp", CXTranslationUnit_KeepGoing, [&](CXTranslationUnit unit) {
            const auto roots = children(clang_getTranslationUnitCursor(unit));
            const auto error = "invalid SDK member fragment for " + owner;
            if (roots.size() != 1 || roots.front().kind != (primary == owner ? CXCursor_StructDecl : CXCursor_ClassTemplate))
                throw std::runtime_error(error);
            std::map<unsigned, std::string> constants;
            bool found = false;
            for (auto cursor: children(roots.front())) {
                if (cursor.kind == CXCursor_TemplateTypeParameter) continue;
                found = true;
                const auto name = text(clang_getCursorSpelling(cursor));
                if (cursor.kind == CXCursor_FunctionTemplate) {
                    if (name == id) result.lifetime = true;
                    if (clang_isCursorDefinition(cursor)) result.local_templates.insert(name);
                    index.function_templates.insert(owner + "::" + name);
                } else if (cursor.kind == CXCursor_Constructor || cursor.kind == CXCursor_Destructor) {
                    if (clang_CXXMethod_isVirtual(cursor)) throw std::runtime_error(error);
                    result.lifetime = true;
                } else if (cursor.kind == CXCursor_CXXMethod || cursor.kind == CXCursor_ConversionFunction) {
                    if (clang_CXXMethod_isVirtual(cursor)) throw std::runtime_error(error);
                } else if (cursor.kind == CXCursor_VarDecl) {
                    const auto start = file_offset(clang_getRangeStart(clang_getCursorExtent(cursor)));
                    const auto pos = file_offset(clang_getCursorLocation(cursor));
                    const auto type = parse_type(fragment.substr(start, pos - start));
                    if (type.base_const && type.layers.empty() &&
                        (type.base == "static " + local || type.base == "static " + owner || type.base == "static " + id))
                        constants.emplace(pos, name);
                } else throw std::runtime_error(error);
            }
            if (!found) throw std::runtime_error(error);
            result.body = body;
            if (constants.empty()) return;

            // Clang drops the initializer from the AST for incomplete self types.
            // Recover only "= {...}" following a known static member, never a local variable.
            CXToken *tokens = nullptr;
            unsigned count = 0;
            clang_tokenize(unit, clang_getCursorExtent(roots.front()), &tokens, &count);
            auto dispose = [&](CXToken *p) { clang_disposeTokens(unit, p, count); };
            std::unique_ptr<CXToken, decltype(dispose)> guard(tokens, dispose);
            auto offset = [&](unsigned i) { return file_offset(clang_getTokenLocation(unit, tokens[i])); };
            auto next = [&](unsigned &i) {
                while (++i < count && clang_getTokenKind(tokens[i]) == CXToken_Comment) {}
                if (i >= count) throw std::runtime_error(error);
                return text(clang_getTokenSpelling(unit, tokens[i]));
            };
            auto start = prefix.size();
            result.body.clear();
            for (unsigned i = 0; i < count; ++i) {
                auto it = constants.find(offset(i));
                if (it == constants.end() || next(i) != "=") continue;
                const auto equal = offset(i);
                if (next(i) != "{") throw std::runtime_error(error);
                int depth = 1;
                while (depth) {
                    auto token = next(i);
                    if (token == "{") ++depth;
                    if (token == "}") --depth;
                }
                if (next(i) != ";") throw std::runtime_error(error);
                auto end = equal;
                while (end > start && (fragment[end - 1] == ' ' || fragment[end - 1] == '\t')) --end;
                result.body.append(fragment, start, end - start);
                start = offset(i);
                result.definitions += "inline const " + owner + " " + owner + "::" + it->second + " " +
                                      fragment.substr(equal, start - equal) + ";\n";
            }
            result.body.append(fragment, start, prefix.size() + body.size() - start);
        });
    }

    CppDeclarations::Index clang_declaration_index(const std::string &triple, const Product &product, const std::string &source,
                                                   const std::map<std::string, std::string> &members) {
        const auto version = "sdk_v" + product.abi;
        const auto prefix = product.ns + "::" + version + "::";
        const auto header = "namespace " + product.ns + " { inline namespace " + version + " {\n" + source + "\n}}";
        // SDK dependencies may only become visible in the final header. Use names
        // for declaration planning, then require a clean parse in clang_link_names.
        const auto analysis = analyze_cpp(triple, header);
        CppDeclarations::Index index;
        index.resolve = resolve_imports;
        for (const auto &[owner, body]: members) index_members(index, triple, owner, body);
        using Kind = CppDeclaration::Kind;
        for (const auto &[name, entries]: analysis.declarations) {
            if (!name.starts_with(prefix)) continue;
            for (const auto &entry: entries) {
                const auto local = name.substr(prefix.size());
                // Members may reference SDK types not yet visible in this preliminary parse.
                if (entry.kind == Kind::Record && entry.definition)
                    index.definitions.insert(parse_type(local).base);
                if (entry.kind == Kind::ClassTemplate && entry.definition)
                    index.template_definitions.insert(local);
                if (entry.kind == Kind::FunctionTemplate) index.function_templates.insert(local);
                if (entry.kind == Kind::Function) index.functions.insert(local);
                if (entry.invalid) continue;
                if (entry.kind == Kind::ClassTemplate || entry.kind == Kind::AliasTemplate)
                    index.templates.insert(local);
                else if (entry.kind == Kind::Record || entry.kind == Kind::Alias || entry.kind == Kind::Enum)
                    index.types.insert(local);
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

    static CXCursor referenced_import(CXCursor cursor) {
        if (cursor.kind == CXCursor_DeclRefExpr) return clang_getCursorReferenced(cursor);
        for (auto child: children(cursor)) {
            if (!clang_isExpression(child.kind)) continue;
            auto found = referenced_import(child);
            if (!clang_Cursor_isNull(found)) return found;
        }
        return clang_getNullCursor();
    }

    static CppDeclarations::Resolved resolve_imports(const std::string &triple, const std::string &prefix,
                                                     const std::vector<CppDeclarations::Reference> &refs) {
        // Redeclare concrete specializations before taking their addresses. Only a
        // first declaration belongs in the published header; probes never do.
        std::ostringstream header;
        header << prefix;
        std::map<std::string, std::string> candidates;
        std::map<std::string, unsigned> probes;
        std::ostringstream checks;
        for (const auto &ref: refs) {
            const auto &fn = *ref.contract;
            const auto &sig = fn.signature;
            std::string params = "(";
            for (const auto &param: sig.parameters) {
                if (params.size() > 1) params += ", ";
                params += param;
            }
            if (sig.variadic) params += sig.parameters.empty() ? "..." : ", ...";
            params += sig.is_const ? ") const" : ")";
            if (ref.specialize) {
                auto decl = std::string(ref.specialize_owner ? "template<> template<> " : "template<> ") +
                            sig.type + " " + ref.name + params + ";\n";
                candidates.emplace(fn.key, decl);
                header << decl;
            }
            checks << sig.type << " (";
            if (fn.form == CallForm::Member) checks << ref.owner << "::";
            checks << '*';
            probes.emplace(fn.key, static_cast<unsigned>(checks.tellp()));
            checks << "check_" << probes.size() << ')';
            if (fn.form == CallForm::Data) {
                if (sig.array_count) checks << '[' << sig.array_count << ']';
            } else checks << params;
            checks << " = &" << ref.name << ";\n";
        }
        header << "namespace sdk_import_checks {\n";
        const auto start = static_cast<unsigned>(header.tellp());
        header << checks.str() << "}}}\n";
        return parse_header(triple, header.str(), "DstSdk.hpp", [&](CXTranslationUnit unit) {
            CppDeclarations::Resolved result;
            const auto file = clang_getFile(unit, "DstSdk.hpp");
            for (const auto &[key, offset]: probes) {
                const auto probe = clang_getCursor(unit, clang_getLocationForOffset(unit, file, start + offset));
                const auto decl = referenced_import(probe);
                if ((decl.kind != CXCursor_FunctionDecl && decl.kind != CXCursor_CXXMethod && decl.kind != CXCursor_VarDecl) ||
                    clang_getCursorLinkage(decl) != CXLinkage_External || !clang_Cursor_isNull(clang_getCursorDefinition(decl)) ||
                    (decl.kind == CXCursor_CXXMethod && clang_CXXMethod_isVirtual(decl)))
                    throw std::runtime_error("expected external non-virtual import declaration: " + key);
                // A base member pointer can implicitly convert to a derived member
                // pointer. Direct imports cannot perform that receiver adjustment.
                const auto type = clang_getCursorType(probe);
                if (type.kind == CXType_MemberPointer &&
                    !clang_equalTypes(clang_getCanonicalType(clang_Type_getClassType(type)),
                                      clang_getCanonicalType(clang_getCursorType(clang_getCursorSemanticParent(decl)))))
                    throw std::runtime_error("wrong member owner: " + key);
                unsigned location = 0;
                clang_getExpansionLocation(clang_getCursorLocation(clang_getCanonicalCursor(decl)), nullptr, nullptr, nullptr, &location);
                if (candidates.contains(key) && location >= prefix.size()) result.declarations += candidates.at(key);
                result.links.emplace(key, mangling(decl));
            }
            return result;
        });
    }

    static std::string special_member(CXCursor probe, CppAbi abi, const std::string &variant, const std::string &key) {
        const auto owner = clang_getTypeDeclaration(clang_getPointeeType(clang_getCursorResultType(probe)));
        const auto kind = supports_entry(abi, Kind::Constructor, variant) ? CXCursor_Constructor : CXCursor_Destructor;
        const auto params = clang_getCanonicalType(clang_getCursorType(probe));
        for (auto member: children(owner)) {
            if (member.kind != kind) continue;
            const auto type = clang_getCanonicalType(clang_getCursorType(member));
            if (clang_getNumArgTypes(type) != clang_getNumArgTypes(params) ||
                clang_isFunctionTypeVariadic(type) != clang_isFunctionTypeVariadic(params)) continue;
            bool matches = true;
            for (int i = 0; i < clang_getNumArgTypes(type); ++i)
                if (!clang_equalTypes(clang_getArgType(type, i), clang_getArgType(params, i))) matches = false;
            if (!matches) continue;
            if (clang_getCursorLinkage(member) != CXLinkage_External || clang_CXXMethod_isDefaulted(member) ||
                !clang_Cursor_isNull(clang_getCursorDefinition(member)))
                throw std::runtime_error("expected external special member declaration: " + key);
            std::unique_ptr<CXStringSet, decltype(&clang_disposeStringSet)> names(
                clang_Cursor_getCXXManglings(member), clang_disposeStringSet);
            std::set<std::string> links;
            for (unsigned i = 0; names && i < names->Count; ++i) {
                std::string name = clang_getCString(names->Strings[i]);
                if (name.starts_with("__Z")) name.erase(0, 1);
                links.insert(std::move(name));
            }
            if (abi == CppAbi::Msvc) {
                for (const auto &name: links)
                    if ((variant == "ctor" && name.starts_with("??0")) ||
                        (variant == "dtor" && name.starts_with("??1"))) return name;
            } else {
                // Identify the variant by the differing digit in Clang's actual
                // sibling names. The same text can occur in an identifier.
                for (const auto &name: links) {
                    for (auto pos = name.find(variant); pos != name.npos; pos = name.find(variant, pos + 1)) {
                        auto sibling = name;
                        sibling[pos + 1] = variant[1] == '1' ? '2' : '1';
                        if (links.contains(sibling)) return name;
                    }
                }
            }
            throw std::runtime_error("target does not emit special member variant: " + key);
        }
        throw std::runtime_error("missing special member declaration: " + key);
    }

    LinkNames clang_link_names(const std::string &triple, const std::string &header, const NameOffsets &offsets) {
        return parse_header(triple, header, "DstSdk.hpp", [&](CXTranslationUnit unit) {
            const auto file = clang_getFile(unit, "DstSdk.hpp");
            LinkNames result;
            for (const auto &[key, location]: offsets) {
                const auto cursor = clang_getCursor(unit, clang_getLocationForOffset(unit, file, location.offset));
                if (!location.native_variant.empty()) {
                    result.emplace(key, special_member(cursor, cpp_abi(triple), location.native_variant, key));
                    continue;
                }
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
