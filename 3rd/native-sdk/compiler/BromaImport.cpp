#include "SdkIR.hpp"

#include <broma.hpp>
#include <tao/pegtl.hpp>

#include <charconv>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace native_sdk {
    namespace {
        using namespace tao::pegtl;

        // Extract SDK-only top-level declarations without changing Broma's source line numbers.
        struct comment : sor<seq<TAO_PEGTL_STRING("//"), until<eolf>>,
                             if_must<TAO_PEGTL_STRING("/*"), until<TAO_PEGTL_STRING("*/")>>> {};
        struct space_rule : star<sor<ascii::space, comment>> {};
        template<char Q>
        struct quoted : seq<one<Q>, until<one<Q>, sor<seq<one<'\\'>, any>, any>>> {};
        struct block : seq<one<'{'>, until<one<'}'>, sor<comment, quoted<'"'>, quoted<'\''>, block, any>>> {};
        struct field : until<one<';'>, sor<comment, not_one<'{', '}', ';'>>> {};
        struct owner : ascii::identifier {};
        struct index_rule : plus<ascii::digit> {};
        struct slot : seq<one<'['>, space_rule, index_rule, space_rule, one<']'>, space_rule, field> {};
        struct global : if_must<TAO_PEGTL_KEYWORD("global"), plus<ascii::space>, field> {};
        struct subobject : ascii::identifier {};
        struct parent : ascii::identifier {};
        struct table : if_must<TAO_PEGTL_KEYWORD("vtable"), plus<ascii::space>, owner, space_rule,
                               opt<TAO_PEGTL_KEYWORD("as"), plus<ascii::space>, subobject, space_rule>,
                               opt<one<':'>, space_rule, parent, space_rule>,
                               sor<one<';'>, seq<one<'{'>, space_rule, plus<slot, space_rule>, one<'}'>, opt<one<';'>>>>> {};
        struct data : sor<global, table> {};
        struct class_name : ascii::identifier {};
        struct dynamic_member : if_must<TAO_PEGTL_KEYWORD("dynamic"), plus<ascii::space>, field> {};
        struct member : until<sor<one<';'>, block, at<one<'}'>>>, sor<comment, quoted<'"'>, quoted<'\''>, any>> {};
        struct record : seq<TAO_PEGTL_KEYWORD("class"), space_rule, class_name, space_rule,
                            opt<one<':'>, until<at<one<'{'>>, sor<comment, not_one<';', '}'>>>>, one<'{'>,
                            until<one<'}'>, sor<comment, ascii::space, dynamic_member, member>>> {};
        // Never interpret parameter names, members or function bodies as SDK keywords.
        struct ordinary : until<sor<one<';'>, block, eof>, sor<comment, quoted<'"'>, quoted<'\''>, any>> {};
        struct source_file : until<eof, sor<comment, ascii::space, seq<one<'#'>, until<eolf>>, data, record, ordinary>> {};

        struct DataInput {
            std::string &remaining;
            std::vector<Declaration> &declarations;
            Declaration current{};
            std::size_t index = 0;
            std::string record_name{};
        };
        template<class Rule>
        struct action : nothing<Rule> {};
        template<>
        struct action<class_name> {
            static void apply(const auto &in, DataInput &state) { state.record_name = in.string(); }
        };
        template<>
        struct action<owner> {
            static void apply(const auto &in, DataInput &state) {
                state.current.owner = in.string();
                state.current.name = "vtable";
                state.current.type = in.string() + "VTable";
                state.current.vtable.emplace();
                state.current.vtable->owner = in.string();
                state.current.vtable->subobject = in.string();
                state.current.vtable->type = state.current.type;
            }
        };
        template<>
        struct action<subobject> {
            static void apply(const auto &in, DataInput &state) {
                auto &d = state.current;
                if (d.owner == in.string()) throw parse_error("secondary view requires a different subobject", in.position());
                d.vtable->subobject = in.string();
                d.name += "_as_" + in.string();
                d.type += "_as_" + in.string();
                d.vtable->type = d.type;
            }
        };
        template<>
        struct action<parent> {
            static void apply(const auto &in, DataInput &state) { state.current.vtable->parent = in.string(); }
        };
        template<>
        struct action<index_rule> {
            static void apply(const auto &in, DataInput &state) {
                if (std::from_chars(in.begin(), in.end(), state.index).ec != std::errc{} || state.index > 65535)
                    throw parse_error("invalid vtable slot", in.position());
            }
        };
        template<>
        struct action<field> {
            static void apply(const auto &in, DataInput &state) {
                auto &d = state.current;
                const auto record = d.vtable ? d.vtable->owner : std::string("SDKData");
                auto parsed = broma::parse_string("class " + record + " {\n" + in.string() + "\n}");
                if (parsed.isErr() || parsed.unwrap().classes.size() != 1 || parsed.unwrap().classes.front().fields.size() != 1)
                    throw parse_error("invalid data declaration", in.position());
                const auto &member = parsed.unwrap().classes.front().fields.front();
                if (d.owner.empty()) {
                    const auto *value = member.template get_as<broma::MemberField>();
                    if (!value) throw parse_error("expected global variable", in.position());
                    const auto type = parse_type(value->type.name);
                    if ((!value->count && in.string_view().find('[') != std::string_view::npos) ||
                        (type.layers.empty() && type.base == "void") ||
                        (!type.layers.empty() && type.layers.back() != TypeLayer::Pointer &&
                         type.layers.back() != TypeLayer::ConstPointer))
                        throw parse_error("expected object type", in.position());
                    d.name = value->name;
                    d.type = value->type.name;
                    d.array_count = value->count;
                    return;
                }
                const auto *fn = member.template get_as<broma::FunctionBindField>();
                if (!fn || (fn->prototype.type != broma::FunctionType::Normal && fn->prototype.type != broma::FunctionType::Dtor) ||
                    fn->prototype.is_static || fn->prototype.is_variadic || fn->prototype.is_callback ||
                    !fn->inner.empty() || in.string_view().find('=') != std::string_view::npos)
                    throw parse_error("expected vtable method prototype", in.position());
                const auto &p = fn->prototype;
                VTableSlot entry{p.name, p.ret.name, {}, p.is_const};
                if (p.type == broma::FunctionType::Dtor) {
                    if (!p.args.empty() || p.is_const || p.name != "~" + d.owner)
                        throw parse_error("invalid vtable destructor", in.position());
                    entry = {"sdk_destructor", "", {}, false, true};
                }
                for (const auto &[type, name]: p.args) entry.parameters.push_back(type.name);
                if (!d.vtable->slots.emplace(state.index, std::move(entry)).second)
                    throw parse_error("duplicate vtable slot", in.position());
            }
        };
        template<>
        struct action<data> {
            static void apply(const auto &in, DataInput &state) {
                auto &d = state.current;
                d.kind = Kind::Global;
                d.source = in.position().source;
                d.line = in.position().line;
                state.declarations.push_back(std::move(d));
                d = {};
                const auto start = in.position().byte;
                for (std::size_t i = 0; i < in.size(); ++i) {
                    auto &c = state.remaining[start + i];
                    if (c != '\n' && c != '\r') c = ' ';
                }
            }
        };
        template<>
        struct action<dynamic_member> {
            static void apply(const auto &in, DataInput &state) {
                action<data>::apply(in, state);
                auto &d = state.declarations.back();
                d.kind = Kind::Field;
                d.owner = state.record_name;
                d.dynamic_field = true;
            }
        };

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
        std::ifstream file(path, std::ios::binary);
        if (!file) throw std::runtime_error("cannot open declaration file: " + path.string());
        const std::string text(std::istreambuf_iterator<char>(file), {});
        std::vector<Declaration> declarations;
        std::string remaining;
        if (text.find("global") != text.npos || text.find("vtable") != text.npos || text.find("dynamic") != text.npos) {
            remaining = text;
            memory_input input(text, path.string());
            DataInput state{remaining, declarations};
            parse<source_file, action>(input, state);
            for (auto &d: declarations) d.source = std::filesystem::weakly_canonical(path).string();
            memory_input rest(remaining, path.string());
            if (parse<seq<space_rule, eof>>(rest)) return declarations;
        }
        auto parsed = broma::parse_string(declarations.empty() ? text : remaining, path.parent_path(), path.string());
        if (parsed.isErr()) {
            std::string message = "Failed to parse Broma file: " + path.string();
            const auto &error = parsed.unwrapErr();
            for (const auto &detail: error.messages) {
                message += "\n" + detail;
            }
            throw std::runtime_error(message);
        }

        const auto &root = parsed.unwrap();
        for (const auto &cls: root.classes) {
            auto &record = declarations.emplace_back();
            record.kind = Kind::Record;
            record.name = cls.name;
            record.source = cls.source;
            record.line = cls.line;
            for (const auto &base: cls.superclasses) {
                DirectBase entry{base.name, {}};
                if (base.platform != broma::Platform::All) {
                    for (auto platform: {"win", "imac", "m1", "ios", "android32", "android64"})
                        if ((base.platform & broma::str_to_platform(platform)) != broma::Platform::None)
                            entry.platforms.insert(platform);
                    if (entry.platforms.empty()) throw std::runtime_error("unknown base platform: " + base.name);
                }
                record.bases.push_back(std::move(entry));
            }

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
