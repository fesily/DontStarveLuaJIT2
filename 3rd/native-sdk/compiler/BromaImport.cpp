#include "SdkIR.hpp"
#include "NameGrammar.hpp"

#include <broma.hpp>
#include <tao/pegtl.hpp>

#include <algorithm>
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
        struct owner : names::record_name {};
        struct index_rule : plus<ascii::digit> {};
        struct slot : seq<one<'['>, space_rule, index_rule, space_rule, one<']'>, space_rule, field> {};
        struct global : if_must<TAO_PEGTL_KEYWORD("global"), plus<ascii::space>, field> {};
        struct subobject : ascii::identifier {};
        struct parent : names::record_name {};
        struct table : if_must<TAO_PEGTL_KEYWORD("vtable"), plus<ascii::space>, owner, space_rule,
                               opt<TAO_PEGTL_KEYWORD("as"), plus<ascii::space>, subobject, space_rule>,
                               opt<one<':'>, space_rule, parent, space_rule>,
                               sor<one<';'>, seq<one<'{'>, space_rule, plus<slot, space_rule>, one<'}'>, opt<one<';'>>>>> {};
        struct data : sor<global, table> {};
        struct address_kind : sor<TAO_PEGTL_KEYWORD("function"), TAO_PEGTL_KEYWORD("data")> {};
        struct address_name : names::target_name {};
        struct address_alias : ascii::identifier {};
        struct address : if_must<seq<TAO_PEGTL_KEYWORD("address"), plus<ascii::space>, at<address_kind>>,
                                 address_kind, plus<ascii::space>, address_name, space_rule,
                                 opt<TAO_PEGTL_KEYWORD("as"), plus<ascii::space>, address_alias, space_rule>, one<';'>> {};
        struct alias_name : ascii::identifier {};
        struct alias_result : plus<sor<names::instance, ascii::alnum, ascii::space, one<'_', ':', '*', '&'>>> {};
        struct alias_args : names::arguments {};
        struct type_alias : if_must<TAO_PEGTL_KEYWORD("using"), plus<ascii::space>, alias_name, space_rule,
                                     one<'='>, space_rule, alias_result,
                                     opt<one<'('>, space_rule, one<'*'>, space_rule, one<')'>, space_rule, alias_args>,
                                     space_rule, one<';'>> {};
        struct class_name : names::record_name {};
        struct value_name : names::record_name {};
        struct value_member : seq<field> {};
        struct value_record : if_must<TAO_PEGTL_KEYWORD("value"), plus<ascii::space>, value_name, space_rule,
                                      one<'{'>, space_rule, plus<value_member, space_rule>, one<'}'>, opt<one<';'>>> {};
        struct enum_name : ascii::identifier {};
        struct enum_base : list<ascii::identifier, plus<ascii::space>> {};
        struct item_name : ascii::identifier {};
        struct item_number : seq<opt<one<'-'>>, sor<seq<one<'0'>, one<'x', 'X'>, plus<ascii::xdigit>>, plus<ascii::digit>>> {};
        struct enum_item : seq<item_name, space_rule, one<'='>, space_rule, item_number, space_rule> {};
        struct enumeration : if_must<TAO_PEGTL_KEYWORD("enum"), plus<ascii::space>, TAO_PEGTL_KEYWORD("class"),
                                     plus<ascii::space>, enum_name, space_rule, one<':'>, space_rule, enum_base, space_rule,
                                     sor<one<';'>, seq<one<'{'>, space_rule, list_tail<enum_item, seq<one<','>, space_rule>>,
                                                        one<'}'>, opt<one<';'>>>>> {};
        struct dynamic_member : if_must<TAO_PEGTL_KEYWORD("dynamic"), plus<ascii::space>, field> {};
        // Leave static methods and their bodies to Broma.
        struct static_data : seq<TAO_PEGTL_KEYWORD("static"), plus<ascii::space>,
                                 at<until<one<';'>, sor<comment, names::instance, not_one<'(', '{', '}', ';'>>>>, field> {};
        struct member : until<sor<one<';'>, block, at<one<'}'>>>, sor<comment, quoted<'"'>, quoted<'\''>, any>> {};
        struct nested_name : ascii::identifier {};
        struct nested_forward : seq<TAO_PEGTL_KEYWORD("struct"), plus<ascii::space>, nested_name, space_rule, one<';'>> {};
        struct record : seq<opt<TAO_PEGTL_KEYWORD("complete"), space_rule>, TAO_PEGTL_KEYWORD("class"), space_rule, class_name, space_rule,
                            opt<one<':'>, until<at<one<'{'>>, sor<comment, not_one<';', '}'>>>>, one<'{'>,
                            until<one<'}'>, sor<comment, ascii::space, nested_forward, value_record, dynamic_member, static_data, member>>> {};
        // Never interpret parameter names, members or function bodies as SDK keywords.
        struct ordinary : seq<not_at<one<'}'>>, until<sor<one<';'>, block, eof>, sor<comment, quoted<'"'>, quoted<'\''>, any>>> {};
        struct item;
        using namespace_statement = broma::namespace_block<item, space_rule>;
        struct item : sor<comment, ascii::space, seq<one<'#'>, until<eolf>>, namespace_statement, data, address, type_alias,
                          value_record, enumeration, record, ordinary> {};
        struct source_file : until<eof, must<item>> {};

        struct DataInput {
            std::string &remaining;
            std::vector<Declaration> &declarations;
            Declaration current{};
            std::size_t index = 0;
            std::string record_name{};
            std::string callback_args{};
            Declaration value{};
            std::string prefix{};
            std::vector<std::size_t> stack{};
            std::string nested{};
        };
        template<class Rule>
        struct action : nothing<Rule> {};
        template<>
        struct action<class_name> {
            static void apply(const auto &in, DataInput &state) { state.record_name = state.prefix + in.string(); }
        };
        template<>
        struct action<record> {
            static void apply(const auto &, DataInput &state) { state.record_name.clear(); }
        };
        template<>
        struct action<broma::namespace_name> {
            static void apply(const auto &in, DataInput &state) {
                state.stack.push_back(state.prefix.size());
                state.prefix += in.string() + "::";
            }
        };
        template<>
        struct action<namespace_statement> {
            static void apply(const auto &, DataInput &state) {
                state.prefix.resize(state.stack.back());
                state.stack.pop_back();
            }
        };
        template<>
        struct action<owner> {
            static void apply(const auto &in, DataInput &state) {
                const auto name = parse_type(in.string()).base;
                state.current.owner = name;
                state.current.name = "vtable";
                state.current.type = name;
                state.current.type.insert(std::min(name.size(), name.find('<')), "VTable");
                state.current.vtable.emplace();
                state.current.vtable->owner = name;
                state.current.vtable->subobject = name;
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
                d.type.insert(std::min(d.type.size(), d.type.find('<')), "_as_" + in.string());
                d.vtable->type = d.type;
            }
        };
        template<>
        struct action<parent> {
            static void apply(const auto &in, DataInput &state) { state.current.vtable->parent = parse_type(in.string()).base; }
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
                    if (!p.args.empty() || p.is_const || p.name != "~" + d.owner.substr(0, d.owner.find('<')))
                        throw parse_error("invalid vtable destructor", in.position());
                    entry = {"sdk_destructor", "", {}, false, true};
                }
                for (const auto &[type, name]: p.args) entry.parameters.push_back(type.name);
                if (!d.vtable->slots.emplace(state.index, std::move(entry)).second)
                    throw parse_error("duplicate vtable slot", in.position());
            }
        };
        struct finish_declaration {
            static void apply(const auto &in, DataInput &state) {
                auto &d = state.current;
                d.source = in.position().source;
                d.namespace_prefix = state.prefix;
                if (!state.prefix.empty() && d.vtable)
                    throw parse_error("namespace vtable is not supported", in.position());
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
        struct action<nested_name> {
            static void apply(const auto &in, DataInput &state) { state.nested = in.string(); }
        };
        template<>
        struct action<nested_forward> {
            static void apply(const auto &in, DataInput &state) {
                auto &d = state.current;
                d.kind = Kind::Record;
                d.opaque = true;
                d.owner = state.record_name;
                d.name = std::move(state.nested);
                finish_declaration::apply(in, state);
            }
        };
        template<>
        struct action<value_name> {
            static void apply(const auto &in, DataInput &state) {
                state.value.kind = Kind::Value;
                state.value.owner = state.record_name;
                state.value.name = parse_type(in.string()).base;
            }
        };
        template<>
        struct action<value_member> {
            static void apply(const auto &in, DataInput &state) {
                auto &d = state.current;
                d.kind = Kind::Field;
                d.owner = (state.record_name.empty() ? state.prefix : state.record_name + "::") + state.value.name;
                state.value.members.push_back(d.name);
                finish_declaration::apply(in, state);
            }
        };
        template<>
        struct action<value_record> {
            static void apply(const auto &in, DataInput &state) {
                state.current = std::move(state.value);
                state.value = {};
                finish_declaration::apply(in, state);
            }
        };
        template<>
        struct action<enum_name> {
            static void apply(const auto &in, DataInput &state) {
                state.current.kind = Kind::Enum;
                state.current.name = in.string();
            }
        };
        template<>
        struct action<enum_base> {
            static void apply(const auto &in, DataInput &state) { state.current.type = in.string(); }
        };
        template<>
        struct action<item_name> {
            static void apply(const auto &in, DataInput &state) { state.current.enumerators.emplace_back(in.string(), 0); }
        };
        template<>
        struct action<item_number> {
            static void apply(const auto &in, DataInput &state) {
                auto text = in.string_view();
                const bool negative = text.front() == '-';
                if (negative) text.remove_prefix(1);
                const bool hex = text.starts_with("0x") || text.starts_with("0X");
                if (hex) text.remove_prefix(2);
                auto &number = state.current.enumerators.back().second;
                if (std::from_chars(text.data(), text.data() + text.size(), number, hex ? 16 : 10).ec != std::errc{})
                    throw parse_error("invalid enumerator value", in.position());
                if (negative) number = -number;
            }
        };
        template<>
        struct action<enumeration> : finish_declaration {};
        template<>
        struct action<data> {
            static void apply(const auto &in, DataInput &state) {
                state.current.kind = Kind::Global;
                finish_declaration::apply(in, state);
            }
        };
        template<>
        struct action<address_kind> {
            static void apply(const auto &in, DataInput &state) {
                state.current.kind = in.string_view() == "function" ? Kind::Function : Kind::Global;
            }
        };
        template<>
        struct action<address_name> {
            static void apply(const auto &in, DataInput &state) {
                auto &d = state.current;
                d.name = in.string();
                const auto pos = d.name.rfind(':');
                d.address_alias = d.name.substr(pos == d.name.npos ? 0 : pos + 1);
            }
        };
        template<>
        struct action<address_alias> {
            static void apply(const auto &in, DataInput &state) { state.current.address_alias = in.string(); }
        };
        template<>
        struct action<address> : finish_declaration {};
        template<>
        struct action<alias_name> {
            static void apply(const auto &in, DataInput &state) { state.current.name = in.string(); }
        };
        template<>
        struct action<alias_result> {
            static void apply(const auto &in, DataInput &state) { state.current.type = in.string(); }
        };
        template<>
        struct action<alias_args> {
            static void apply(const auto &in, DataInput &state) {
                state.current.is_callback = true;
                state.callback_args = in.string();
            }
        };
        template<>
        struct action<type_alias> {
            static void apply(const auto &in, DataInput &state) {
                auto &d = state.current;
                // Use the same Broma type and parameter grammar as ordinary declarations.
                auto parsed = broma::parse_string(d.type + " sdk_alias" + (d.is_callback ? state.callback_args : "()") + ";");
                if (parsed.isErr() || parsed.unwrap().functions.size() != 1)
                    throw parse_error("invalid type alias", in.position());
                const auto &proto = parsed.unwrap().functions.front().prototype;
                d.kind = Kind::Alias;
                d.type = proto.ret.name;
                d.variadic = proto.is_variadic;
                for (const auto &[type, name]: proto.args) d.parameters.push_back(type.name);
                finish_declaration::apply(in, state);
            }
        };
        template<>
        struct action<static_data> {
            static void apply(const auto &in, DataInput &state) {
                action<data>::apply(in, state);
                auto &d = state.declarations.back();
                d.owner = state.record_name;
                d.is_static = true;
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
        if (text.find("struct") != text.npos || text.find("global") != text.npos || text.find("vtable") != text.npos ||
            text.find("dynamic") != text.npos || text.find("static") != text.npos || text.find("address") != text.npos ||
            text.find("using") != text.npos || text.find("value") != text.npos || text.find("enum") != text.npos) {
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
            record.namespace_prefix = cls.namespace_prefix;
            record.name = cls.name.substr(cls.namespace_prefix.size());
            record.source = cls.source;
            record.line = cls.line;
            record.complete = cls.complete;
            if (cls.complete)
                for (const auto &field: cls.fields)
                    if (const auto *member = field.get_as<broma::MemberField>()) record.members.push_back(member->name);
            for (const auto &base: cls.superclasses) {
                DirectBase entry{parse_type(base.name).base, {}};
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
                decl.namespace_prefix = cls.namespace_prefix;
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
            decl.namespace_prefix = function.namespace_prefix;
            decl.source = function.source;
            decl.line = function.line;
        }
        return declarations;
    }

}// namespace native_sdk
