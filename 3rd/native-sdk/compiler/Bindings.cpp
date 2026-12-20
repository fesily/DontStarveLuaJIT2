#include "SdkIR.hpp"

#include <broma.hpp>
#include <tao/pegtl.hpp>

#include <charconv>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace native_sdk {
    namespace {
        using namespace tao::pegtl;

        struct skip : star<sor<ascii::space, seq<TAO_PEGTL_STRING("//"), until<eolf>>,
                               if_must<TAO_PEGTL_STRING("/*"), until<TAO_PEGTL_STRING("*/")>>>> {};
        struct qualified : list<ascii::identifier, TAO_PEGTL_STRING("::")> {};
        struct target : seq<star<seq<ascii::identifier, TAO_PEGTL_STRING("::")>>, opt<one<'~'>>, ascii::identifier> {};
        struct arguments : seq<one<'('>, star<sor<ascii::alnum, ascii::space, one<'_', ':', '<', '>', ',', '*', '&', '.'>>>, one<')'>> {};
        struct qualifier : TAO_PEGTL_KEYWORD("const") {};
        struct pattern_byte : sor<rep<2, ascii::xdigit>, TAO_PEGTL_STRING("??")> {};
        struct pattern : list<pattern_byte, plus<one<' ', '\t'>>> {};
        struct resolver : qualified {};
        struct symbol_byte : sor<seq<one<'\\'>, one<'\\', '"'>>, not_one<'"', '\\', '\0', '\r', '\n'>> {};
        struct quoted_symbol : seq<one<'"'>, plus<symbol_byte>, one<'"'>> {};
        struct mapper : qualified {};
        struct verifier : qualified {};
        struct displacement : seq<opt<one<'-', '+'>>, sor<seq<one<'0'>, one<'x', 'X'>, plus<ascii::xdigit>>, plus<ascii::digit>>> {};
        template<typename Keyword, typename Arg>
        struct call : if_must<Keyword, skip, one<'('>, skip, Arg, skip, one<')'>> {};
        struct origin : sor<call<TAO_PEGTL_KEYWORD("sig"), seq<one<'"'>, pattern, one<'"'>>>,
                            call<TAO_PEGTL_KEYWORD("resolve"), resolver>,
                            call<TAO_PEGTL_KEYWORD("symbol"), quoted_symbol>> {};
        struct operation : sor<call<TAO_PEGTL_KEYWORD("map"), mapper>, call<TAO_PEGTL_KEYWORD("where"), verifier>,
                               call<TAO_PEGTL_KEYWORD("offset"), displacement>> {};
        struct begin_rule : TAO_PEGTL_KEYWORD("bind") {};
        struct custom : call<TAO_PEGTL_KEYWORD("custom"), success> {};
        struct locator : seq<origin, skip, star<if_must<one<'.'>, skip, operation, skip>>> {};
        struct statement : must<begin_rule, skip, target, skip, opt<arguments, skip, opt<qualifier>, skip>, one<'='>, skip,
                                sor<custom, locator>, skip, one<';'>> {};
        struct grammar : seq<skip, until<eof, statement, skip>> {};

        struct State {
            std::string platform;
            std::vector<BindingRule> rules;
            Declaration decl{};
            Locator &location() { return std::get<Locator>(rules.back().implementation); }
        };

        template<typename Rule>
        struct action : nothing<Rule> {};

        template<>
        struct action<begin_rule> {
            static void apply(const auto &in, State &state) {
                state.decl = {};
                state.decl.kind = Kind::Global;
                auto &rule = state.rules.emplace_back();
                rule.platform = state.platform;
                rule.source = in.position().source;
                rule.line = in.position().line;
            }
        };
        template<>
        struct action<target> {
            static void apply(const auto &in, State &state) { state.decl.name = in.string(); }
        };
        template<>
        struct action<arguments> {
            static void apply(const auto &in, State &state) {
                // Reuse Broma's type grammar for nested templates and optional parameter names.
                state.decl.kind = Kind::Function;
                auto parsed = broma::parse_string("void sdk_target" + in.string() + ";");
                if (parsed.isErr()) throw parse_error("invalid parameter list", in.position());
                const auto &proto = parsed.unwrap().functions.at(0).prototype;
                for (const auto &[type, name]: proto.args) state.decl.parameters.push_back(type.name);
                state.decl.variadic = proto.is_variadic;
            }
        };
        template<>
        struct action<qualifier> {
            static void apply(const auto &, State &state) { state.decl.is_const = true; }
        };
        template<>
        struct action<statement> {
            static void apply(const auto &, State &state) { state.rules.back().target = symbol_key(state.decl); }
        };
        template<>
        struct action<custom> {
            static void apply(const auto &, State &state) { state.rules.back().implementation = CustomImplementation{}; }
        };
        template<>
        struct action<pattern> {
            static void apply(const auto &in, State &state) { state.location().origin = Pattern{in.string()}; }
        };
        template<>
        struct action<resolver> {
            static void apply(const auto &in, State &state) { state.location().origin = Resolver{in.string()}; }
        };
        template<>
        struct action<quoted_symbol> {
            static void apply(const auto &in, State &state) {
                std::istringstream input(in.string());
                SymbolName symbol;
                input >> std::quoted(symbol.name);
                state.location().origin = std::move(symbol);
            }
        };
        template<>
        struct action<mapper> {
            static void apply(const auto &in, State &state) { state.location().steps.emplace_back(Transform{in.string()}); }
        };
        template<>
        struct action<verifier> {
            static void apply(const auto &in, State &state) { state.location().steps.emplace_back(Filter{in.string()}); }
        };
        template<>
        struct action<displacement> {
            static void apply(const auto &in, State &state) {
                auto text = in.string_view();
                const bool negative = text.front() == '-';
                if (negative || text.front() == '+') text.remove_prefix(1);
                const bool hex = text.starts_with("0x") || text.starts_with("0X");
                if (hex) text.remove_prefix(2);
                std::int64_t value = 0;
                auto result = std::from_chars(text.data(), text.data() + text.size(), value, hex ? 16 : 10);
                if (negative) value = -value;
                if (result.ec != std::errc{} || value < INT32_MIN || value > INT32_MAX)
                    throw parse_error("offset outside int32 range", in.position());
                state.location().steps.emplace_back(Offset{static_cast<std::int32_t>(value)});
            }
        };
    }// namespace

    std::vector<BindingRule> parse_bindings(std::string_view text, const std::string &source, const std::string &platform) {
        static const std::set<std::string> targets{"win", "imac", "m1", "ios", "android32", "android64", "linux"};
        if (!targets.contains(platform)) throw std::runtime_error(source + ": unknown binding target: " + platform);
        memory_input input(text, source);
        State state{platform, {}, {}};
        parse<grammar, action>(input, state);
        return std::move(state.rules);
    }

    std::vector<BindingRule> import_bindings(const std::filesystem::path &path, const std::string &platform) {
        std::ifstream file(path);
        if (!file) throw std::runtime_error("cannot open binding file: " + path.string());
        std::ostringstream text;
        text << file.rdbuf();
        if (file.bad() || text.bad()) throw std::runtime_error("cannot read binding file: " + path.string());
        return parse_bindings(text.str(), path.string(), platform);
    }

    std::string describe(const BindingRule &rule) {
        if (std::holds_alternative<CustomImplementation>(rule.implementation)) return "custom()";
        const auto &plan = std::get<Locator>(rule.implementation);
        std::string out;
        if (auto sig = std::get_if<Pattern>(&plan.origin)) out = "sig(\"" + sig->bytes + "\")";
        else if (auto resolver = std::get_if<Resolver>(&plan.origin))
            out = "resolve(" + resolver->callback + ")";
        else {
            std::ostringstream text;
            text << "symbol(" << std::quoted(std::get<SymbolName>(plan.origin).name) << ')';
            out = text.str();
        }
        for (const auto &step: plan.steps) {
            if (auto offset = std::get_if<Offset>(&step)) out += ".offset(" + std::to_string(offset->value) + ")";
            else if (auto map = std::get_if<Transform>(&step))
                out += ".map(" + map->callback + ")";
            else
                out += ".where(" + std::get<Filter>(step).callback + ")";
        }
        return out;
    }
}// namespace native_sdk
