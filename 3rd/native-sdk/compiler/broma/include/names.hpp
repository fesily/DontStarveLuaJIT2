#pragma once

#include <tao/pegtl.hpp>

namespace broma {
    using namespace tao::pegtl;
    struct instance;
    // Balance delimiters without interpreting casts, calls or non-type arguments.
    struct group;
    struct atom : sor<instance, group, ascii::alnum, ascii::space, one<'_', ':', '*', '&', '-', '+', '/', '%', '|', '^', '~', '!', '.', '?'>> {};
    struct group : seq<one<'('>, star<sor<atom, one<','>>>, one<')'>> {};
    struct argument : plus<atom> {};
    struct instance : seq<one<'<'>, list<argument, one<','>>, one<'>'>> {};
    struct record_name : seq<ascii::identifier, opt<instance>> {};
    struct operator_name : seq<TAO_PEGTL_STRING("operator"),
        sor<TAO_PEGTL_STRING("()"), TAO_PEGTL_STRING("[]"), TAO_PEGTL_STRING("<=>"),
            TAO_PEGTL_STRING("<<="), TAO_PEGTL_STRING(">>="), TAO_PEGTL_STRING("->*"),
            seq<one<'=', '!', '<', '>', '+', '-', '*', '/', '%', '^', '&', '|'>, one<'='>>,
            TAO_PEGTL_STRING("++"), TAO_PEGTL_STRING("--"), TAO_PEGTL_STRING("->"),
            TAO_PEGTL_STRING("<<"), TAO_PEGTL_STRING(">>"), TAO_PEGTL_STRING("&&"), TAO_PEGTL_STRING("||"),
            one<'=', '!', '<', '>', '+', '-', '*', '/', '%', '^', '&', '|', '~', ','>>> {};
    struct function_base : sor<operator_name, ascii::identifier> {};
    struct member_name : seq<function_base, opt<instance>> {};
    struct free_name : sor<seq<operator_name, instance>, record_name> {};
    struct namespace_name : list<ascii::identifier, TAO_PEGTL_STRING("::")> {};
    template<class Item, class Space>
    struct namespace_block : if_must<TAO_PEGTL_KEYWORD("namespace"), Space, namespace_name, Space,
                                     one<'{'>, Space, until<one<'}'>, Item, Space>> {};
}
