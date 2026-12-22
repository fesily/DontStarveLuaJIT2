#pragma once

#include <tao/pegtl.hpp>
#include <names.hpp>

namespace native_sdk::names {
    using namespace tao::pegtl;

    struct instance;
    struct argument : plus<sor<instance, ascii::alnum, ascii::space, one<'_', ':', '*', '&'>>> {};
    struct instance : seq<one<'<'>, list<argument, one<','>>, one<'>'>> {};
    struct record_name : seq<ascii::identifier, opt<instance>> {};
    struct qualified_record : list<record_name, TAO_PEGTL_STRING("::")> {};
    struct target_name : seq<star<seq<record_name, TAO_PEGTL_STRING("::")>>,
                             sor<broma::operator_name, seq<opt<one<'~'>>, ascii::identifier>>> {};
    struct arguments : seq<one<'('>, star<sor<ascii::alnum, ascii::space, one<'_', ':', '<', '>', ',', '*', '&', '.'>>>, one<')'>> {};
}
