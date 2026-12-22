#pragma once

#include <tao/pegtl.hpp>
#include <names.hpp>

namespace native_sdk::names {
    using namespace tao::pegtl;

    using broma::instance;
    using broma::record_name;
    struct qualified_record : list<record_name, TAO_PEGTL_STRING("::")> {};
    struct target_name : seq<star<seq<record_name, TAO_PEGTL_STRING("::")>>,
                             sor<broma::operator_name, seq<opt<one<'~'>>, ascii::identifier>>> {};
    struct arguments : seq<one<'('>, star<sor<instance, ascii::alnum, ascii::space, one<'_', ':', ',', '*', '&', '.'>>>, one<')'>> {};
}
