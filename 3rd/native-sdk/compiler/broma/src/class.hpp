#pragma once

#include <tao/pegtl.hpp>
using namespace tao::pegtl;

#include "basic_components.hpp"
#include "function.hpp"
#include "member.hpp"

namespace broma {
	/// @brief An inline function body.
	struct inline_expr :
		if_must<
			keyword_inline,
			if_then_else<
				at<rematch<until<eolf>, until<one<'{'>>>>,
				until<brace_start>,
				until<eolf>
			>
		> {};

	template <>
	struct run_action<inline_expr> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			InlineField inf;
			inf.inner = input.string();

			scratch->wip_field.inner = inf;
			scratch->wip_field.line = input.position().line;
		}
	};

	struct field : sor<inline_expr, pad_expr, member_expr, bind_expr> {};

	template <>
	struct run_action<field> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			// This happens after the inner expression is done parsing
			scratch->wip_field.parent = scratch->wip_class.name;
			scratch->wip_field.field_id = scratch->next_field_id++;
			scratch->wip_class.fields.push_back(scratch->wip_field);
		}
	};

	struct platform_expr : seq<
		list<seq<
			sep,
			tagged_platform<platform_expr>
		>, one<','>>,
		sep,
		one<'{'>,
		sep,
		until<one<'}'>, sep, must<field>, sep>
	> {};

	struct superclass_statement :
	seq<
	    opt<tagged_platform<superclass_statement>>,
		sep,
		tagged_rule<superclass_statement, qualified>
	> {};

	struct complete_class : seq<TAO_PEGTL_KEYWORD("complete"), whitespace, at<keyword_class>> {};

	template <>
	struct run_action<complete_class> {
		template <typename T>
		static void apply(T&, Root*, ScratchData* scratch) {
			scratch->wip_class.complete = true;
		}
	};

	/// @brief A class declaration.
	struct class_statement :
	seq<
		rule_begin<class_statement>,
		sep,
		opt<complete_class>,
		tagged_rule<class_statement, keyword_class>,
		whitespace,
		named_rule("class name", qualified),
		sep,
		opt<
			one<':'>,
			sep,
			list<seq<
				sep,
				superclass_statement,
				sep
			>, one<','>>
		>,
		one<'{'>,
		sep,
		until<one<'}'>, sep, must<sor<field, platform_expr>>, sep>
	> {};

	template <>
	struct run_action<tagged_platform<superclass_statement>> {
	    template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			scratch->wip_superclass.platform = str_to_platform(input.string());
		}
	};

	template <>
	struct run_action<tagged_rule<superclass_statement, qualified>> {
	    template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
		    if (scratch->wip_class.name == input.string()) {
				scratch->error("class " + input.string() + " subclasses itself", input.position());
				return;
			}

			scratch->wip_superclass.name = input.string();
		}
	};

	template <>
	struct run_action<superclass_statement> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			scratch->wip_class.superclasses.push_back(scratch->wip_superclass);
			scratch->wip_class.attributes.depends.push_back(scratch->wip_superclass.name);
			scratch->wip_superclass = {};
		}
	};

	template <>
	struct run_action<named_rule("class name", qualified)> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			scratch->wip_class.name = scratch->prefix + input.string();
			scratch->wip_class.namespace_prefix = scratch->prefix;
			scratch->wip_class.source = scratch->canonicalizePath(input.input().source());
			scratch->wip_class.line = input.position().line;

			auto dupe = std::find(root->classes.begin(), root->classes.end(), scratch->wip_class.name);
			if (dupe != root->classes.end()) {
				scratch->error(
					"duplicate class declaration for " + input.string() + " (previous declaration at " + dupe->source + ":" + std::to_string(dupe->line) + ")",
					input.position()
				);
			}
		}
	};

	template <>
	struct run_action<class_statement> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			root->classes.push_back(std::move(scratch->wip_class));
			scratch->wip_class = Class();
			scratch->wip_attributes = Attributes();
		}
	};

	template <>
	struct run_action<rule_begin<class_statement>> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			scratch->is_class = true;
		}
	};

	template <>
	struct run_action<tagged_rule<class_statement, keyword_class>> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			scratch->wip_class.attributes = scratch->wip_attributes;
			scratch->wip_attributes = Attributes();
		}
	};

	template <>
	struct run_action<tagged_platform<platform_expr>> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			if (!scratch->wip_platform_block.has_value())
				scratch->wip_platform_block = str_to_platform(input.string());
			else
				scratch->wip_platform_block = (scratch->wip_platform_block.value() | str_to_platform(input.string()));
		}
	};

	template <>
	struct run_action<platform_expr> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			scratch->wip_platform_block = {};
		}
	};
} // namespace broma
