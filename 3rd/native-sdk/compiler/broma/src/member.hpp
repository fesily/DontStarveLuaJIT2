// Member variables and padding.
#pragma once

#include <tao/pegtl.hpp>
using namespace tao::pegtl;

#include "type.hpp"
#include "bind.hpp"
#include "state.hpp"
#include "names.hpp"

namespace broma {
	/// @brief A class member variable.
	struct member_expr :
		seq<
			rule_begin<member_expr>,
			opt<attribute>,
			sep,
			opt<tagged_platform<member_expr>>,
			type,
			whitespace,
			not_at<operator_name>,
			tagged_rule<member_expr, identifier>,
			sep,
			opt<array>,
			sep,
			one<';'>
		> {};

	template <>
	struct run_action<rule_begin<member_expr>> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			scratch->wip_attributes = Attributes();
			// inherit parent class's missing attribute
			scratch->wip_attributes.missing = scratch->wip_class.attributes.missing;
			MemberField f;

			if (scratch->wip_platform_block.has_value())
				f.platform = scratch->wip_platform_block.value();
			else
				f.platform = Platform::All;

			scratch->wip_field.inner = f;
			scratch->wip_field.line = input.position().line;
		}
	};

	template <>
	struct run_action<tagged_platform<member_expr>> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			if (scratch->wip_platform_block.has_value()) {
				scratch->error("cannot use this inside a platform expression", input.position());
				return;
			}

			scratch->wip_field.get_as<MemberField>()->platform = str_to_platform(input.string());
		}
	};

	template <>
	struct run_action<tagged_rule<member_expr, identifier>> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			scratch->wip_field.get_as<MemberField>()->name = input.string();
		}
	};

	template <>
	struct run_action<member_expr> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			auto mf = scratch->wip_field.get_as<MemberField>();
			mf->attributes = scratch->wip_attributes;

			for (auto& old_name : mf->attributes.renamed_from) {
				if (old_name == mf->name)
					scratch->error("renamed_from attribute value cannot match the member's current name", input.position());
			}

			// fold missing into platform so it reflects which platforms the member actually exists on
			mf->platform &= ~mf->attributes.missing;
			if (mf->platform == Platform::None) {
				scratch->error(
					"member is marked missing on every platform it's declared for", input.position()
				);
			}

			scratch->wip_field.get_as<MemberField>()->type = scratch->wip_type;

			scratch->wip_attributes = Attributes();
		}
	};

	/// @brief Padding in a class declaration.
	struct pad_expr : seq<keyword_PAD, sep, sor<bind, seq<
		one<'='>,
		sep,
		tagged_rule<pad_expr, hex>,
		one<';'>
	>>> {};

	template <>
	struct run_action<keyword_PAD> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			PadField f;
			PlatformNumber p;
			scratch->wip_field.inner = f;
			scratch->wip_bind = p;

			if (auto platform = scratch->wip_platform_block) {
				if ((platform.value() & Platform::MacIntel) != Platform::None)
					scratch->wip_bind.imac = 0;
				if ((platform.value() & Platform::MacArm) != Platform::None)
					scratch->wip_bind.m1 = 0;
				if ((platform.value() & Platform::iOS) != Platform::None)
					scratch->wip_bind.ios = 0;
				if ((platform.value() & Platform::Windows) != Platform::None)
					scratch->wip_bind.win = 0;
				if ((platform.value() & Platform::Android32) != Platform::None)
					scratch->wip_bind.android32 = 0;
				if ((platform.value() & Platform::Android64) != Platform::None)
					scratch->wip_bind.android64 = 0;
			}
		}
	};

	template <>
	struct run_action<tagged_rule<pad_expr, hex>> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			if (!scratch->wip_platform_block.has_value()) {
				scratch->error("must specify padding if not using platform expression", input.position());
				return;
			}

			size_t out = std::stoul(input.string(), nullptr, 16);

			auto platform = scratch->wip_platform_block.value();

			scratch->wip_bind.imac = (platform & Platform::MacIntel) != Platform::None ? out : 0;
			scratch->wip_bind.m1 = (platform & Platform::MacArm) != Platform::None ? out : 0;
			scratch->wip_bind.ios = (platform & Platform::iOS) != Platform::None ? out : 0;
			scratch->wip_bind.win = (platform & Platform::Windows) != Platform::None ? out : 0;
			scratch->wip_bind.android32 = (platform & Platform::Android32) != Platform::None ? out : 0;
			scratch->wip_bind.android64 = (platform & Platform::Android64) != Platform::None ? out : 0;
		}
	};

	template <>
	struct run_action<pad_expr> {
		template <typename T>
		static void apply(T& input, Root* root, ScratchData* scratch) {
			scratch->wip_field.get_as<PadField>()->amount = scratch->wip_bind;
			scratch->wip_field.line = input.position().line;
		}
	};
} // namespace broma
