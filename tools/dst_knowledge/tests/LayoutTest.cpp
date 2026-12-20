#include "ClangLayout.hpp"

#include <iostream>

using namespace native_sdk;

static void check(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

int main(int argc, char **argv) try {
    check(argc == 2, "expected header");
    const auto layouts = import_android_layouts(argv[1]);
    check(!layouts.records.contains("demo::Opaque"), "forward declaration has no layout");
    const auto &combined = layouts.records.at("demo::Combined");
    check(combined.size == 16 && combined.alignment == 4, "size and alignment");
    check(combined.offsets.at(0).bytes == 0 && combined.offsets.at(1).bytes == 4 &&
                  combined.offsets.at(1).property == TypeProperty::BaseOffset,
          "multiple inheritance");
    const auto &base = layouts.records.at("demo::Derived").offsets.at(0);
    check(base.property == TypeProperty::VirtualBaseOffset && base.bytes == 12, "complete object virtual base");
    const BuildScope build{"android64", std::string(64, 'a')};
    TypeKnowledge types;
    layouts.observe(types, build, "r1");
    check(types.review().empty() && types.review(BuildScope{"android64", std::string(64, 'b')}).empty(), "build isolation");
    const auto report = types.review(build);
    auto bytes = [&](TypeSubject key) {
        const auto &values = report.at(key).candidates;
        check(values.size() == 1, "expected one layout value");
        return std::get<std::uint64_t>(*values.begin());
    };
    check(bytes({"demo::Pointer", TypeProperty::Size}) == 8 && bytes({"demo::Combined", TypeProperty::Alignment}) == 4,
          "target size and alignment");
    check(bytes({"demo::Left::first", TypeProperty::FieldOffset}) == 0, "zero offset");
    check(report.at({"demo::Bits::flag", TypeProperty::FieldOffset}).candidates.empty() &&
                  bytes({"demo::Bits::count", TypeProperty::FieldOffset}) == 4,
          "bitfields and unnamed padding");
    const TypeSubject field{"demo::Combined::values", TypeProperty::FieldOffset};
    const auto &entry = report.at(field);
    check(bytes(field) == 8 && !entry.verified_value() && entry.claims.begin()->evidence.source.revision == "r1",
          "observed only, with revision");
    types.add(field, {std::uint64_t{12}, "12", {{"other", "r2", 1}, {}, "test", {}}, build});
    check(types.review(build).at(field).conflict(), "conflicting evidence");
    return 0;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
