#include "KnowledgeDiff.hpp"

#include <iostream>

using namespace native_sdk;

static void check(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

static void rejects(auto action) {
    try {
        action();
    } catch (const std::invalid_argument &) {
        return;
    }
    throw std::runtime_error("expected invalid selection");
}

int main(int argc, char **argv) try {
    check(argc == 2, "missing output path");
    const BuildScope a{"win", std::string(64, 'a')}, b{"win", std::string(64, 'b')}, linuxBuild{"linux", b.module_sha256};
    KnowledgeRevision old, next;
    old.name = "old";
    next.name = "new";
    const std::string first = "Update(int)", second = "Tick(float)";
    old.identities["fn"] = {first, {}};
    next.identities["fn"] = {second, first};
    old.declarations = {first, "Update(double)"};
    next.declarations = {second, "Update(double)"};
    Evidence e{{"old.hpp", "old", 1}, {}, "test", {}, Validation::Verified};
    old.types.add({first, TypeProperty::Return}, {parse_type("int"), "int", e, {}});
    old.types.add({first, TypeProperty::Parameter}, {parse_type("int"), "int", e, {}});
    old.types.add({"X::x", TypeProperty::FieldOffset}, {std::uint64_t{0}, "0", e, a});
    old.entries[a].insert({first, 0, 4, e});
    e.source = {"new.hpp", "new", 3};
    next.entries[b].insert({second, 0, 8, e});
    e.validation = Validation::Observed;
    next.types.add({second, TypeProperty::Parameter}, {parse_type("float"), "float", e, {}});
    next.types.add({second, TypeProperty::Return}, {parse_type("int"), "int", e, {}});
    next.types.add({"X::x", TypeProperty::FieldOffset}, {{}, "?", e, b});
    next.entries[b].insert({"Other()", 0, 4, e});
    next.entries[b].insert({"Other()", 8, 12, e});
    e.validation = Validation::Rejected;
    next.types.add({"X", TypeProperty::Size}, {std::uint64_t{8}, "8", e, b});
    KnowledgeArchive archive;
    archive.append(old);
    archive.append(next);
    std::filesystem::remove(argv[1]);
    archive.save(argv[1]);

    auto diff = diff_knowledge(old, next);
    check(diff.before == a && diff.after == b, "build change");
    const auto &rows = diff.facts;
    check(rows.at({true, "fn", "entry"}).change() == "unchanged", "same RVA despite different range and source");
    check(rows.at({false, "Update(double)", "declaration"}).change() == "unchanged", "overload isolation");
    const auto &ret = rows.at({true, "fn", "return"});
    check(ret.change() == "changed" && ret.before.state() == "verified" && ret.after.state() == "observed", "verification lost");
    const auto &offset = rows.at({false, "X::x", "field_offset"});
    check(offset.before.state() == "verified" && offset.after.state() == "unknown", "zero vs unknown");
    check(rows.at({false, "X", "size"}).after.state() == "rejected", "rejected evidence");
    check(rows.at({false, "Other()", "entry"}).after.state() == "conflict", "ambiguous RVA");
    auto partial = old;
    partial.identities.clear();
    check(diff_knowledge(old, partial, {}, {}, "fn").facts.at({true, "fn", "identity"}).change() == "missing-in-batch",
          "no inferred identity");
    rejects([&] { diff_knowledge(old, next, {}, {}, "unknown"); });
    rejects([&] { diff_knowledge(old, next, b); });
    next.entries[linuxBuild].insert({second, 10, 12, e});
    rejects([&] { diff_knowledge(old, next); });
    rejects([&] { diff_knowledge(old, next, a, linuxBuild); });
    check(diff_knowledge(old, next, a, b).facts.at({true, "fn", "entry"}).change() == "unchanged", "scope isolation");
    return 0;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
