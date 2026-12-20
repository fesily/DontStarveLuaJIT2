#include "KnowledgeArchive.hpp"

#include <fstream>
#include <iostream>

using namespace native_sdk;

static void check(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

static void rejects(auto action, std::string_view fragment) {
    try {
        action();
    } catch (const std::exception &e) {
        check(std::string_view(e.what()).find(fragment) != std::string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("expected rejection: " + std::string(fragment));
}

int main(int argc, char **argv) try {
    check(argc == 2, "expected archive path");
    const std::filesystem::path path = argv[1];
    const auto copy = path.string() + ".copy";
    std::filesystem::remove(path);
    std::filesystem::remove(copy);
    const BuildScope build{"android64", std::string(64, 'a')};
    const std::string id = "function-42", original = "Old(int)", corrected = "Update(float)";
    Evidence e{{"types.hpp", "source-r1", 12}, "demo", "manual", "test", Validation::Verified, {{"ref", "ref-r0", 3}}};
    KnowledgeRevision first;
    first.name = "r1";
    first.entries[build].insert({original, 0, 4, e});
    first.entries[build].insert({"Hidden()", 8, 16, e});
    first.identities[id] = {original, {}};
    first.types.add({original, TypeProperty::Return}, {parse_type("Entity const* const&"), "const Entity* const&", e, {}});
    first.types.add({"Data::field", TypeProperty::FieldOffset}, {std::uint64_t{0}, "0", e, build});
    first.types.add({"Data::field", TypeProperty::Field}, {Type{"int", false, {}, 3}, "int", e, build});
    e.validation = Validation::Rejected;
    first.types.add({"Data::field", TypeProperty::FieldOffset}, {std::uint64_t{8}, "8", e, build});
    KnowledgeArchive db;
    db.append(first);
    db.save(path);
    auto loaded = KnowledgeArchive::load(path);
    const auto &restored = loaded.revisions().at(0);
    check(restored.entries == first.entries && restored.types.claims() == first.types.claims(), "lossless evidence round trip");
    check(restored.types.review(build).at({"Data::field", TypeProperty::FieldOffset}).verified_value() ==
                  TypeValue{std::uint64_t{0}},
          "verified zero remains distinct from rejected");
    rejects([&] { loaded.append(first); }, "duplicate revision");
    KnowledgeRevision second;
    second.name = "r2";
    second.declarations.insert(corrected);
    e.validation = Validation::Observed;
    second.types.add({corrected, TypeProperty::Return}, {{}, "__ret", e, build});
    second.identities[id] = {corrected, "stale"};
    rejects([&] { loaded.append(second); }, "previous key");
    second.identities[id] = {corrected, original};
    second.identities["another"] = {corrected, {}};
    rejects([&] { loaded.append(second); }, "already assigned");
    second.identities.erase("another");
    loaded.append(second);
    rejects([&] { loaded.save(path); }, "link");
    check(KnowledgeArchive::load(path).revisions().size() == 1, "old snapshot untouched");
    loaded.save(copy);
    auto updated = KnowledgeArchive::load(copy);
    const auto &latest = updated.revisions().at(1);
    check(latest.identities.at(id).previous_key == original && latest.identities.at(id).key == corrected, "identity history");
    check(latest.entries.empty() && latest.types.review(build).at({corrected, TypeProperty::Return}).candidates.empty(),
          "no inherited verification or binding");
    first.name = "r3";
    first.identities = {{"unrelated", {original, {}}}};
    rejects([&] { updated.append(first); }, "already assigned");
    first.identities = {{"new", {"Missing()", {}}}};
    rejects([&] { updated.append(first); }, "unknown key");
    std::filesystem::remove(copy);
    std::filesystem::remove(path);
    auto corrupt = [&](const char *json, std::string_view reason) {
        std::ofstream(path) << json;
        rejects([&] { KnowledgeArchive::load(path); }, reason);
        std::filesystem::remove(path);
    };
    corrupt(R"({"format":"future","revisions":[]})", "unsupported");
    corrupt(R"({"format":"bad","format":"bad"})", "duplicate JSON key");
    corrupt(R"({"format":"dst-sdk-knowledge/v1","revisions":null})", "expected array");
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
}
