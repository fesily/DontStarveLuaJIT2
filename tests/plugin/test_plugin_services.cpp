#include "core/PluginServices.hpp"

#include <doctest/doctest.h>

namespace {
int add_one(int value) { return value + 1; }
int subtract_one(int value) { return value - 1; }
void invoke_noop(void *, const uint64_t *, uint64_t *) {}
} // namespace

TEST_CASE("typed lookup preserves the unique service provider") {
    using namespace ds::plugin;
    constexpr ServiceDesc<int (*)(int)> service{"test.add_one"};
    CHECK(service.request() == nullptr);
    REQUIRE(register_service(service.name, &add_one));
    REQUIRE(service.request() == &add_one);
    CHECK(service.request()(41) == 42);
    CHECK(request_service<const char *(*)()>(service.name) == nullptr);
    CHECK_FALSE(register_service(service.name, &subtract_one));
    CHECK(service.request() == &add_one);
    CHECK(unregister_service(service.name));
}

TEST_CASE("native module publication validates and commits the whole batch") {
    using namespace ds::plugin;
    const GiType types[2] = {GiType::I32, GiType::I32};
    auto fn = [](int value) { return value * 2; };
    void *fn_ptr = reinterpret_cast<void *>(+fn);
    std::vector<NativeModuleServicePublication> batch{
        {"atomic.one", types, 2, fn_ptr, nullptr},
        {"atomic.two", types, 2, fn_ptr, invoke_noop}};
    REQUIRE(commit_native_module_publications(batch, {"atomic.two"}));
    CHECK(lookup_service("atomic.one") == fn_ptr);
    CHECK(lookup_service("atomic.two") == fn_ptr);
    CHECK(game_injector_export_exists("atomic.two"));
    CHECK_FALSE(game_injector_export_exists("atomic.one"));
    CHECK(unregister_service("atomic.one"));
    CHECK(unregister_service("atomic.two"));
    CHECK(unregister_game_injector_export("atomic.two"));

    REQUIRE(register_service("atomic.conflict", types, 2, fn_ptr));
    std::vector<NativeModuleServicePublication> rejected{
        {"atomic.three", types, 2, fn_ptr, nullptr},
        {"atomic.conflict", types, 2, fn_ptr, nullptr}};
    CHECK_FALSE(commit_native_module_publications(rejected, {}));
    CHECK(lookup_service("atomic.three") == nullptr);
    CHECK(lookup_service("atomic.conflict") == fn_ptr);
    CHECK(unregister_service("atomic.conflict"));
}
