#include "core/PluginServices.hpp"

#include <doctest/doctest.h>

namespace {
int add_one(int value) { return value + 1; }
int subtract_one(int value) { return value - 1; }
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
