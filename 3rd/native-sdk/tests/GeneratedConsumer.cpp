#include "DstSdk.hpp"
#include "DstBindings.hpp"
#include "Resolution.hpp"

#include <type_traits>

using Sim = dst::Simulation;
using Update = void (Sim::*)(float);
using UpdateDouble = void (Sim::*)(double);
static_assert(std::is_same_v<decltype(static_cast<Update>(&Sim::Update)), Update>);
static_assert(std::is_same_v<decltype(static_cast<UpdateDouble>(&Sim::Update)), UpdateDouble>);
static_assert(std::is_same_v<decltype(&Sim::IsPaused), bool (Sim::*)() const>);
static_assert(std::is_same_v<decltype(&Sim::Inspect), void (*)(const dst::Entity *)>);
static_assert(std::is_same_v<decltype(&dst::LogEvent), void (*)(const char *, ...)>);
static_assert(std::is_same_v<decltype(&dst::Controller::GetSimulation), Sim *(dst::Controller::*)()>);
static_assert(!std::is_constructible_v<Sim> && !std::is_copy_constructible_v<Sim> && !std::is_destructible_v<Sim>);
static_assert(!std::is_polymorphic_v<dst::Controller>);
template<typename T>
concept HasPhysicalCount = requires(T &object) { object.mCount; };
static_assert(!HasPhysicalCount<Sim>);

int main() {
    using namespace native_sdk;
    const auto &table = generated::symbols();
    if (!table.at("Simulation::Update(double)").rules.empty()) return 1;
    if (table.at("Simulation::mCount").signature.type != "int") return 2;
    if (table.at("Controller::values").signature.array_count != 3) return 3;
    if (!table.at("Controller::GetSimulation()").signature.is_virtual) return 4;
    if (table.at("LogEvent(char const*,...)").bindings.at("win") != 0) return 5;
    if (table.at("LocalOnly()").bindings.at("imac") != -2) return 6;

    std::vector<std::uint8_t> image(62);
    image.insert(image.end(), {0x48, 0x89, 0x5c, 0x24, 0xab, 0x57, 0xe8, 1, 2, 3, 4});
    Callbacks callbacks;
    callbacks.filters["VerifyUpdate"] = [](Image, Candidate c) { return c.raw == 62; };
    callbacks.transforms["FindEntry"] = [](Image, Candidate c) { return c.current - 1; };
    callbacks.resolvers["sim::FindPaused"] = [](Image) { return std::vector<Position>{7}; };
    auto run = [&](const char *key) { return resolve(table.at(key).rules.at("win"), image, callbacks).target(); };
    if (run("Simulation::Update(float)") != 0) return 7;
    if (run("Simulation::Inspect(Entity const*)") != 67) return 8;
    if (run("Simulation::IsPaused() const") != 7) return 9;
    return 0;
}
