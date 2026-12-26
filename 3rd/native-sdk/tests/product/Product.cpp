#include "DstBindings.hpp"
#include "DstImports.hpp"

#include <fstream>
#include <iterator>
#include <type_traits>

int main() {
    using namespace native_sdk::generated;
    static_assert(contract_id == "AtlasSDK");
    static_assert(std::is_convertible_v<atlas::Composite *, atlas::Root *>);
    static_assert(std::is_convertible_v<const atlas::Composite *, const atlas::Secondary *>);
    static_assert(std::is_same_v<decltype(std::declval<atlas::Composite &>().state()), int &>);
    static_assert(sizeof(atlas::Composite) == 0x18);
    static_assert(std::is_same_v<decltype(&atlas::Controller::GetSimulation),
                                 atlas::Simulation *(atlas::Controller::*)()>);
    const auto &table = symbols();
    constexpr atlas::Colour red{1.f, 0.f, 0.f, 1.f};
    static_assert(red.r == 1 && red.g == 0 && red.b == 0 && red.a == 1);
    static_assert(std::is_same_v<atlas::TintCallback, decltype(&atlas::Tint)>);
    static_assert(std::is_same_v<std::underlying_type_t<atlas::Mode>, unsigned char>);
    static_assert(static_cast<int>(atlas::Mode::Loop) == 2 && sizeof(atlas::UnknownMode) == sizeof(int));
    static_assert(std::is_trivially_destructible_v<atlas::ColourPair> && sizeof(atlas::ColourPair) == 36);
    if (table.at("Colour").signature.importable() || table.at("Mode").signature.importable() ||
        !table.at("Tint(Colour,Mode)").rules.contains("win")) return 18;
    static_assert(!std::is_constructible_v<atlas::Controller> && !std::is_destructible_v<atlas::Controller>);
    static_assert(std::is_same_v<decltype(atlas::address_of(atlas::symbols::DeleteController)), const void *>);
    if (table.at("Controller::~Controller()").signature.importable() ||
        !table.at("Controller::~Controller()[dtor]").signature.address_only ||
        !table.at("Controller::Controller()[ctor]").signature.address_only) return 16;
    static_assert(std::is_same_v<atlas::lua_CFunction, int (*)(atlas::lua_State *)>);
    static_assert(std::is_same_v<decltype(&atlas::lua_pushcclosure), void (*)(atlas::lua_State *, atlas::lua_CFunction, int)>);
    static_assert(std::is_same_v<decltype(atlas::CallbackView::id), unsigned int>);
    static_assert(offsetof(atlas::CallbackView, callbackFn) == 8);
    if (table.at("lua_CFunction").signature.importable() ||
        !table.at("lua_pushcclosure(lua_State*,lua_CFunction,int)").rules.contains("win")) return 15;
    using Pair = atlas::PairView<atlas::cSpatialHash<atlas::cEntity>, int>;
    static_assert(std::is_same_v<decltype(Pair::current), atlas::cSpatialHash<atlas::cEntity> *>);
    static_assert(std::is_same_v<decltype(&atlas::Lunar<atlas::AnimStateLuaProxy>::thunk), int (*)(atlas::lua_State *)>);
    static_assert(!std::is_constructible_v<Pair>);
    static_assert(std::is_same_v<decltype(atlas::address_of(atlas::symbols::OtherThunk)), const void *>);
    if (!table.at("Lunar<OtherProxy>::thunk").signature.address_only ||
        table.at("OtherProxy::className").data_size != 1 ||
        table.at("AnimStateLuaProxy::className").data_size != sizeof(const char *) ||
        table.at("PairView<cSpatialHash<cEntity>,int>::index").data_size != sizeof(int)) return 14;
    static_assert(offsetof(atlas::CompositeVTable, Reset) == 3 * sizeof(void *));
    static_assert(offsetof(atlas::CompositeVTable, Tick) == 5 * sizeof(void *));
    static_assert(std::is_same_v<decltype(atlas::PrimaryVTable::Read), int (*)(const atlas::Primary *)>);
    static_assert(std::is_same_v<decltype(atlas::Composite::vtable.Reset), void (*)(atlas::Composite *)>);
    static_assert(std::is_same_v<decltype(atlas::Composite::vtable_as_Secondary.Ready), bool (*)(const atlas::Secondary *)>);
    if (!table.at("Root::vtable").rules.empty() || !table.at("Primary::vtable").rules.empty() ||
        !table.at("Secondary::vtable").rules.empty() ||
        table.at("Composite::vtable_as_Secondary").data_size != 2 * sizeof(void *) ||
        table.at("Composite::vtable").data_size != 6 * sizeof(void *)) return 13;
    static_assert(offsetof(atlas::FieldView, serial) == 0);
    static_assert(offsetof(atlas::FieldView, samples) == 0x10);
    static_assert(sizeof(atlas::FieldView) == 0x18);
    static_assert(std::is_same_v<decltype(std::declval<atlas::FieldView&>().owner()), atlas::Simulation*&>);
    static_assert(std::is_same_v<decltype(std::declval<const atlas::FieldView&>().owner()), atlas::Simulation* const&>);
    if (table.at("FieldView::serial").signature.importable() || !table.at("FieldView::owner").signature.dynamic_field)
        return 11;
    static_assert(std::is_same_v<decltype(atlas::current), atlas::Simulation *>);
    static_assert(std::is_same_v<decltype(atlas::scales), float[3]>);
    static_assert(offsetof(atlas::SimulationVTable, Enabled) == 2 * sizeof(void *));
    static_assert(offsetof(atlas::SimulationVTable, Update) == 5 * sizeof(void *));
    static_assert(std::is_same_v<decltype(atlas::Simulation::vtable.Enabled), bool (*)(const atlas::Simulation *)>);
    static_assert(std::is_same_v<decltype(&atlas::Opaque::vtable), atlas::OpaqueVTable *>);
    const auto &data = table.at("Simulation::vtable");
    if (data.signature.kind != native_sdk::Kind::Global || data.data_size != 6 * sizeof(void *) ||
        data.data_alignment != alignof(void *) || table.at("scales").data_size != 3 * sizeof(float) ||
        table.at("current").data_size != sizeof(void *) || table.contains("ignored")) return 7;
    const std::uint8_t image[96]{};
    native_sdk::Callbacks callbacks;
    callbacks.lookup_symbol = [](auto, std::string_view symbol) {
        return std::vector<native_sdk::Position>{symbol == "table" ? 16u : 0u};
    };
    native_sdk::BindingRuntime runtime(table, "win", image, callbacks);
    if (runtime.find("FieldView::owner")->target() != 0x20) return 12;
    if (runtime.find("current")->target() != 0 || runtime.find("Simulation::vtable")->target() != 32 ||
        runtime.callable("current")) return 10;
    if (!table.at("Controller::HasSimulation() const").rules.contains("win")) return 1;
    const auto &name = table.at("Add(int,int)").link_name;
#ifdef CHECK_NATIVE_PRODUCT
    static_assert(std::is_same_v<decltype(&atlas::sdk_v7::Add), int (*)(int, int)>);
    if (!name.starts_with("?Add@sdk_v7@atlas@@")) return 2;
    if (!table.at(native_sdk::service_lookup_key).link_name.starts_with("?LookupService@abi_v1@native_sdk@@")) return 3;
    auto read = [](const char *path) {
        std::ifstream file(path);
        return std::string(std::istreambuf_iterator<char>(file), {});
    };
    const auto def = read("AtlasSDK.def");
    const auto &deleting = table.at("Controller::~Controller()[scalar_deleting]").link_name;
    if (!deleting.starts_with("?DeleteController@symbols@") || def.find(deleting + " DATA") == def.npos) return 17;
    if (!data.link_name.starts_with("?vtable@Simulation@sdk_v7@atlas@@") ||
        def.find(data.link_name + " DATA") == def.npos) return 8;
    if (def.find("LIBRARY AtlasSDK.dll") == def.npos || def.find(name) == def.npos) return 4;
    if (read("NativeModule.hpp").find("contract(\"AtlasSDK\",") == std::string::npos) return 5;
#else
    if (!data.link_name.starts_with("atlas_sdk_v7_d_")) return 9;
    if (!name.starts_with("atlas_sdk_v7_")) return 6;
#endif
}
