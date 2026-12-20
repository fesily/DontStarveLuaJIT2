#include "DstBindings.hpp"
#include "DstImports.hpp"

#include <fstream>
#include <iterator>
#include <type_traits>

int main() {
    using namespace native_sdk::generated;
    static_assert(contract_id == "AtlasSDK");
    static_assert(std::is_same_v<decltype(&atlas::Controller::GetSimulation),
                                 atlas::Simulation *(atlas::Controller::*)()>);
    const auto &table = symbols();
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
    if (def.find("LIBRARY AtlasSDK.dll") == def.npos || def.find(name) == def.npos) return 4;
    if (read("NativeModule.hpp").find("contract(\"AtlasSDK\",") == std::string::npos) return 5;
#else
    if (!name.starts_with("atlas_sdk_v7_")) return 6;
#endif
}
