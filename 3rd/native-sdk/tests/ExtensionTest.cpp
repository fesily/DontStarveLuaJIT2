#include "ClangTarget.hpp"
#include "profiler.hpp"
#include "profilerBindings.hpp"
#include "profilerImports.hpp"

#include <stdexcept>
#include <type_traits>

int main() {
    using namespace native_sdk;
    namespace contract = generated::profiler;
    static_assert(std::is_same_v<decltype(profiler::End()), profiler::Sample>);
    static_assert(contract::contract_id == "profiler" && contract::imports.size() == 4);
    static_assert(std::string_view(ServiceTraits<profiler::IProfiler>::type) == "profiler::IProfiler");
    const auto &table = contract::symbols();
    if (table.size() != 4 || table.at("profiler::GetProfiler()").service_type != "profiler::IProfiler" ||
        table.at("profiler::End()").signature.type != "profiler::Sample" ||
        table.at("profiler::Begin(unsigned int)").signature.parameters != std::vector<std::string>{"unsigned int"} ||
        table.at("profiler::Begin(const char *)").signature.type != "void")
        return 1;
    for (const auto &[key, name]: contract::imports)
        if (table.at(std::string(key)).link_name != name || !name.starts_with("_ZN8profiler")) return 2;

    auto ordinary = clang_extension("profiler", std::string(contract::target_triple), R"(
        namespace profiler {
            struct IJob { virtual void Run() = 0; };
            struct IData { int value; };
            IJob *CreateJob();
            IJob *GetJob(int);
            const IJob *GetJob();
            IData *GetData();
        })");
    if (ordinary.declarations.find("ServiceTraits") != std::string::npos) return 4;
    for (const auto source: {"namespace other { void Run(); }", "namespace profiler { void Run() {} }",
                             "namespace profiler { struct IX { int n; virtual void Run() = 0; }; IX *GetX(); }",
                             "namespace profiler { class IX { virtual void Run() = 0; }; IX *GetX(); }",
                             "namespace profiler { struct X { void Run(); }; }",
                             "#include <stddef.h>\nnamespace profiler { void Run(); }",
                             "namespace profiler { void Run(); int Run(); }"}) {
        try {
            clang_extension("profiler", std::string(contract::target_triple), source);
            return 3;
        } catch (const std::runtime_error &) {
        }
    }
    return 0;
}
