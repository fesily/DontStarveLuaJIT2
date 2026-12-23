# Lag compensation entity snapshot (Path A sim.lagcomp). Win x64 only.
ds_add_dynamic_plugin(plugin_sim_lagcomp
    plugin_sim_lagcomp.cpp
    GameSimHook.cpp)
ds_sdk_link_contracts(plugin_sim_lagcomp DstSDK InjectorHost SimLagCompSdk)

target_link_libraries(plugin_sim_lagcomp PRIVATE
    spdlog::spdlog)
# GameSimHook includes GameLua.hpp → frida-gum.h; Gum via Frida::Gum shared.
target_compile_definitions(plugin_sim_lagcomp PRIVATE
    SPDLOG_COMPILED_LIB
    SPDLOG_FMT_EXTERNAL)
target_include_directories(plugin_sim_lagcomp PRIVATE
    ${LUAJIT_INCLUDE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR})

target_include_directories(plugin_sim_lagcomp PRIVATE
    ${SOL2_INCLUDE_DIRS}
    ${DONTSTARVEINJECTOR_ROOT}
    ${LUAJIT_INCLUDE_DIR})

target_include_directories(plugin_sim_lagcomp PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/io
    ${LUAJIT_INCLUDE_DIR})
