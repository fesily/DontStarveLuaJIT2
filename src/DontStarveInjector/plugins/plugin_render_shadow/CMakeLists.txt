# Sun-driven ellipses + native animation replay silhouettes.
ds_add_dynamic_plugin(plugin_render_shadow
    plugin_render_shadow.cpp
    ShadowSignatures.cpp
    ShadowEngineBindings.cpp
    SunModel.cpp
    GenerateVBHook.cpp
    SilhouetteMath.cpp
    AnimDrawHook.cpp)
target_link_libraries(plugin_render_shadow PRIVATE ds_signature_provider)

# Runtime shader asset: the plugin resolves <plugin-dir>/shaders/sil.ksh next to
# its own module, so the deployed package must carry it there.
add_custom_command(TARGET plugin_render_shadow POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory
            "$<TARGET_FILE_DIR:plugin_render_shadow>/shaders"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/shaders/sil.ksh"
            "$<TARGET_FILE_DIR:plugin_render_shadow>/shaders/sil.ksh")

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/shaders/sil.ksh"
    DESTINATION plugins/plugin_render_shadow/shaders
    COMPONENT plugins)

target_link_libraries(plugin_render_shadow PRIVATE
    spdlog::spdlog
    function_relocation)

target_compile_definitions(plugin_render_shadow PRIVATE
    SPDLOG_COMPILED_LIB
    SPDLOG_FMT_EXTERNAL)

# SHADOW_TRACE lines are compiled out by default: they sit on the render hot
# path (`GenerateVB` / `CacheWorld` / `ShadowDCR`). Turn this on for a field
# session and launch with `log_level=debug` or `-log_level=debug`.
option(DS_RENDER_SHADOW_TRACE "Compile plugin_render_shadow SHADOW_TRACE debug lines" OFF)
if (DS_RENDER_SHADOW_TRACE)
    target_compile_definitions(plugin_render_shadow PRIVATE DS_SHADOW_TRACE=1)
endif()
target_include_directories(plugin_render_shadow PRIVATE
    ${PROJECT_SOURCE_DIR}/3rd
    ${FRIDA_GUM_INCLUDE_DIR}
    ${FUNCTION_RELOCATION_INCLUDE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR})

target_include_directories(plugin_render_shadow PRIVATE
    ${SOL2_INCLUDE_DIRS}
    ${DONTSTARVEINJECTOR_ROOT}
    ${LUAJIT_INCLUDE_DIR})

target_include_directories(plugin_render_shadow PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/io
    ${LUAJIT_INCLUDE_DIR})
