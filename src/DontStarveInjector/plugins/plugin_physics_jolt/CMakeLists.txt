# physics.jolt: optional Linux x86_64 / Windows x64 MSVC Jolt 5.7 backend for
# the Bullet 2.82 world. The Jolt adapter (libdj_backend.so / dj_backend.dll,
# plus shared Jolt when configured) is co-located in this plugin's own package
# directory plugins/plugin_physics_jolt/ and loaded at runtime from there; a
# missing backend fails module init and leaves native Bullet intact.
ds_add_dynamic_plugin(plugin_physics_jolt
    plugin_physics_jolt.cpp
    BackendLoader.cpp
    PhysicsJoltEngine.cpp)
ds_sdk_link_contracts(plugin_physics_jolt DstSDK InjectorHost PhysicsJoltSdk)

target_include_directories(plugin_physics_jolt PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/3rd/jolt_adapter/include)
target_link_libraries(plugin_physics_jolt PRIVATE ${CMAKE_DL_LIBS})
