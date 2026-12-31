# System-loader controls only. Derive both partial export lists from the packaged contract.
get_target_property(contract DstSDK::SDK DST_SDK_DEFINITION)
get_target_property(headers DstSDK::SDK INTERFACE_INCLUDE_DIRECTORIES)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${contract}")
file(STRINGS "${contract}" base_exports REGEX "^    \\?(Add|HasSimulation|Inspect)@")
file(STRINGS "${contract}" core_exports REGEX "^    \\?LocalOnly@")
list(JOIN base_exports "\n" base_exports)
file(CONFIGURE OUTPUT base.def CONTENT "EXPORTS\n@base_exports@\n" @ONLY)
add_library(provider MODULE ../ImportProvider.cpp "${CMAKE_CURRENT_BINARY_DIR}/base.def")
target_compile_definitions(provider PRIVATE NATIVE_SDK_LOCAL_EXPORTS)
set_target_properties(provider PROPERTIES OUTPUT_NAME DstSDK)

# Make a test-only import library for the real DLL name, not a dependency on the module target.
file(CONFIGURE OUTPUT core.def CONTENT "LIBRARY dst-sdk-core.dll\nEXPORTS\n@core_exports@\n" @ONLY)
set(core_lib "${CMAKE_CURRENT_BINARY_DIR}/physical-core.lib")
add_custom_command(OUTPUT "${core_lib}"
    COMMAND "${DLLTOOL}" -m i386:x86-64 -d "${CMAKE_CURRENT_BINARY_DIR}/core.def" -l "${core_lib}"
    DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/core.def" VERBATIM)
add_library(physical_plugin MODULE VirtualPlugin.cpp "${core_lib}")
target_link_libraries(physical_plugin PRIVATE "${core_lib}")
target_link_options(physical_plugin PRIVATE /export:plugin_tick)
foreach(target IN ITEMS provider physical_plugin)
    target_include_directories(${target} PRIVATE "${headers}")
    target_compile_features(${target} PRIVATE cxx_std_20)
    target_compile_options(${target} PRIVATE /GS-)
    target_link_options(${target} PRIVATE /nodefaultlib /noentry /manifest:no)
endforeach()
