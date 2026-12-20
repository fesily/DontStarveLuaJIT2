add_library(native_sdk_framework STATIC ModuleRuntime.cpp ModuleDiscovery.cpp ModulePlan.cpp ModuleSession.cpp ModuleLifecycle.cpp)
set_target_properties(native_sdk_framework PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(native_sdk_framework PUBLIC include PRIVATE internal)
target_link_libraries(native_sdk_framework PUBLIC native_sdk_runtime)

function(native_sdk_add_loader target)
    cmake_parse_arguments(PARSE_ARGV 1 loader "" "ENTRY" "BACKEND")
    if(NOT loader_ENTRY OR NOT loader_BACKEND OR loader_UNPARSED_ARGUMENTS OR loader_KEYWORDS_MISSING_VALUES)
        message(FATAL_ERROR "Expected ENTRY source BACKEND sources...")
    endif()
    add_library(${target} SHARED "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/ModuleLoader.cpp"
        "${loader_ENTRY}" ${loader_BACKEND})
    target_link_libraries(${target} PRIVATE native_sdk_framework)
endfunction()
