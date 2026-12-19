include_guard(GLOBAL)

function(_dst_sdk_windows_exports target definition)
    find_program(llvm_nm llvm-nm REQUIRED)
    set(def "${CMAKE_CURRENT_BINARY_DIR}/${target}-$<CONFIG>.def")
    add_custom_command(OUTPUT "${def}"
        COMMAND "${CMAKE_COMMAND}" "-DNM=${llvm_nm}" "-DDEFINITION=${definition}"
            "-DOUTPUT=${def}" "-DOBJECTS=$<TARGET_OBJECTS:${target}_objects>"
            -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/WindowsExports.cmake"
        DEPENDS ${target}_objects $<TARGET_OBJECTS:${target}_objects> "${definition}"
            "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/WindowsExports.cmake"
        VERBATIM)
    add_library(${target} SHARED $<TARGET_OBJECTS:${target}_objects> "${def}")
endfunction()

function(dst_sdk_windows_provider target generated)
    add_library(${target}_objects OBJECT ${ARGN})
    target_compile_features(${target}_objects PRIVATE cxx_std_20)
    target_include_directories(${target}_objects PRIVATE "${generated}")
    _dst_sdk_windows_exports(${target} "${generated}/DstSDK.def")
    set_target_properties(${target} PROPERTIES OUTPUT_NAME DstSDK)
endfunction()

# A physical implementation module can consume the logical SDK contract too.
function(dst_sdk_windows_module target)
    string(TOLOWER "${target}" name)
    if(name STREQUAL "dstsdk")
        message(FATAL_ERROR "DstSDK.dll is reserved for the logical SDK contract")
    endif()
    get_target_property(definition DstSDK::SDK DST_SDK_DEFINITION)
    add_library(${target}_objects OBJECT ${ARGN})
    target_link_libraries(${target}_objects PRIVATE DstSDK::SDK)
    _dst_sdk_windows_exports(${target} "${definition}")
    target_link_libraries(${target} PRIVATE DstSDK::SDK)
endfunction()
