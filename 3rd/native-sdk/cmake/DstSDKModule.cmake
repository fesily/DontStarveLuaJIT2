# Different installed packages have different paths, so include_guard alone
# cannot give all INTERFACE_SOURCES the same descriptor translation unit.
if(COMMAND dst_sdk_attach_descriptor)
    return()
endif()

# Compile one descriptor in the final dynamic library, never in its object libraries.
function(dst_sdk_attach_descriptor sdk)
    set(dynamic "$<IN_LIST:$<TARGET_PROPERTY:TYPE>,MODULE_LIBRARY$<SEMICOLON>SHARED_LIBRARY>")
    set(id "$<TARGET_PROPERTY:NATIVE_SDK_MODULE_ID>")
    set(version "$<TARGET_PROPERTY:NATIVE_SDK_MODULE_VERSION>")
    set(startup "$<TARGET_PROPERTY:NATIVE_SDK_STARTUP>")
    target_sources(${sdk} INTERFACE "$<${dynamic}:${CMAKE_CURRENT_FUNCTION_LIST_DIR}/NativeModule.cpp>")
    if(ARGC GREATER 1)
        target_sources(${sdk} INTERFACE "$<${dynamic}:${ARGV1}>")
        target_compile_definitions(${sdk} INTERFACE "$<${dynamic}:NATIVE_SDK_COFF_RECORDS>")
    endif()
    target_compile_definitions(${sdk} INTERFACE
        "$<${dynamic}:NATIVE_SDK_MODULE_ID=\"$<IF:$<STREQUAL:${id},>,$<TARGET_PROPERTY:NAME>,${id}>\">"
        "$<${dynamic}:NATIVE_SDK_MODULE_VERSION=\"$<IF:$<STREQUAL:${version},>,0.0.0,${version}>\">"
        "$<${dynamic}:NATIVE_SDK_STARTUP=$<IF:$<STREQUAL:${startup},>,DEFAULT,${startup}>>")
endfunction()

# Loadable modules consume the full contract, never another module's import library.
function(dst_sdk_windows_module target)
    dst_sdk_windows_implementation(${target} DstSDK::SDK ${ARGN})
endfunction()

function(dst_sdk_windows_implementation target sdk)
    string(TOLOWER "${target}" name)
    set(definitions "")
    foreach(package IN LISTS sdk)
        get_target_property(definition ${package} DST_SDK_DEFINITION)
        get_filename_component(contract "${definition}" NAME_WE)
        string(TOLOWER "${contract}" logical)
        if(name STREQUAL logical OR name STREQUAL "dstsdk")
            message(FATAL_ERROR "${target}.dll is reserved for a logical SDK contract")
        endif()
        list(APPEND definitions "${definition}")
    endforeach()
    list(REMOVE_DUPLICATES definitions)
    add_library(${target}_objects OBJECT ${ARGN})
    target_link_libraries(${target}_objects PRIVATE ${sdk})
    target_compile_definitions(${target}_objects PRIVATE NATIVE_SDK_LOCAL_EXPORTS)
    find_program(llvm_nm llvm-nm REQUIRED)
    set(def "${CMAKE_CURRENT_BINARY_DIR}/${target}-$<CONFIG>.def")
    add_custom_command(OUTPUT "${def}"
        COMMAND "${CMAKE_COMMAND}" "-DNM=${llvm_nm}" "-DDEFINITION=${definitions}"
            "-DOUTPUT=${def}" "-DOBJECTS=$<TARGET_OBJECTS:${target}_objects>"
            -P "${CMAKE_CURRENT_FUNCTION_LIST_FILE}"
        DEPENDS ${target}_objects $<TARGET_OBJECTS:${target}_objects> ${definitions}
            "${CMAKE_CURRENT_FUNCTION_LIST_FILE}"
        VERBATIM)
    add_library(${target} MODULE $<TARGET_OBJECTS:${target}_objects> "${def}")
    target_link_libraries(${target} PRIVATE ${sdk})
endfunction()

# Invoked by the build rule above once the compiler has produced the objects.
if(CMAKE_SCRIPT_MODE_FILE STREQUAL CMAKE_CURRENT_LIST_FILE)
    cmake_minimum_required(VERSION 3.21)
    execute_process(COMMAND "${NM}" --defined-only --extern-only --just-symbol-name ${OBJECTS}
        OUTPUT_VARIABLE symbols COMMAND_ERROR_IS_FATAL ANY)
    string(REPLACE "\r" "" symbols "${symbols}")
    string(REPLACE "\n" ";" symbols "${symbols}")
    set(names "")
    foreach(file IN LISTS DEFINITION)
        file(STRINGS "${file}" entries REGEX "^    \\?")
        list(APPEND names ${entries})
    endforeach()
    set(exports "")
    foreach(name IN LISTS names)
        string(STRIP "${name}" name)
        string(REGEX REPLACE " DATA$" "" symbol "${name}")
        if(symbol IN_LIST symbols)
            string(APPEND exports "    ${name}\n")
        endif()
    endforeach()
    if(NOT exports)
        message(FATAL_ERROR "No provider definitions match ${DEFINITION}")
    endif()
    file(WRITE "${OUTPUT}" "EXPORTS\n${exports}")
endif()
