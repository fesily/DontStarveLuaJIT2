find_package(Git REQUIRED)
set(version 5.7.0)
set(contact_hash a8f58e2e600781dbe63a97ddc2fdc0898d22b421230c19b6b9c137b10ad3220a)
set(system_hash e3373f560e60cdd60ac0f237a4508cc78bf226789b07f0e8a7df11626cbece3d)

set(stage "${CMAKE_CURRENT_BINARY_DIR}/patched-jolt")
get_target_property(jolt_sources Jolt SOURCES)
function(stage_jolt_source relative expected)
    set(matches ${jolt_sources})
    list(FILTER matches INCLUDE REGEX "/${relative}$")
    list(LENGTH matches count)
    if (NOT count EQUAL 1)
        message(FATAL_ERROR "Expected one Jolt source for ${relative}")
    endif ()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${matches}")
    file(READ "${matches}" source) # Normalize CRLF before hashing and patching.
    string(SHA256 actual "${source}")
    if (NOT actual STREQUAL expected)
        message(FATAL_ERROR "Unexpected Jolt ${version} source: ${matches} (SHA256 ${actual})")
    endif ()
    file(WRITE "${stage}/${relative}" "${source}")
    list(REMOVE_ITEM jolt_sources "${matches}")
    list(APPEND jolt_sources "${stage}/${relative}")
    set(jolt_sources "${jolt_sources}" PARENT_SCOPE)
endfunction()

stage_jolt_source(Jolt/Physics/Constraints/ContactConstraintManager.cpp "${contact_hash}")
set(series 0001-contact-warm-start-guard.patch)
if (DJ_FLIGHT)
    stage_jolt_source(Jolt/Physics/PhysicsSystem.cpp "${system_hash}")
    list(APPEND series 0002-flight-probes.patch)
    target_compile_definitions(Jolt PUBLIC DJ_FLIGHT)
    find_package(ZLIB REQUIRED)
    target_link_libraries(dj_backend PRIVATE ZLIB::ZLIB)
endif ()

foreach(name IN LISTS series)
    set(patch "${CMAKE_CURRENT_LIST_DIR}/${version}/${name}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${patch}")
    # Do not let Git resolve paths relative to an enclosing checkout.
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E env "GIT_CEILING_DIRECTORIES=${CMAKE_CURRENT_BINARY_DIR}"
            "${GIT_EXECUTABLE}" apply --no-index --whitespace=error "${patch}"
        WORKING_DIRECTORY "${stage}"
        COMMAND_ERROR_IS_FATAL ANY)
endforeach()
set_property(TARGET Jolt PROPERTY SOURCES "${jolt_sources}")
target_include_directories(Jolt PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
