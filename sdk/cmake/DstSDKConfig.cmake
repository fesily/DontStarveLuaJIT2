if(NOT WIN32 OR NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
    set(DstSDK_FOUND FALSE)
    set(DstSDK_NOT_FOUND_MESSAGE "This DstSDK package requires Windows x64 with the MSVC ABI")
    return()
endif()
if(NOT TARGET DstSDK::SDK)
    add_library(DstSDK::SDK UNKNOWN IMPORTED)
    set_target_properties(DstSDK::SDK PROPERTIES
        IMPORTED_LOCATION "${CMAKE_CURRENT_LIST_DIR}/../lib/windows-x64/DstSDK.lib"
        DST_SDK_DEFINITION "${CMAKE_CURRENT_LIST_DIR}/../lib/windows-x64/DstSDK.def"
        INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_LIST_DIR}/../include"
        INTERFACE_COMPILE_FEATURES cxx_std_20)
endif()
include("${CMAKE_CURRENT_LIST_DIR}/WindowsProvider.cmake")
