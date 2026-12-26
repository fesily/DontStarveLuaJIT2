add_library(native_sdk_elf STATIC ElfBackend.cpp ElfBinder.cpp GumElf.cpp)
set_target_properties(native_sdk_elf PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(native_sdk_elf PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(native_sdk_elf PUBLIC native_sdk_framework PRIVATE native_sdk_gum_image ${CMAKE_DL_LIBS})
