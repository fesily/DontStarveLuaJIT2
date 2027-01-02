# custom-triplets/x86-linux-custom.cmake
# 32-bit Linux target (DST's bin/ / bin/lib32 layout, ELF32 i386).

set(VCPKG_TARGET_ARCHITECTURE x86)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE dynamic)
set(VCPKG_CMAKE_SYSTEM_NAME Linux)

# Match the 32-bit large-file ABI used by DST/LuaJIT and our C++ targets:
# 32-bit glibc stat/fstat otherwise fail with EOVERFLOW on 64-bit inodes.
set(VCPKG_C_FLAGS "${VCPKG_C_FLAGS} -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE")
set(VCPKG_CXX_FLAGS "${VCPKG_CXX_FLAGS} -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE")

# Keep CI installs release-only to avoid building both variants there.
if ((DEFINED ENV{GITHUB_ACTIONS} AND NOT "$ENV{GITHUB_ACTIONS}" STREQUAL "")
	OR (DEFINED ENV{CI} AND NOT "$ENV{CI}" STREQUAL ""))
	set(VCPKG_BUILD_TYPE release)
endif ()
