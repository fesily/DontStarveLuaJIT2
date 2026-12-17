# custom-triplets/x64-osx-custom.cmake

set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE dynamic)
set(VCPKG_CMAKE_SYSTEM_NAME Darwin)
# CMAKE_SYSTEM_PROCESSOR alone does not make clang emit x86_64 objects: without
# CMAKE_OSX_ARCHITECTURES every port silently builds for the arm64 host (the
# game binary is x86_64). vcpkg_configure_cmake forwards VCPKG_OSX_ARCHITECTURES.
set(VCPKG_OSX_ARCHITECTURES x86_64)

# Keep CI installs release-only to avoid building both variants there.
if ((DEFINED ENV{GITHUB_ACTIONS} AND NOT "$ENV{GITHUB_ACTIONS}" STREQUAL "")
	OR (DEFINED ENV{CI} AND NOT "$ENV{CI}" STREQUAL ""))
	set(VCPKG_BUILD_TYPE release)
endif ()
