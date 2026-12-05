# tests/ is on the include path so shared test headers are spelled from the test
# root ("support/fr_context_env.hpp"). Directory scope: every target below.
include_directories(${CMAKE_CURRENT_SOURCE_DIR})

# doctest runner shared by every migrated C++ test executable: one test source
# per executable, TEST_CASEs inside. Test targets link ds_test_doctest (which
# exports doctest::doctest); the two protocol executables keep their own main and
# link doctest::doctest only. See tests/support/doctest_main.cpp.
find_package(doctest CONFIG REQUIRED)
add_library(ds_test_doctest STATIC
    ${CMAKE_CURRENT_SOURCE_DIR}/support/doctest_main.cpp)
target_link_libraries(ds_test_doctest PUBLIC doctest::doctest)
target_compile_features(ds_test_doctest PRIVATE cxx_std_17)
