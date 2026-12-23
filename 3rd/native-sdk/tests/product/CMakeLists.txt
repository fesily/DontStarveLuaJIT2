native_sdk_define(NAME AtlasSDK NAMESPACE atlas ABI 7)
set(options)
if(TARGET native_sdk_clang)
    set(options TRIPLE x86_64-pc-windows-msvc)
endif()
native_sdk_bindings(AtlasSDK PLATFORM win ${options}
    DECLARATIONS ../Codegen.bro ../Instances.bro ../Values.bro Data.bro Inheritance.bro
    BINDINGS ../Codegen.win.bro ../Instances.win.bro ../Values.win.bro Data.win.bro Inheritance.win.bro)
add_executable(sdk-product-test Product.cpp)
target_link_libraries(sdk-product-test PRIVATE AtlasSDK native_sdk_runtime)
if(TARGET native_sdk_clang)
    target_compile_definitions(sdk-product-test PRIVATE CHECK_NATIVE_PRODUCT)
endif()
add_test(NAME sdk-product COMMAND sdk-product-test
    WORKING_DIRECTORY "$<TARGET_PROPERTY:AtlasSDK,NATIVE_SDK_OUTPUT>")
