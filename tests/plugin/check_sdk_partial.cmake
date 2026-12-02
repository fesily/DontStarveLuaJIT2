execute_process(
    COMMAND "${TEST_EXE}" "--test-case=test_dynamic_plugin_loader/sdk_partial_exits"
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error)
if (NOT result STREQUAL "1" OR NOT error MATCHES "fatal native initialization: sdk fixture partial initialization")
    message(FATAL_ERROR "Unexpected SDK partial initialization result: ${result}\n${output}\n${error}")
endif ()
