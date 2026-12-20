execute_process(COMMAND "${NM}" -D "${LOADER}" OUTPUT_VARIABLE loader_symbols COMMAND_ERROR_IS_FATAL ANY)
foreach(symbol IN ITEMS dst_sdk_android_image_base dst_sdk_android_image_address
        dst_sdk_android_replace_pointer dst_sdk_android_restore_pointer dst_sdk_android_replace_plt)
    string(FIND "${loader_symbols}" "T ${symbol}" position)
    if(position EQUAL -1)
        message(FATAL_ERROR "loader lacks ${symbol}")
    endif()
endforeach()
