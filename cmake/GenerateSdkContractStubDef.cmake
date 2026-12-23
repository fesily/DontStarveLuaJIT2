cmake_minimum_required(VERSION 3.21)
if(NOT INPUT OR NOT OUTPUT OR NOT CONTRACT)
    message(FATAL_ERROR "GenerateSdkContractStubDef requires INPUT, OUTPUT and CONTRACT")
endif()
if(NOT EXISTS "${INPUT}")
    message(FATAL_ERROR "Missing generated contract definition: ${INPUT}")
endif()
file(STRINGS "${INPUT}" lines)
set(exports "")
set(bindings "")
set(index 0)
foreach(line IN LISTS lines)
    string(STRIP "${line}" entry)
    if(entry STREQUAL "" OR entry MATCHES "^;" OR entry STREQUAL "EXPORTS" OR entry MATCHES "^LIBRARY[ \t]+")
        continue()
    endif()
    string(REGEX REPLACE "[ \t]+DATA$" "" symbol "${entry}")
    string(STRIP "${symbol}" symbol)
    if(symbol STREQUAL "")
        continue()
    endif()
    string(REPLACE "\\" "\\\\" literal "${symbol}")
    string(REPLACE "\"" "\\\"" literal "${literal}")
    set(stub "ds_sdk_stub_${index}")
    string(APPEND exports "    ${symbol}=${stub}\n")
    string(APPEND bindings "    {\"${literal}\", &${stub}},\n")
    math(EXPR index "${index} + 1")
endforeach()
if(exports STREQUAL "")
    message(FATAL_ERROR "Generated contract definition has no exports: ${INPUT}")
endif()
file(WRITE "${OUTPUT}"
    "; Generated Windows contract trap stub.\n"
    "LIBRARY ${CONTRACT}.dll\n"
    "EXPORTS\n"
    "${exports}"
    "    ds_sdk_stub_bind\n")
if(SOURCE)
    set(source_text "#include \"SdkContractStubSupport.hpp\"\n\n")
    set(thunks "")
    set(entries "")
    math(EXPR count "${index} - 1")
    foreach(i RANGE ${count})
        set(stub "ds_sdk_stub_${i}")
        string(APPEND thunks
            "extern \"C\" DS_SDK_STUB_CODE DsSdkStubThunk ${stub} = {\n"
            "    {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00},\n"
            "    reinterpret_cast<void *>(&ds_sdk_contract_unbound_trap)};\n")
    endforeach()
    string(APPEND source_text "${thunks}\n")
    string(APPEND source_text
        "static const DsSdkStubBinding ds_sdk_stub_bindings[] = {\n"
        "${bindings}"
        "};\n\n"
        "extern \"C\" __declspec(dllexport) int ds_sdk_stub_bind(const char *symbol, void *target) {\n"
        "    return ds_sdk_bind_symbol(ds_sdk_stub_bindings,\n"
        "                              sizeof(ds_sdk_stub_bindings) / sizeof(ds_sdk_stub_bindings[0]),\n"
        "                              symbol, target) ? 1 : 0;\n"
        "}\n")
    file(WRITE "${SOURCE}" "${source_text}")
endif()
