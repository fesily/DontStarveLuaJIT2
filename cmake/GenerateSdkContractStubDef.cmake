cmake_minimum_required(VERSION 3.21)
if(NOT INPUT OR NOT OUTPUT OR NOT CONTRACT)
    message(FATAL_ERROR "GenerateSdkContractStubDef requires INPUT, OUTPUT and CONTRACT")
endif()
if(NOT EXISTS "${INPUT}")
    message(FATAL_ERROR "Missing generated contract definition: ${INPUT}")
endif()
if(NOT DEFINED ASM_FORMAT OR ASM_FORMAT STREQUAL "")
    set(ASM_FORMAT "gnu")
endif()
file(STRINGS "${INPUT}" lines)
set(exports "")
set(bindings "")
set(data_defs "")
set(asm_text "")
set(function_count 0)
set(data_count 0)
if(ASM_FORMAT STREQUAL "masm")
    string(APPEND asm_text ".code\nEXTERN ds_sdk_stub_targets:QWORD\n")
else()
    string(APPEND asm_text ".text\n")
endif()
foreach(line IN LISTS lines)
    string(STRIP "${line}" entry)
    if(entry STREQUAL "" OR entry MATCHES "^;" OR entry STREQUAL "EXPORTS" OR entry MATCHES "^LIBRARY[ \t]+")
        continue()
    endif()
    set(is_data FALSE)
    if(entry MATCHES "^(.+)[ \t]+DATA$")
        set(symbol "${CMAKE_MATCH_1}")
        string(STRIP "${symbol}" symbol)
        set(is_data TRUE)
    else()
        set(symbol "${entry}")
    endif()
    if(symbol STREQUAL "")
        continue()
    endif()
    string(REPLACE "\\" "\\\\" literal "${symbol}")
    string(REPLACE "\"" "\\\"" literal "${literal}")
    if(is_data)
        set(data_name "ds_sdk_data_${data_count}")
        string(APPEND exports "    ${symbol}=${data_name} DATA\n")
        string(APPEND bindings "    {\"${literal}\", nullptr},\n")
        string(APPEND data_defs
            "extern \"C\" DS_SDK_STUB_RDATA const unsigned char ${data_name} = 0;\n")
        math(EXPR data_count "${data_count} + 1")
    else()
        set(stub "ds_sdk_stub_${function_count}")
        string(APPEND exports "    ${symbol}=${stub}\n")
        string(APPEND bindings
            "    {\"${literal}\", &ds_sdk_stub_targets[${function_count}]},\n")
        math(EXPR offset "${function_count} * 8")
        if(ASM_FORMAT STREQUAL "masm")
            string(APPEND asm_text
                "PUBLIC ${stub}\n"
                "${stub} PROC\n"
                "    jmp qword ptr [ds_sdk_stub_targets + ${offset}]\n"
                "${stub} ENDP\n")
        else()
            string(APPEND asm_text
                ".globl ${stub}\n"
                ".def ${stub}; .scl 2; .type 32; .endef\n"
                ".seh_proc ${stub}\n"
                "${stub}:\n"
                "    jmp *ds_sdk_stub_targets+${offset}(%rip)\n"
                ".seh_endproc\n")
        endif()
        math(EXPR function_count "${function_count} + 1")
    endif()
endforeach()
if(exports STREQUAL "")
    message(FATAL_ERROR "Generated contract definition has no exports: ${INPUT}")
endif()
file(WRITE "${OUTPUT}"
    "; Generated Windows contract trap stub (function .text thunks + DATA sentinels).\n"
    "LIBRARY ${CONTRACT}.dll\n"
    "EXPORTS\n"
    "${exports}"
    "    ds_sdk_stub_bind\n")
if(ASM_SOURCE)
    if(ASM_FORMAT STREQUAL "masm")
        string(APPEND asm_text "END\n")
    endif()
    file(WRITE "${ASM_SOURCE}" "${asm_text}")
endif()
if(SOURCE)
    set(source_text "#include \"SdkContractStubSupport.hpp\"\n\n")
    set(target_initializers "")
    if(function_count EQUAL 0)
        string(APPEND target_initializers
            "    reinterpret_cast<void *>(&ds_sdk_contract_unbound_trap),\n")
        set(target_count 1)
    elseif(function_count EQUAL 1)
        string(APPEND target_initializers
            "    reinterpret_cast<void *>(&ds_sdk_contract_unbound_trap),\n")
        set(target_count 1)
    else()
        math(EXPR last_function "${function_count} - 1")
        foreach(i RANGE ${last_function})
            string(APPEND target_initializers
                "    reinterpret_cast<void *>(&ds_sdk_contract_unbound_trap),\n")
        endforeach()
        set(target_count "${function_count}")
    endif()
    string(APPEND source_text
        "extern \"C\" void *ds_sdk_stub_targets[${target_count}] = {\n"
        "${target_initializers}"
        "};\n\n")
    string(APPEND source_text "${data_defs}\n")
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
