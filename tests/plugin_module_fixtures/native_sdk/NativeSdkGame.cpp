// Offline fake game image with deterministic code bytes, .rodata strings and
// FDE ranges (.eh_frame via .cfi). The test process loads this shared object as
// the synthetic game main image.
__asm__(R"ASM(
.text
.p2align 4
.globl fixture_build_type_decoy
.type fixture_build_type_decoy, @function
fixture_build_type_decoy:
    .cfi_startproc
    endbr64
    lea fixture_debug_string(%rip), %rax
    ret
    .cfi_endproc
.size fixture_build_type_decoy, .-fixture_build_type_decoy

.p2align 4
.globl fixture_build_type_entry
.type fixture_build_type_entry, @function
fixture_build_type_entry:
    .cfi_startproc
    endbr64
    lea fixture_release_string(%rip), %rax
    ret
    .cfi_endproc
.size fixture_build_type_entry, .-fixture_build_type_entry

.p2align 4
.globl fixture_alt_build_type
.type fixture_alt_build_type, @function
fixture_alt_build_type:
    .cfi_startproc
    endbr64
    nop
    nop
    lea fixture_alt_string(%rip), %rax
    ret
    .cfi_endproc
.size fixture_alt_build_type, .-fixture_alt_build_type

.p2align 4
.globl fixture_lua_module
.type fixture_lua_module, @function
fixture_lua_module:
    .cfi_startproc
    .byte 0x81, 0xFE, 0xF1, 0xD8, 0xFF, 0xFF, 0x7D, 0x00
    .byte 0x81, 0xFE, 0xEF, 0xD8, 0xFF, 0xFF, 0x74, 0x00
    .byte 0x81, 0xFE, 0xF0, 0xD8, 0xFF, 0xFF
    ret
    .cfi_endproc
.size fixture_lua_module, .-fixture_lua_module

.section .rodata
fixture_release_string:
    .asciz "release"
fixture_debug_string:
    .asciz "debug"
fixture_alt_string:
    .asciz "alt"

.section .note.GNU-stack,"",@progbits
)ASM");
