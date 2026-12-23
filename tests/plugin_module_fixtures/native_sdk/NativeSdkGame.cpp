// Offline fake game image with deterministic code bytes, .rodata strings, FDE
// ranges (.eh_frame via .cfi) and a global data symbol. The test process loads
// this shared object as the synthetic game main image.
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
.globl fixture_tick
.type fixture_tick, @function
fixture_tick:
    .cfi_startproc
    nop
    nop
    movl $0x12345678, %eax
    ret
    .cfi_endproc
.size fixture_tick, .-fixture_tick

.p2align 4
.globl fixture_alt_tick
.type fixture_alt_tick, @function
fixture_alt_tick:
    .cfi_startproc
    nop
    nop
    nop
    movl $0x23456789, %eax
    ret
    .cfi_endproc
.size fixture_alt_tick, .-fixture_alt_tick

.section .rodata
fixture_release_string:
    .asciz "release"
fixture_debug_string:
    .asciz "debug"

.section .data
.p2align 2
.globl fixture_static_tick
.type fixture_static_tick, @object
.size fixture_static_tick, 4
fixture_static_tick:
    .long 0x01020304

.section .note.GNU-stack,"",@progbits
)ASM");
