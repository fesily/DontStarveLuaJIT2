#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <frida-gum.h>

namespace function_relocation {

    // Preserve prefixes, opcodes and addressing modes. Mask only fields identified
    // by the decoder, including zero displacements and prefixed/imm64 instructions.
    // On i386 PIC code EBX is the module GOT base after the `call __x86.get_pc_thunk.bx`
    // + `add $got_offset,%ebx` prologue: both that immediate and EBX-relative
    // displacements are image-layout relative and must be wildcarded.
    inline std::string instruction_pattern(const cs_insn &insn, bool module_immediate = false,
                                           uintptr_t module_got_base = 0, bool ebx_is_got = false) {
        std::array<bool, 24> wildcard{};
        const auto &x86 = insn.detail->x86;
        const auto mask = [&](uint8_t offset, uint8_t size) {
            if (size != 0 && offset != 0 && offset + size <= insn.size)
                for (size_t i = offset; i < offset + size; ++i) wildcard[i] = true;
        };
        for (uint8_t i = 0; i < x86.op_count; ++i) {
            if (x86.operands[i].type == X86_OP_MEM && x86.operands[i].mem.base == X86_REG_RIP)
                mask(x86.encoding.disp_offset, x86.encoding.disp_size);
#if defined(__i386__) || defined(_M_IX86)
            if (ebx_is_got && x86.operands[i].type == X86_OP_MEM &&
                x86.operands[i].mem.base == X86_REG_EBX && x86.operands[i].mem.index == X86_REG_INVALID)
                mask(x86.encoding.disp_offset, x86.encoding.disp_size);
#endif
        }
#if defined(__i386__) || defined(_M_IX86)
        // `add $imm32,%ebx` right after the PIC thunk sets EBX = got_base. Verify
        // by value so ordinary EBX arithmetic is not masked.
        if (module_got_base != 0 && insn.id == X86_INS_ADD && x86.op_count == 2 &&
            x86.operands[0].type == X86_OP_REG && x86.operands[0].reg == X86_REG_EBX &&
            x86.operands[1].type == X86_OP_IMM &&
            insn.address + static_cast<uintptr_t>(x86.operands[1].imm) == module_got_base) {
            mask(x86.encoding.imm_offset, x86.encoding.imm_size);
        }
#endif
        bool relative_branch = false;
        for (uint8_t i = 0; i < insn.detail->groups_count; ++i)
            relative_branch |= insn.detail->groups[i] == CS_GRP_BRANCH_RELATIVE;
        if (relative_branch || module_immediate) mask(x86.encoding.imm_offset, x86.encoding.imm_size);

        constexpr char hex[] = "0123456789abcdef";
        std::string pattern;
        for (size_t i = 0; i < insn.size; ++i) {
            if (i != 0) pattern += ' ';
            if (wildcard[i]) pattern += "??";
            else {
                pattern += hex[insn.bytes[i] >> 4];
                pattern += hex[insn.bytes[i] & 15];
            }
        }
        return pattern;
    }

    inline uintptr_t instruction_address_reference(const cs_insn &insn, uintptr_t ebx_base = 0) {
        const auto &x86 = insn.detail->x86;
        if (x86.op_count != 2 || x86.operands[0].type != X86_OP_REG) return 0;
        const auto &op = x86.operands[1];
        if (insn.id == X86_INS_LEA && op.type == X86_OP_MEM &&
            (op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_EIP ||
             op.mem.base == X86_REG_IP) && op.mem.index == X86_REG_INVALID &&
            op.mem.segment == X86_REG_INVALID)
            return insn.address + insn.size + op.mem.disp;
        if (insn.id == X86_INS_LEA && ebx_base != 0 && op.type == X86_OP_MEM &&
            op.mem.base == X86_REG_EBX && op.mem.index == X86_REG_INVALID &&
            op.mem.scale == 1 && op.mem.segment == X86_REG_INVALID)
            return ebx_base + static_cast<intptr_t>(op.mem.disp);
        if ((insn.id == X86_INS_MOV || insn.id == X86_INS_MOVABS) && op.type == X86_OP_IMM)
            return static_cast<uintptr_t>(op.imm);
        return 0;
    }

}// namespace function_relocation
