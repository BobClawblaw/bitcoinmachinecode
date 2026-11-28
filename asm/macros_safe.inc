; asm/macros_safe.inc -- Checked cursor & buffer-bounds macros for x86-64 NASM.
;
; WHY THIS EXISTS
; ---------------
; Multiple historical security defects (VAL-8, SER-2, CRIT-01, H-05) came from
; checking `ptr + len > end` after adding an untrusted CompactSize length to a
; pointer. On 64-bit systems, an 0xff CompactSize with bit 63 set wraps `ptr + len`
; BELOW `ptr`, bypassing `cmp ptr, end; ja .fail`.
;
; These macros enforce overflow-free unsigned remaining-byte bounds checks:
; every advance subtracts `need` from `rem` AFTER proving `rem >= need`, so
; neither `ptr` nor `rem` can ever wrap.

%ifndef BMC_MACROS_SAFE_INC
%define BMC_MACROS_SAFE_INC

; CUR_CHECK_REM rem_reg, need_val, fail_label
;   Jumps to fail_label if unsigned rem_reg < unsigned need_val.
%macro CUR_CHECK_REM 3
    cmp %1, %2
    jb %3
%endmacro

; CUR_ADVANCE_SAFE ptr_reg, rem_reg, need_val, fail_label
;   Proves rem_reg >= need_val (unsigned), then advances ptr_reg += need_val
;   and decrements rem_reg -= need_val. Zero wraparound possible.
%macro CUR_ADVANCE_SAFE 4
    cmp %2, %3
    jb %4
    add %1, %3
    sub %2, %3
%endmacro

; BUF_CHECK_SPACE pos_reg, cap_val, need_reg_or_imm, fail_label
;   Overflow-safe check that pos_reg <= cap_val and (cap_val - pos_reg) >= need.
;   Clobbers nothing when pos_reg is already bounded by cap_val; uses a scratch
;   register passed as %5 so no flags/register side effects are hidden.
;   Usage: BUF_CHECK_SPACE pos_reg, cap_val, need, scratch_reg, fail_label
%macro BUF_CHECK_SPACE 5
    mov %4, %2
    sub %4, %1
    jc %5
    cmp %4, %3
    jb %5
%endmacro

; CLAMP_U64_MAX reg, max_val, fail_label
;   Rejects unsigned values strictly greater than max_val.
%macro CLAMP_U64_MAX 3
    cmp %1, %2
    ja %3
%endmacro

%endif
