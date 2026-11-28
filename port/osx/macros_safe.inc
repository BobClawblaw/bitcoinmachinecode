// port/osx/macros_safe.inc -- Checked cursor & buffer-bounds macros for AArch64 GAS.
//
// Mirror of asm/macros_safe.inc: enforces unsigned remaining-byte bounds checks
// so untrusted 64-bit CompactSize lengths can never wrap pointers below the buffer.

// CUR_CHECK_REM rem_reg, need_reg_or_imm, fail_label
//   Branches to fail_label if unsigned rem_reg < need.
.macro CUR_CHECK_REM rem_reg, need, fail_label
    cmp \rem_reg, \need
    b.lo \fail_label
.endm

// CUR_ADVANCE_SAFE ptr_reg, rem_reg, need, fail_label
//   Proves unsigned rem_reg >= need, then ptr_reg += need and rem_reg -= need.
.macro CUR_ADVANCE_SAFE ptr_reg, rem_reg, need, fail_label
    cmp \rem_reg, \need
    b.lo \fail_label
    add \ptr_reg, \ptr_reg, \need
    sub \rem_reg, \rem_reg, \need
.endm

// BUF_CHECK_SPACE pos_reg, cap_reg, need_reg_or_imm, scratch_reg, fail_label
//   Overflow-safe check that pos_reg <= cap_reg and (cap_reg - pos_reg) >= need.
.macro BUF_CHECK_SPACE pos_reg, cap_reg, need, scratch_reg, fail_label
    subs \scratch_reg, \cap_reg, \pos_reg
    b.lo \fail_label
    cmp \scratch_reg, \need
    b.lo \fail_label
.endm

// DARWIN_SVC_CHECK fail_label
//   Safe Darwin syscall wrapper: invokes svc #0x80 and branches on carry set (error),
//   never misinterpreting return values as Linux negative errnos (CRIT-07).
.macro DARWIN_SVC_CHECK fail_label
    svc #0x80
    b.cs \fail_label
.endm
