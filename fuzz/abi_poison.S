/* fuzz/abi_poison.S -- Dual-architecture (x86-64 SysV & AArch64 AAPCS64)
 * callee-saved register + DF-flag poison trampoline for assembly fuzzing.
 *
 * Traps with ud2 (x86-64) or brk #0x51a0 (AArch64) on ANY 1-bit clobber of
 * callee-saved registers or direction flag.
 */

#if defined(__x86_64__)

.text
.p2align 4

/* Helper macro:
 * On entry to shared body:
 *   %rax = target fn pointer
 *   %r10 = poison seed
 *   arg regs %rdi, %rsi, %rdx, %rcx, %r8 already set up
 */
.macro ABI_POISON_BODY
    pushq   %rbx
    pushq   %rbp
    pushq   %r12
    pushq   %r13
    pushq   %r14
    pushq   %r15
    pushq   %r10            /* 7 pushes (56 bytes) + 8-byte return addr = 64 bytes -> 16B aligned! */

    /* Derive 6 distinct 64-bit poison sentinels */
    movq    %r10, %rbx
    xorq    $0x11111111, %rbx
    movq    %r10, %rbp
    xorq    $0x22222222, %rbp
    movq    %r10, %r12
    xorq    $0x33333333, %r12
    movq    %r10, %r13
    xorq    $0x44444444, %r13
    movq    %r10, %r14
    xorq    $0x55555555, %r14
    movq    %r10, %r15
    xorq    $0x66666666, %r15

    cld
    call    *%rax

    /* Check DF == 0 (bit 10 of RFLAGS = 0x400) */
    pushfq
    popq    %rdx
    testq   $0x400, %rdx
    jnz     .Labi_poison_trap

    /* Verify all 6 callee-saved GPRs are bit-identical */
    movq    (%rsp), %rcx    /* original poison */
    movq    %rcx, %rdx
    xorq    $0x11111111, %rdx
    cmpq    %rdx, %rbx
    jne     .Labi_poison_trap

    movq    %rcx, %rdx
    xorq    $0x22222222, %rdx
    cmpq    %rdx, %rbp
    jne     .Labi_poison_trap

    movq    %rcx, %rdx
    xorq    $0x33333333, %rdx
    cmpq    %rdx, %r12
    jne     .Labi_poison_trap

    movq    %rcx, %rdx
    xorq    $0x44444444, %rdx
    cmpq    %rdx, %r13
    jne     .Labi_poison_trap

    movq    %rcx, %rdx
    xorq    $0x55555555, %rdx
    cmpq    %rdx, %r14
    jne     .Labi_poison_trap

    movq    %rcx, %rdx
    xorq    $0x66666666, %rdx
    cmpq    %rdx, %r15
    jne     .Labi_poison_trap

    addq    $8, %rsp
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbp
    popq    %rbx
    ret
.endm

/* int64_t abi_poison_call1(void* fn, uint64_t a0, uint64_t poison) */
.globl abi_poison_call1
.type abi_poison_call1, @function
abi_poison_call1:
    movq    %rdi, %rax
    movq    %rsi, %rdi
    movq    %rdx, %r10
    ABI_POISON_BODY

/* int64_t abi_poison_call3(void* fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t poison) */
.globl abi_poison_call3
.type abi_poison_call3, @function
abi_poison_call3:
    movq    %rdi, %rax
    movq    %rsi, %rdi
    movq    %rdx, %rsi
    movq    %rcx, %rdx
    movq    %r8,  %r10
    ABI_POISON_BODY

/* int64_t abi_poison_call4(void* fn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t poison) */
.globl abi_poison_call4
.type abi_poison_call4, @function
abi_poison_call4:
    movq    %rdi, %rax
    movq    %rsi, %rdi
    movq    %rdx, %rsi
    movq    %rcx, %rdx
    movq    %r8,  %rcx
    movq    %r9,  %r10
    ABI_POISON_BODY

/* int64_t abi_poison_call5(void* fn, uint64_t a0, uint64_t a1, uint64_t a2,
 *                          uint64_t a3, uint64_t a4, uint64_t poison)
 * SysV args: rdi=fn, rsi=a0, rdx=a1, rcx=a2, r8=a3, r9=a4, 8(%rsp)=poison
 */
.globl abi_poison_call5
.type abi_poison_call5, @function
abi_poison_call5:
    movq    8(%rsp), %r10
    movq    %rdi, %rax
    movq    %rsi, %rdi
    movq    %rdx, %rsi
    movq    %rcx, %rdx
    movq    %r8,  %rcx
    movq    %r9,  %r8
    ABI_POISON_BODY

.Labi_poison_trap:
    ud2

.section .note.GNU-stack,"",@progbits

#elif defined(__aarch64__)

#if defined(__APPLE__)
#define SYM(name) _##name
#else
#define SYM(name) name
#endif

.text
.p2align 4

/* Shared AArch64 body:
 *   x9  = target fn pointer
 *   x10 = poison seed
 *   x0..x4 = target arguments
 */
.macro A64_POISON_BODY
    sub     sp, sp, #176
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    stp     d8,  d9,  [sp, #96]
    stp     d10, d11, [sp, #112]
    stp     d12, d13, [sp, #128]
    stp     d14, d15, [sp, #144]
    str     x10,      [sp, #160]

    /* Poison x19..x28 and d8..d15 with distinct derived 64-bit canaries */
    add     x19, x10, #1
    add     x20, x10, #2
    add     x21, x10, #3
    add     x22, x10, #4
    add     x23, x10, #5
    add     x24, x10, #6
    add     x25, x10, #7
    add     x26, x10, #8
    add     x27, x10, #9
    add     x28, x10, #10

    fmov    d8,  x19
    fmov    d9,  x20
    fmov    d10, x21
    fmov    d11, x22
    fmov    d12, x23
    fmov    d13, x24
    fmov    d14, x25
    fmov    d15, x26

    blr     x9

    /* Verify all 10 callee-saved GPRs and 8 SIMD registers */
    ldr     x10, [sp, #160]
    add     x11, x10, #1
    cmp     x19, x11
    b.ne    L_a64_poison_trap
    add     x11, x10, #2
    cmp     x20, x11
    b.ne    L_a64_poison_trap
    add     x11, x10, #3
    cmp     x21, x11
    b.ne    L_a64_poison_trap
    add     x11, x10, #4
    cmp     x22, x11
    b.ne    L_a64_poison_trap
    add     x11, x10, #5
    cmp     x23, x11
    b.ne    L_a64_poison_trap
    add     x11, x10, #6
    cmp     x24, x11
    b.ne    L_a64_poison_trap
    add     x11, x10, #7
    cmp     x25, x11
    b.ne    L_a64_poison_trap
    add     x11, x10, #8
    cmp     x26, x11
    b.ne    L_a64_poison_trap
    add     x11, x10, #9
    cmp     x27, x11
    b.ne    L_a64_poison_trap
    add     x11, x10, #10
    cmp     x28, x11
    b.ne    L_a64_poison_trap

    fmov    x12, d8
    cmp     x12, x19
    b.ne    L_a64_poison_trap
    fmov    x12, d9
    cmp     x12, x20
    b.ne    L_a64_poison_trap
    fmov    x12, d10
    cmp     x12, x21
    b.ne    L_a64_poison_trap
    fmov    x12, d11
    cmp     x12, x22
    b.ne    L_a64_poison_trap
    fmov    x12, d12
    cmp     x12, x23
    b.ne    L_a64_poison_trap
    fmov    x12, d13
    cmp     x12, x24
    b.ne    L_a64_poison_trap
    fmov    x12, d14
    cmp     x12, x25
    b.ne    L_a64_poison_trap
    fmov    x12, d15
    cmp     x12, x26
    b.ne    L_a64_poison_trap

    ldp     d14, d15, [sp, #144]
    ldp     d12, d13, [sp, #128]
    ldp     d10, d11, [sp, #112]
    ldp     d8,  d9,  [sp, #96]
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #176
    ret
.endm

.globl SYM(abi_poison_call1)
SYM(abi_poison_call1):
    mov     x9, x0
    mov     x0, x1
    mov     x10, x2
    A64_POISON_BODY

.globl SYM(abi_poison_call3)
SYM(abi_poison_call3):
    mov     x9, x0
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x10, x4
    A64_POISON_BODY

.globl SYM(abi_poison_call4)
SYM(abi_poison_call4):
    mov     x9, x0
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x10, x5
    A64_POISON_BODY

.globl SYM(abi_poison_call5)
SYM(abi_poison_call5):
    mov     x9, x0
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4, x5
    mov     x10, x6
    A64_POISON_BODY

L_a64_poison_trap:
    brk     #0x51a0

#endif
