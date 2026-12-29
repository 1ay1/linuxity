// In-guest handler entry, aarch64. Position independent.
    .section .lx_header, "ax"
    .globl lx_ig_header
    .balign 8
lx_ig_header:
    .quad 0x4c5846505441424c
    .word 16                                // LX_IG_VERSION
    .word lx_ig_common - lx_ig_header
    .word lx_ig_guard_start - lx_ig_header
    .word lx_ig_guard_end - lx_ig_header
    .word lx_ig_fault_ret - lx_ig_header
    .word lx_ig_boot - lx_ig_header
    .word lx_ig_boot_end - lx_ig_header
    .word lx_ig_boot_probe - lx_ig_header
    .word lx_ig_wait_start - lx_ig_header
    .word lx_ig_wait_done - lx_ig_header
    .word lx_ig_wait_bail - lx_ig_header
    .word lx_ig_fork_start - lx_ig_header
    .hword lx_ig_fork_done - lx_ig_fork_start
    .hword lx_ig_fork_parent - lx_ig_fork_start
    .hword lx_ig_fork_end - lx_ig_fork_start
    .hword 0
// where a rewritten library's stub calls, whatever else moves
    .org 0x40
    b lx_ig_common                          // LX_IG_ENTRY_OFF
    b lx_ig_common_loader                   // LX_IG_ENTRY_LOADER_OFF

    .text
    .balign 4
    .globl lx_ig_base
lx_ig_base:
    adr x0, lx_ig_header
    ret

// long lx_ig_gate(long nr, long a0, long a1, long a2, long a3, const uint64_t key[2])
    .globl lx_ig_gate
    .type lx_ig_gate, %function
lx_ig_gate:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    ldp x4, x5, [x5]
    svc #0
    ret

// long lx_ig_wait(long who, long status, long options, long rusage,
//                 const uint64_t key[2], const uint32_t* no_wait)
// (see the x86-64 file)
    .globl lx_ig_wait
lx_ig_wait:
    mov x9, x5
    ldp x4, x5, [x4]
lx_ig_wait_start:
    ldar w9, [x9]
    cbnz w9, lx_ig_wait_bail
    mov x8, #260
    svc #0
lx_ig_wait_done:
    ret
lx_ig_wait_bail:
    mov x0, #0x8000000000000000
    ret

// long lx_ig_on_stack(long (*fn)(void*), void* arg, void* top)
    .globl lx_ig_on_stack
lx_ig_on_stack:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    mov sp, x2
    mov x3, x0
    mov x0, x1
    blr x3
    mov sp, x29
    ldp x29, x30, [sp], #16
    ret

// Called by `blr x16` from a stub that saved x16 and x30; x8 = nr. Keeps
// every register a syscall keeps. Returns x0 = result and x16 = 1, or
// x16 = 0 (x0 untouched) to make the stub run the real syscall.
// lx_ig_common_loader: the same, for a site in the dynamic loader.
    .globl lx_ig_common
    .type lx_ig_common, %function
lx_ig_common_loader:
    mov x16, #1                             // LX_IG_SITE_LOADER
    b 2f
lx_ig_common:
    mov x16, #0
2:
    sub sp, sp, #176
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x17, x18, [sp, #128]
    mrs x9, nzcv
    stp x9, x30, [sp, #144]
    mov x0, sp
    mov x1, x8
    mov x2, x16
    // the calls that can make a process in this memory (see the x86-64 file)
    cmp w8, #220                            // clone
    b.eq 3f
    cmp w8, #435                            // clone3
    b.eq 3f
    bl lx_ig_handle
lx_ig_handled:
    mov x16, #0
    mov x9, #0x8000000000000000
    cmp x0, x9
    b.eq 1f
    str x0, [sp, #0]
    mov x16, #1
1:  ldp x9, x30, [sp, #144]
    msr nzcv, x9
    ldp x17, x18, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #176
    ret
3:  sub sp, sp, #96
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    str x29, [sp, #80]
    mov x2, sp
    bl lx_ig_fork
    add sp, sp, #96
    b lx_ig_handled

// void lx_ig_vfork(struct lx_fork* v) (see the x86-64 file)
    .globl lx_ig_vfork
lx_ig_vfork:
    mov x19, x0
lx_ig_fork_start:
    ldr x9, [x19, #344]                     // .crit
1:  ldxr x10, [x9]
    orr x10, x10, #2                        // LX_IG_LENT
    stxr w11, x10, [x9]
    cbnz w11, 1b
    tbz x10, #0, 2f                         // LX_IG_HELD
    mov x0, #0x8000000000000000
    b lx_ig_fork_done
2:  ldp x8, x0, [x19, #304]                 // .nr .a0 .a1 .key
    ldr x1, [x19, #320]
    mov x2, #0
    mov x3, #0
    ldp x4, x5, [x19, #328]
    ldr x9, [x19, #288]                     // .low
    mov sp, x9
    svc #0
lx_ig_fork_done:
    cbnz x0, lx_ig_fork_parent
    // the child (x0 stays 0 up to lx_ig_fork_parent)
    ldp x10, x9, [x19, #288]                // .low .child
    mov sp, x9
    cmp x9, x10
    b.eq 4f
    mov x10, x19                            // a stack of its own: the frame goes there
    mov x11, #192
3:  ldp x12, x13, [x10], #16
    stp x12, x13, [x9], #16
    subs x11, x11, #16
    b.ne 3b
4:  ldp x20, x21, [x19, #200]               // .callee
    ldp x22, x23, [x19, #216]
    ldp x24, x25, [x19, #232]
    ldp x26, x27, [x19, #248]
    ldp x28, x29, [x19, #264]
    ldr x19, [x19, #192]
    str xzr, [sp, #0]
    mov x16, #1
    ldp x9, x30, [sp, #144]
    msr nzcv, x9
    ldp x17, x18, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #176
    ret
lx_ig_fork_parent:
    ldr x9, [x19, #344]
5:  ldxr x10, [x9]
    and x10, x10, #0xfffffffffffffffd
    stxr w11, x10, [x9]
    cbnz w11, 5b
lx_ig_fork_end:
    mov x1, x0
    ldr x9, [x19, #288]
    mov sp, x9
    mov x10, x19
    mov x11, #192
6:  ldp x12, x13, [x10], #16
    stp x12, x13, [x9], #16
    subs x11, x11, #16
    b.ne 6b
    mov x0, x19
    ldp x20, x21, [x19, #200]
    ldp x22, x23, [x19, #216]
    ldp x24, x25, [x19, #232]
    ldp x26, x27, [x19, #248]
    ldp x28, x29, [x19, #264]
    ldr x19, [x19, #192]
    bl lx_ig_vforked
    b lx_ig_handled

// long lx_ig_thread(void* args, unsigned long size, const uint64_t key[2])
// (see the x86-64 file)
    .globl lx_ig_thread
lx_ig_thread:
    ldp x4, x5, [x2]
    mov x2, #0
    mov x3, #0
    mov x8, #435
    svc #0
    cbz x0, 1f
    ret
1:  ldp x19, x20, [sp, #0]                  // .callee, and one to make it even
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldr x29, [sp, #80]
    add sp, sp, #96
    mov x16, #1
    ldp x9, x30, [sp, #144]
    msr nzcv, x9
    ldp x17, x18, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #176
    ret

// Guest memory is touched only in here (see the x86-64 file).
lx_ig_guard_start:
    .globl lx_ig_copy
lx_ig_copy:
    // eight bytes at a time, then the rest
3:  cmp x2, #8
    b.lo 4f
    ldr x3, [x1], #8
    str x3, [x0], #8
    sub x2, x2, #8
    b 3b
4:  cbz x2, 2f
1:  ldrb w3, [x1], #1
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne 1b
2:  mov x0, #0
    ret
    .globl lx_ig_strcpy
lx_ig_strcpy:
    // (as the x86-64 one)
    mov x3, #0
    mov x9, #0x0101010101010101
3:  add x5, x3, #8
    cmp x5, x2
    b.hi 1f
    add x6, x1, x3
    and x6, x6, #4095
    cmp x6, #4088
    b.hi 4f
    ldr x6, [x1, x3]
    sub x7, x6, x9
    bic x7, x7, x6
    tst x7, #0x8080808080808080
    b.ne 1f
    str x6, [x0, x3]
    mov x3, x5
    b 3b
4:  ldrb w4, [x1, x3]
    strb w4, [x0, x3]
    cbz w4, 2f
    add x3, x3, #1
    b 3b
1:  cmp x3, x2
    b.hs 2f
    ldrb w4, [x1, x3]
    strb w4, [x0, x3]
    cbz w4, 2f
    add x3, x3, #1
    b 1b
2:  mov x0, x3
    ret
// long lx_ig_ticks(void): 2048 a second (see the x86-64 file)
    .globl lx_ig_ticks
lx_ig_ticks:
    mrs x1, cntfrq_el0
    mrs x0, cntvct_el0
    lsr x1, x1, #11
    cbz x1, lx_ig_fault_ret
    udiv x0, x0, x1
    ret
lx_ig_guard_end:
lx_ig_fault_ret:
    mov x0, #-14
    ret

// -- start-up code for a rewritten library -----------------------------------
// Copied into every library linuxity rewrites (runtime/linux/dso_patch.hpp),
// so it stands alone: nothing in it refers outside itself. A stub calls it
// with x16 = the library's state word:
//   0 new, 1 the region is there, 2 never, 3 a thread is at it right now.
// Keeps every register but x16 (and x30, which the stub saved). The numbers
// are inguest_abi.h's (inguest_table.hpp asserts each one).
    .balign 16
    .globl lx_ig_boot
lx_ig_boot:
    b 1f
    .balign 8
    .quad 0                                 // the region's address, filled in per copy
1:  sub sp, sp, #128
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x8, x9, [sp, #48]
    stp x10, x11, [sp, #64]
    stp x12, x13, [sp, #80]
    mrs x9, nzcv
    str x9, [sp, #96]
    mov x10, x16
    // 0 -> 3, or leave
1:  ldaxr w9, [x10]
    cbnz w9, 2f
    mov w9, #3
    stxr w12, w9, [x10]
    cbnz w12, 1b
    b 3f
2:  clrex
    b 9f
3:  ldr x11, lx_ig_boot + 8
    // the process's own part; EEXIST when another library of it has been here.
    // (Too small for a huge page, which the first write would have the kernel
    // clear whole.)
    mov x0, x11
    mov x1, #0xa0000                        // LX_IG_PRIV_SIZE
    mov x2, #3
    mov x3, #0x22                           // PRIVATE | ANONYMOUS | FIXED_NOREPLACE
    movk x3, #0x10, lsl #16
    mov x4, #-1
    mov x5, #0
    mov x8, #222                            // mmap
    svc #0
    cmp x0, x11
    b.eq 5f
    cmn x0, #17
    b.eq 4f
    cmn x0, #4095
    b.hs 8f
    // somewhere else (a kernel that doesn't know the flag): not ours to use
    mov x1, #0xa0000
    mov x8, #215                            // munmap
    svc #0
    b 8f
4:  // something is there. Ours, and whole? If it can't be read at all the
    // supervisor answers the fault by making this load a zero.
    add x9, x11, #0x10, lsl #12
    add x9, x9, #0x28                       // proc.ready
lx_ig_boot_probe:
    ldar x9, [x9]
    ldr x12, 10f
    cmp x9, x12
    b.ne 8f
    b 7f
5:  // ours. What goes in the process page was left with us at the exec
    // (struct lx_ig_mail, which the state word starts) ...
    ldr x9, [x10, #16]
    cmp x9, x11
    b.ne 12f
    add x0, x11, #0x10, lsl #12             // LX_IG_PROC_OFF
    add x1, x10, #32
    mov x2, #704                            // LX_IG_MAIL_PROC
13: ldp x3, x4, [x1], #16
    stp x3, x4, [x0], #16
    subs x2, x2, #16
    b.ne 13b
    ldr w5, [x10, #24]
14: cbz w5, 15f
    ldr w9, [x1]
    add x0, x11, #0x20, lsl #12             // LX_IG_FDMAP_OFF
    add x0, x0, x9, lsl #8
    mov x12, x0
    mov x2, #256
16: ldp x3, x4, [x1], #16
    stp x3, x4, [x0], #16
    subs x2, x2, #16
    b.ne 16b
    mov w9, #2
    str w9, [x12]
    sub w5, w5, #1
    b 14b
12: // ... or have the supervisor fill it in
    mov w0, #-1
    mov w1, #0x0001                         // LX_IG_ATTACH_CMD
    movk w1, #0x6c78, lsl #16
    mov x2, x11
    mov x8, #29                             // ioctl
    svc #0
    cbnz x0, 6f
15: // the table file, opened with the key
    add x13, x11, #0x10, lsl #12            // LX_IG_PROC_OFF
    mov x0, #-100
    add x1, x13, #0x40                      // proc.boot_table
    mov x2, #2                              // O_RDWR | O_CLOEXEC
    movk x2, #0x8, lsl #16
    mov x3, #0
    ldp x4, x5, [x13, #0x30]                // proc.boot_key
    mov x8, #56                             // openat
    svc #0
    tbnz x0, #63, 6f
    mov x12, x0
    // the table
    add x0, x11, #0x200, lsl #12            // LX_IG_TABLE_OFF
    mov x9, x0
    mov x1, #0x400000                       // LX_IG_TABLE_SIZE
    mov x2, #1
    mov x3, #0x1                            // SHARED | FIXED_NOREPLACE
    movk x3, #0x10, lsl #16
    mov x4, x12
    mov x5, #0
    mov x8, #222
    svc #0
    cmp x0, x9
    b.ne 11f
    // the counters
    add x0, x11, #0x600, lsl #12            // LX_IG_STATS_OFF
    mov x9, x0
    mov x1, #0x200000                       // LX_IG_STATS_SIZE
    mov x2, #3
    mov x4, x12
    mov x5, #0x400000
    svc #0
    cmp x0, x9
    b.ne 11f
    // the blob's code
    mov x0, x11
    mov x1, #0x10000                        // LX_IG_CODE_MAX
    mov x2, #5
    mov x3, #0x12                           // PRIVATE | FIXED
    mov x4, x12
    mov x5, #0x600000                       // LX_IG_BLOB_FILE_OFF
    svc #0
    cmp x0, x11
    b.ne 11f
    mov x0, x12
    ldp x4, x5, [x13, #0x30]
    mov x8, #57                             // close
    svc #0
    add x9, x13, #0x28
    ldr x12, 10f
    stlr x12, [x9]
7:  mov w9, #1
    stlr w9, [x10]
    b 9f
11: mov x0, x12
    ldp x4, x5, [x13, #0x30]
    mov x8, #57
    svc #0
6:  mov x0, x11
    mov x1, #0xa0000
    mov x8, #215
    svc #0
8:  mov w9, #2
    stlr w9, [x10]
9:  ldr x9, [sp, #96]
    msr nzcv, x9
    ldp x12, x13, [sp, #80]
    ldp x10, x11, [sp, #64]
    ldp x8, x9, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #128
    ret
    .balign 8
10: .quad 0x59444145524c584c                // LX_IG_READY
lx_ig_boot_end:

    .section .note.GNU-stack, "", %progbits
