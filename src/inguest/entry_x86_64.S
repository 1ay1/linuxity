// In-guest handler entry, x86-64. Position independent; the blob runs at
// whatever address the guest's mmap gave it.
    .section .lx_header, "ax"
    .globl lx_ig_header
lx_ig_header:
    .quad 0x4c5846505441424c
    .long 2
    .long lx_ig_common - lx_ig_header
    .long lx_ig_guard_start - lx_ig_header
    .long lx_ig_guard_end - lx_ig_header
    .long lx_ig_fault_ret - lx_ig_header
    .long lx_ig_boot - lx_ig_header
    .long lx_ig_boot_end - lx_ig_header
    .long lx_ig_boot_probe - lx_ig_header
// LX_IG_ENTRY_OFF: where a rewritten library's stub calls, whatever else moves
    .org 0x40
    jmp lx_ig_common_f

    .text
// void* lx_ig_base(void): where the blob (and so the region) starts
    .globl lx_ig_base
lx_ig_base:
    lea lx_ig_header(%rip), %rax
    ret

// long lx_ig_gate(long nr, long a0, long a1, long a2, long a3, const uint64_t key[2])
// a3 is the 4th syscall argument (r10); the key goes in the 5th and 6th.
    .globl lx_ig_gate
    .type lx_ig_gate, @function
lx_ig_gate:
    push %r12
    mov %r9, %r12
    mov %rdi, %rax
    mov %rsi, %rdi
    mov %rdx, %rsi
    mov %rcx, %rdx
    mov %r8, %r10
    mov 0(%r12), %r8
    mov 8(%r12), %r9
    syscall
    pop %r12
    ret

// long lx_ig_on_stack(long (*fn)(void*), void* arg, void* top)
    .globl lx_ig_on_stack
lx_ig_on_stack:
    push %rbp
    mov %rsp, %rbp
    mov %rdx, %rsp
    mov %rdi, %rax
    mov %rsi, %rdi
    call *%rax
    mov %rbp, %rsp
    pop %rbp
    ret

// Called from a stub with the red zone skipped and eax = nr. Keeps every
// register a syscall keeps. Returns rax = result and rcx = 1, or rcx = 0
// (rax = nr again) to make the stub run the real syscall. lx_ig_common_f
// takes the site's flags in ecx (a syscall clobbers rcx anyway).
    .globl lx_ig_common
    .type lx_ig_common, @function
lx_ig_common:
    mov $0, %ecx
lx_ig_common_f:
    pushfq
    push %rax
    push %rdi
    push %rsi
    push %rdx
    push %r10
    push %r8
    push %r9
    push %rbx
    cld
    mov %rsp, %rbx
    and $-16, %rsp
    lea 8(%rbx), %rdi
    mov 56(%rbx), %esi
    mov %ecx, %edx
    call lx_ig_handle
    mov %rbx, %rsp
    movabs $0x8000000000000000, %rcx
    cmp %rcx, %rax
    je 1f
    mov %rax, 56(%rsp)
    mov $1, %ecx
    jmp 2f
1:  xor %ecx, %ecx
2:  pop %rbx
    pop %r9
    pop %r8
    pop %r10
    pop %rdx
    pop %rsi
    pop %rdi
    pop %rax
    popfq
    ret

// Guest memory is touched only in here. A fault inside makes the supervisor
// resume at lx_ig_fault_ret, which the C side treats as "fall back".
// Neither routine touches the stack before its ret.
lx_ig_guard_start:
// long lx_ig_copy(void* dst, const void* src, unsigned long n): 0
    .globl lx_ig_copy
lx_ig_copy:
    test %rdx, %rdx
    jz 2f
1:  movb (%rsi), %al
    movb %al, (%rdi)
    inc %rsi
    inc %rdi
    dec %rdx
    jnz 1b
2:  xor %eax, %eax
    ret
// long lx_ig_strcpy(char* dst, const char* src, unsigned long max):
// the length without the NUL, or max if there is no NUL in max bytes
    .globl lx_ig_strcpy
lx_ig_strcpy:
    xor %eax, %eax
1:  cmp %rdx, %rax
    jae 2f
    movb (%rsi,%rax), %cl
    movb %cl, (%rdi,%rax)
    test %cl, %cl
    jz 2f
    inc %rax
    jmp 1b
2:  ret
lx_ig_guard_end:
lx_ig_fault_ret:
    mov $-14, %rax
    ret

// -- start-up code for a rewritten library -----------------------------------
// Copied into every library linuxity rewrites (runtime/linux/dso_patch.hpp),
// so it stands alone: nothing in it refers outside itself. A stub calls it
// with the red zone skipped and r11 = the library's state word:
//   0 new, 1 the region is there, 2 never, 3 a thread is at it right now.
// Keeps every register but rcx and r11. The numbers are inguest_abi.h's
// (inguest_table.hpp asserts each one).
    .globl lx_ig_boot
lx_ig_boot:
    pushfq
    push %rax
    push %rdi
    push %rsi
    push %rdx
    push %r10
    push %r8
    push %r9
    push %rbx
    push %r12
    push %r13
    mov %r11, %rbx
    xor %eax, %eax
    mov $3, %ecx
    lock cmpxchg %ecx, (%rbx)
    jne 9f
    movabs $0x7e9000000000, %r12            // LX_IG_FIXED_BASE
    // the region; EEXIST when another library of this process has mapped it
    mov $9, %eax
    mov %r12, %rdi
    mov $0x1d2000, %esi                     // LX_IG_REGION_SIZE
    mov $3, %edx
    mov $0x100022, %r10d                    // PRIVATE | ANONYMOUS | FIXED_NOREPLACE
    mov $-1, %r8
    xor %r9d, %r9d
    syscall
    cmp %r12, %rax
    je 2f
    cmp $-17, %rax
    je 1f
    cmp $-4096, %rax
    ja 8f
    // somewhere else (a kernel that doesn't know the flag): not ours to use
    mov %rax, %rdi
    mov $0x1d2000, %esi
    mov $11, %eax
    syscall
    jmp 8f
1:  // something is there. Ours, and whole? If it can't be read at all the
    // supervisor answers the fault by making this load a zero.
    lea 0x8028(%r12), %r11                  // proc.ready
lx_ig_boot_probe:
    mov (%r11), %r11
    movabs $0x59444145524c584c, %rcx        // LX_IG_READY
    cmp %rcx, %r11
    jne 8f
    movl $1, (%rbx)
    jmp 9f
2:  // ours: have the supervisor fill in the process page
    mov $16, %eax
    mov $0xffffffff, %edi
    mov $0x6c780001, %esi                   // LX_IG_ATTACH_CMD
    mov %r12, %rdx
    syscall
    test %rax, %rax
    jnz 7f
    // the table file, opened with the key
    mov $257, %eax
    mov $-100, %rdi
    lea 0x8040(%r12), %rsi                  // proc.boot_table
    mov $0x80002, %edx                      // O_RDWR | O_CLOEXEC
    xor %r10d, %r10d
    mov 0x8030(%r12), %r8                   // proc.boot_key
    mov 0x8038(%r12), %r9
    syscall
    test %rax, %rax
    js 7f
    mov %rax, %r13
    // the table
    mov $9, %eax
    lea 0x91000(%r12), %rdi                 // LX_IG_TABLE_OFF
    mov $0x140000, %esi                     // LX_IG_TABLE_SIZE
    mov $1, %edx
    mov $0x11, %r10d                        // SHARED | FIXED
    mov %r13, %r8
    xor %r9d, %r9d
    syscall
    lea 0x91000(%r12), %rcx
    cmp %rcx, %rax
    jne 6f
    // the counters
    mov $9, %eax
    lea 0x1d1000(%r12), %rdi                // LX_IG_STATS_OFF
    mov $0x1000, %esi
    mov $3, %edx
    mov $0x11, %r10d
    mov %r13, %r8
    mov $0x140000, %r9d
    syscall
    lea 0x1d1000(%r12), %rcx
    cmp %rcx, %rax
    jne 6f
    // the blob's code
    mov $9, %eax
    mov %r12, %rdi
    mov $0x8000, %esi                       // LX_IG_CODE_MAX
    mov $5, %edx
    mov $0x12, %r10d                        // PRIVATE | FIXED
    mov %r13, %r8
    mov $0x141000, %r9d                     // LX_IG_BLOB_FILE_OFF
    syscall
    cmp %r12, %rax
    jne 6f
    // the guard pages after the process page and below the stacks
    mov $10, %eax
    lea 0xd000(%r12), %rdi
    mov $0x3000, %esi
    xor %edx, %edx
    syscall
    mov $10, %eax
    lea 0x50000(%r12), %rdi
    mov $0x1000, %esi
    xor %edx, %edx
    syscall
    mov $3, %eax
    mov %r13, %rdi
    mov 0x8030(%r12), %r8
    mov 0x8038(%r12), %r9
    syscall
    movabs $0x59444145524c584c, %rcx
    mov %rcx, 0x8028(%r12)
    movl $1, (%rbx)
    jmp 9f
6:  mov $3, %eax
    mov %r13, %rdi
    mov 0x8030(%r12), %r8
    mov 0x8038(%r12), %r9
    syscall
7:  mov $11, %eax
    mov %r12, %rdi
    mov $0x1d2000, %esi
    syscall
8:  movl $2, (%rbx)
9:  pop %r13
    pop %r12
    pop %rbx
    pop %r9
    pop %r8
    pop %r10
    pop %rdx
    pop %rsi
    pop %rdi
    pop %rax
    popfq
    ret
lx_ig_boot_end:

    .section .note.GNU-stack, "", @progbits
