// In-guest handler entry, x86-64. Position independent; the blob runs at
// whatever address the guest's mmap gave it.
    .section .lx_header, "ax"
    .globl lx_ig_header
lx_ig_header:
    .quad 0x4c5846505441424c
    .long 16                                // LX_IG_VERSION
    .long lx_ig_common - lx_ig_header
    .long lx_ig_guard_start - lx_ig_header
    .long lx_ig_guard_end - lx_ig_header
    .long lx_ig_fault_ret - lx_ig_header
    .long lx_ig_boot - lx_ig_header
    .long lx_ig_boot_end - lx_ig_header
    .long lx_ig_boot_probe - lx_ig_header
    .long lx_ig_wait_start - lx_ig_header
    .long lx_ig_wait_done - lx_ig_header
    .long lx_ig_wait_bail - lx_ig_header
    .long lx_ig_fork_start - lx_ig_header
    .short lx_ig_fork_done - lx_ig_fork_start
    .short lx_ig_fork_parent - lx_ig_fork_start
    .short lx_ig_fork_end - lx_ig_fork_start
    .short 0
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

// long lx_ig_wait(long who, long status, long options, long rusage,
//                 const uint64_t key[2], const uint32_t* no_wait)
// (LX_IG_FALLBACK when no_wait says so, up to the very syscall: see
// lx_ig_header.wait_start.)
    .globl lx_ig_wait
lx_ig_wait:
    mov %r9, %rax
    mov %rcx, %r10
    mov 8(%r8), %r9
    mov 0(%r8), %r8
lx_ig_wait_start:
    cmpl $0, (%rax)
    jne lx_ig_wait_bail
    mov $61, %eax
    syscall
lx_ig_wait_done:
    ret
lx_ig_wait_bail:
    movabs $0x8000000000000000, %rax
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
    // the calls that can make a process in this memory: the child must not
    // come back through C frames the parent needs (struct lx_fork)
    cmp $56, %esi                           // clone
    je 3f
    cmp $58, %esi                           // vfork
    je 3f
    cmp $435, %esi                          // clone3
    je 3f
    call lx_ig_handle
lx_ig_handled:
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
3:  sub $8, %rsp
    push %r15
    push %r14
    push %r13
    push %r12
    push %rbp
    mov %rsp, %rdx
    call lx_ig_fork
    jmp lx_ig_handled

// void lx_ig_vfork(struct lx_fork* v): make the process v describes. Does not
// return: child and parent each go back to the caller's stub from here, the
// child without a write to what the parent needs, the parent after putting
// back what the child wrote over. Where a signal finds a thread in here says
// which of the two it is (lx_ig_header.fork_start).
    .globl lx_ig_vfork
lx_ig_vfork:
    mov %rdi, %rbx
lx_ig_fork_start:
    mov 344(%rbx), %rcx                     // .crit
    orq $2, (%rcx)                          // LX_IG_LENT
    testb $1, (%rcx)                        // LX_IG_HELD: every signal is blocked,
    jz 1f                                   // which the child would inherit
    movabs $0x8000000000000000, %rax
    jmp lx_ig_fork_done
1:  mov 304(%rbx), %rax                     // .nr .a0 .a1 .key
    mov 312(%rbx), %rdi
    mov 320(%rbx), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov 328(%rbx), %r8
    mov 336(%rbx), %r9
    mov 288(%rbx), %rsp                     // .low
    syscall
lx_ig_fork_done:
    test %rax, %rax
    jnz lx_ig_fork_parent
    // the child (rax stays 0 up to lx_ig_fork_parent)
    mov 296(%rbx), %rsp                     // .child
    cmp 288(%rbx), %rsp
    je 2f
    mov %rbx, %rsi                          // a stack of its own: the frame goes there
    mov %rsp, %rdi
    mov $10, %ecx
    cld
    rep movsq
2:  mov 192(%rbx), %rbp                     // .callee
    mov 200(%rbx), %r12
    mov 208(%rbx), %r13
    mov 216(%rbx), %r14
    mov 224(%rbx), %r15
    movq $0, 56(%rsp)
    mov $1, %ecx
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
lx_ig_fork_parent:
    mov 344(%rbx), %rcx
    andq $-3, (%rcx)
lx_ig_fork_end:
    mov 288(%rbx), %rsp
    mov %rbx, %rsi
    mov %rsp, %rdi
    mov $10, %ecx
    cld
    rep movsq
    mov 192(%rbx), %rbp
    mov 200(%rbx), %r12
    mov 208(%rbx), %r13
    mov 216(%rbx), %r14
    mov 224(%rbx), %r15
    mov %rbx, %rdi
    mov %rax, %rsi
    mov %rsp, %rbx
    and $-16, %rsp
    call lx_ig_vforked
    jmp lx_ig_handled

// long lx_ig_thread(struct kclone_args* a, unsigned long size, const uint64_t key[2]):
// clone3. The thread it makes finds on its stack what do_thread (handler.c)
// put there, and goes back to the stub with that.
    .globl lx_ig_thread
lx_ig_thread:
    mov (%rdx), %r8
    mov 8(%rdx), %r9
    xor %edx, %edx
    xor %r10d, %r10d
    mov $435, %eax
    syscall
    test %rax, %rax
    jz 1f
    ret
1:  pop %rbp                                // .callee, and one to make it even
    pop %r12
    pop %r13
    pop %r14
    pop %r15
    pop %rcx
    mov $1, %ecx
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

// Guest memory is touched only in here. A fault inside makes the supervisor
// resume at lx_ig_fault_ret, which the C side treats as "fall back".
// Neither routine touches the stack before its ret.
lx_ig_guard_start:
// long lx_ig_copy(void* dst, const void* src, unsigned long n): 0
// (one instruction for the lot: a stat result or a buffer of directory
// entries a byte at a time was most of what such a call cost here)
    .globl lx_ig_copy
lx_ig_copy:
    mov %rdx, %rcx
    rep movsb
    xor %eax, %eax
    ret
// long lx_ig_strcpy(char* dst, const char* src, unsigned long max):
// the length without the NUL, or max if there is no NUL in max bytes.
// Eight at a time while they are on one page (the next may not be there) and
// have no NUL among them, then one by one.
    .globl lx_ig_strcpy
lx_ig_strcpy:
    xor %eax, %eax
    movabs $0x0101010101010101, %r9
    movabs $0x8080808080808080, %r10
3:  lea 8(%rax), %r11
    cmp %rdx, %r11
    ja 1f
    lea (%rsi,%rax), %rcx
    and $4095, %ecx
    cmp $4088, %ecx
    ja 4f
    mov (%rsi,%rax), %rcx
    mov %rcx, %r8
    sub %r9, %r8
    not %rcx
    and %rcx, %r8
    not %rcx
    test %r10, %r8
    jnz 1f
    mov %rcx, (%rdi,%rax)
    mov %r11, %rax
    jmp 3b
4:  movb (%rsi,%rax), %cl
    movb %cl, (%rdi,%rax)
    test %cl, %cl
    jz 2f
    inc %rax
    jmp 3b
1:  cmp %rdx, %rax
    jae 2f
    movb (%rsi,%rax), %cl
    movb %cl, (%rdi,%rax)
    test %cl, %cl
    jz 2f
    inc %rax
    jmp 1b
2:  ret
// long lx_ig_ticks(void): a clock of some 2000 to 4000 a second (the program
// may have asked for a signal when it is read: in here for that)
    .globl lx_ig_ticks
lx_ig_ticks:
    rdtsc
    shl $32, %rdx
    or %rdx, %rax
    shr $20, %rax
    ret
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
    // the process's own part; EEXIST when another library of it has been here.
    // (Too small for a huge page, which the first write would have the kernel
    // clear whole.)
    mov $9, %eax
    mov %r12, %rdi
    mov $0xa0000, %esi                      // LX_IG_PRIV_SIZE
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
    mov $0xa0000, %esi
    mov $11, %eax
    syscall
    jmp 8f
1:  // something is there. Ours, and whole? If it can't be read at all the
    // supervisor answers the fault by making this load a zero.
    lea 0x10028(%r12), %r11                  // proc.ready
lx_ig_boot_probe:
    mov (%r11), %r11
    movabs $0x59444145524c584c, %rcx        // LX_IG_READY
    cmp %rcx, %r11
    jne 8f
    movl $1, (%rbx)
    jmp 9f
2:  // ours. What goes in the process page was left with us at the exec
    // (struct lx_ig_mail, which the state word starts) ...
    cmp %r12, 16(%rbx)
    jne 4f
    lea 0x10000(%r12), %rdi                 // LX_IG_PROC_OFF
    lea 32(%rbx), %rsi
    mov $704, %ecx                          // LX_IG_MAIL_PROC
    cld
    rep movsb
    mov 24(%rbx), %edx
3:  test %edx, %edx
    jz 5f
    mov (%rsi), %eax
    shl $8, %rax
    lea 0x20000(%r12,%rax), %rdi            // LX_IG_FDMAP_OFF
    mov %rdi, %r10
    mov $256, %ecx
    rep movsb
    movl $2, (%r10)
    dec %edx
    jmp 3b
4:  // ... or have the supervisor fill it in
    mov $16, %eax
    mov $0xffffffff, %edi
    mov $0x6c780001, %esi                   // LX_IG_ATTACH_CMD
    mov %r12, %rdx
    syscall
    test %rax, %rax
    jnz 7f
5:  // the table file, opened with the key
    mov $257, %eax
    mov $-100, %rdi
    lea 0x10040(%r12), %rsi                  // proc.boot_table
    mov $0x80002, %edx                      // O_RDWR | O_CLOEXEC
    xor %r10d, %r10d
    mov 0x10030(%r12), %r8                   // proc.boot_key
    mov 0x10038(%r12), %r9
    syscall
    test %rax, %rax
    js 7f
    mov %rax, %r13
    // the table
    mov $9, %eax
    lea 0x200000(%r12), %rdi                // LX_IG_TABLE_OFF
    mov $0x400000, %esi                     // LX_IG_TABLE_SIZE
    mov $1, %edx
    mov $0x100001, %r10d                    // SHARED | FIXED_NOREPLACE
    mov %r13, %r8
    xor %r9d, %r9d
    syscall
    lea 0x200000(%r12), %rcx
    cmp %rcx, %rax
    jne 6f
    // the counters
    mov $9, %eax
    lea 0x600000(%r12), %rdi                // LX_IG_STATS_OFF
    mov $0x200000, %esi                     // LX_IG_STATS_SIZE
    mov $3, %edx
    mov $0x100001, %r10d
    mov %r13, %r8
    mov $0x400000, %r9d
    syscall
    lea 0x600000(%r12), %rcx
    cmp %rcx, %rax
    jne 6f
    // the blob's code
    mov $9, %eax
    mov %r12, %rdi
    mov $0x10000, %esi                      // LX_IG_CODE_MAX
    mov $5, %edx
    mov $0x12, %r10d                        // PRIVATE | FIXED
    mov %r13, %r8
    mov $0x600000, %r9d                     // LX_IG_BLOB_FILE_OFF
    syscall
    cmp %r12, %rax
    jne 6f
    mov $3, %eax
    mov %r13, %rdi
    mov 0x10030(%r12), %r8
    mov 0x10038(%r12), %r9
    syscall
    movabs $0x59444145524c584c, %rcx
    mov %rcx, 0x10028(%r12)
    movl $1, (%rbx)
    jmp 9f
6:  mov $3, %eax
    mov %r13, %rdi
    mov 0x10030(%r12), %r8
    mov 0x10038(%r12), %r9
    syscall
7:  mov $11, %eax
    mov %r12, %rdi
    mov $0xa0000, %esi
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
