/* src/guest/linuxity-exec.c -- runs a program the kernel may not.
 *
 * An Android app that targets API 29 or later may not execve() a file in its
 * own data directory, where a distro's programs live: SELinux takes away
 * execute_no_trans and leaves execute, so the file can still be mapped and
 * run, as dlopen does. This is the one program the kernel is asked to run
 * instead. It ships in the APK, whose libraries may be executed, and does
 * what the kernel's ELF loader does: map the file, describe it in the
 * auxiliary vector, jump.
 *
 * linuxity only ever hands it a dynamic loader or a static program, so there
 * is no PT_INTERP to follow. Freestanding, no relocations; exec_stub_abi.h
 * has the arguments. */
#include <elf.h>
#include <stddef.h>
#include <stdint.h>

#include "linuxity/runtime/linux/exec_stub_abi.h"

#if defined(__x86_64__)
enum { NR_read = 0, NR_write = 1, NR_close = 3, NR_mmap = 9, NR_mprotect = 10, NR_munmap = 11,
       NR_pread64 = 17, NR_exit_group = 231, NR_openat = 257 };
static long sys6(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
__asm__(".text\n.globl _start\n_start:\n"
        "  xor %ebp, %ebp\n  mov %rsp, %rdi\n  and $-16, %rsp\n  call lx_exec_main\n  ud2\n");
/* rdx is what a program registers with atexit: none */
static _Noreturn void enter(uintptr_t pc, uintptr_t sp) {
    __asm__ volatile("mov %0, %%rsp\n  xor %%edx, %%edx\n  xor %%ebp, %%ebp\n  jmp *%1\n" : : "r"(sp), "a"(pc));
    __builtin_unreachable();
}
#elif defined(__aarch64__)
enum { NR_read = 63, NR_write = 64, NR_close = 57, NR_mmap = 222, NR_mprotect = 226, NR_munmap = 215,
       NR_pread64 = 67, NR_exit_group = 94, NR_openat = 56 };
static long sys6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
__asm__(".text\n.globl _start\n_start:\n"
        "  mov x29, #0\n  mov x30, #0\n  mov x0, sp\n  b lx_exec_main\n");
static _Noreturn void enter(uintptr_t pc, uintptr_t sp) {
    /* x16: an indirect branch through it may land on a `bti c` */
    register uintptr_t x16 __asm__("x16") = pc;
    __asm__ volatile("mov sp, %0\n  mov x0, #0\n  mov x29, #0\n  mov x30, #0\n  br x16\n" : : "r"(sp), "r"(x16));
    __builtin_unreachable();
}
#else
#error "linuxity-exec: no such architecture"
#endif

enum { kAtFdCwd = -100, kCloexec = 02000000 };
enum { P_R = 1, P_W = 2, P_X = 4 };                            /* PROT_* */
enum { M_PRIVATE = 2, M_FIXED = 0x10, M_ANON = 0x20, M_NOREPLACE = 0x100000 };

static int failed(long r) { return r < 0 && r > -4096; }

static _Noreturn void die(const char* path, const char* why) {
    const char* const parts[] = {"linuxity: ", path, ": ", why, "\n"};
    for (unsigned i = 0; i < sizeof parts / sizeof *parts; ++i) {
        size_t n = 0;
        while (parts[i][n]) ++n;
        sys6(NR_write, 2, (long)parts[i], (long)n, 0, 0, 0);
    }
    for (;;) sys6(NR_exit_group, 127, 0, 0, 0, 0, 0);
}

static int prot_of(uint32_t f) { return (f & PF_R ? P_R : 0) | (f & PF_W ? P_W : 0) | (f & PF_X ? P_X : 0); }

#define DOWN(x) ((uintptr_t)(x) & ~(page - 1))
#define UP(x) DOWN((uintptr_t)(x) + page - 1)

struct image { uintptr_t bias, entry, phdr, phnum; long fd; };

/* Map `path` as the kernel would. */
static struct image load(const char* path, uintptr_t page) {
    const long fd = sys6(NR_openat, kAtFdCwd, (long)path, kCloexec, 0, 0, 0);
    if (failed(fd)) die(path, "cannot open");
    union { Elf64_Ehdr eh; char bytes[4096]; } u;
    const long got = sys6(NR_read, fd, (long)&u, sizeof u, 0, 0, 0);
    if (got < (long)sizeof(Elf64_Ehdr) || u.bytes[0] != 0x7f || u.bytes[1] != 'E' || u.bytes[2] != 'L' ||
        u.bytes[3] != 'F' || u.eh.e_phentsize != sizeof(Elf64_Phdr) || (u.eh.e_type != ET_DYN && u.eh.e_type != ET_EXEC))
        die(path, "not a program");
    const Elf64_Ehdr eh = u.eh;
    Elf64_Phdr* ph = (Elf64_Phdr*)(u.bytes + eh.e_phoff);
    const size_t ph_len = (size_t)eh.e_phnum * sizeof(Elf64_Phdr);
    if (eh.e_phoff + ph_len > (size_t)got) {
        /* headers somewhere else in the file (never at offset 0, which this
           call may not read untrapped) */
        if (ph_len > sizeof u || sys6(NR_pread64, fd, (long)&u, (long)ph_len, (long)eh.e_phoff, 0, 0) != (long)ph_len)
            die(path, "unreadable program headers");
        ph = (Elf64_Phdr*)u.bytes;
    }

    uintptr_t lo = ~(uintptr_t)0, hi = 0, align = page, phdr = 0;
    for (unsigned i = 0; i < eh.e_phnum; ++i) {
        if (ph[i].p_type != PT_LOAD) continue;
        if (DOWN(ph[i].p_vaddr) < lo) lo = DOWN(ph[i].p_vaddr);
        if (UP(ph[i].p_vaddr + ph[i].p_memsz) > hi) hi = UP(ph[i].p_vaddr + ph[i].p_memsz);
        if (ph[i].p_align > align && !(ph[i].p_align & (ph[i].p_align - 1))) align = ph[i].p_align;
        if (((ph[i].p_vaddr - ph[i].p_offset) & (page - 1)) != 0) die(path, "built for smaller pages than this kernel's");
        if (eh.e_phoff >= ph[i].p_offset && eh.e_phoff < ph[i].p_offset + ph[i].p_filesz)
            phdr = eh.e_phoff - ph[i].p_offset + ph[i].p_vaddr;
    }
    if (hi <= lo) die(path, "nothing to load");

    uintptr_t bias = 0;
    if (eh.e_type == ET_DYN) {
        const uintptr_t len = hi - lo, room = len + (align > page ? align : 0);
        const long at = sys6(NR_mmap, 0, (long)room, 0, M_PRIVATE | M_ANON, -1, 0);
        if (failed(at)) die(path, "no room to load it");
        const uintptr_t start = align > page ? (((uintptr_t)at + align - 1) & ~(align - 1)) : (uintptr_t)at;
        if (start != (uintptr_t)at) sys6(NR_munmap, at, (long)(start - (uintptr_t)at), 0, 0, 0, 0);
        if (start + len != (uintptr_t)at + room)
            sys6(NR_munmap, (long)(start + len), (long)((uintptr_t)at + room - start - len), 0, 0, 0, 0);
        bias = start - lo;
    } else {
        const long at = sys6(NR_mmap, (long)lo, (long)(hi - lo), 0, M_PRIVATE | M_ANON | M_FIXED | M_NOREPLACE, -1, 0);
        if (at != (long)lo) die(path, "its address is taken");
    }

    for (unsigned i = 0; i < eh.e_phnum; ++i) {
        if (ph[i].p_type != PT_LOAD || !ph[i].p_memsz) continue;
        const uintptr_t at = bias + ph[i].p_vaddr, file_end = at + ph[i].p_filesz, mem_end = at + ph[i].p_memsz;
        const int prot = prot_of(ph[i].p_flags);
        if (ph[i].p_filesz &&
            failed(sys6(NR_mmap, (long)DOWN(at), (long)(file_end - DOWN(at)), prot, M_PRIVATE | M_FIXED, fd,
                        (long)DOWN(ph[i].p_offset))))
            die(path, "cannot map it");
        const uintptr_t anon = ph[i].p_filesz ? UP(file_end) : DOWN(at);
        if (ph[i].p_filesz && mem_end > file_end && (prot & P_W)) {
            /* to the end of the page, as the kernel does, not of .bss: glibc's
               loader makes its first objects in what is left of it and takes
               it for zeros (it found the file's section headers) */
            char* z = (char*)file_end;
            char* const end = (char*)anon;
            while (z < end) { *z++ = 0; __asm__ volatile("" : : : "memory"); }
        }
        if (UP(mem_end) > anon &&
            failed(sys6(NR_mmap, (long)anon, (long)(UP(mem_end) - anon), prot, M_PRIVATE | M_FIXED | M_ANON, -1, 0)))
            die(path, "no memory");
    }

    return (struct image){bias, bias + eh.e_entry, phdr ? bias + phdr : 0, eh.e_phnum, fd};
}

static int same(const char* a, const char* b) {
    while (*a && *a == *b) ++a, ++b;
    return *a == *b;
}

__attribute__((used)) _Noreturn void lx_exec_main(uintptr_t* sp) {
    const uintptr_t argc = sp[0];
    char** const argv = (char**)(sp + 1);
    if (argc < 2) die("linuxity-exec", "runs programs for linuxity, not by itself");
    const int both = argc >= 3 && same(argv[1], LX_EXEC_STUB_BOTH);

    uintptr_t* p = sp + 1 + argc + 1;
    while (*p) ++p;
    Elf64_auxv_t* aux = (Elf64_auxv_t*)(p + 1);
    uintptr_t page = 4096;
    for (Elf64_auxv_t* a = aux; a->a_type != AT_NULL; ++a)
        if (a->a_type == AT_PAGESZ) page = a->a_un.a_val;

    struct image prog, start;       /* what the vector describes, and what runs first */
    if (both) {
        prog = load(argv[2], page);
        sys6(NR_close, prog.fd, 0, (long)LX_EXEC_STUB_NEXT, 0, 0, 0);
        start = load(argv[0], page);
    } else {
        prog = start = load(argv[0], page);
    }

    if (both) {
        /* three arguments go, and the stack has to stay aligned: the rest moves up a word */
        uintptr_t* end = (uintptr_t*)aux;
        while (end[0] != AT_NULL) end += 2;
        end += 2;
        /* (from the top; what was the vector's last word is written over: it is AT_NULL's) */
        uintptr_t* const from = sp + 4;
        for (uintptr_t* w = end - 1; w > from; --w) { w[0] = w[-1]; __asm__ volatile("" : : : "memory"); }
        aux = (Elf64_auxv_t*)((uintptr_t*)aux + 1);
        sp += 4;
        sp[0] = argc - 3;
    } else {
        /* our two arguments go; two words, so the stack stays aligned */
        sp += 2;
        sp[0] = argc - 2;
    }
    for (Elf64_auxv_t* a = aux; a->a_type != AT_NULL; ++a) {
        switch (a->a_type) {
            case AT_PHDR: a->a_un.a_val = prog.phdr; break;
            case AT_PHENT: a->a_un.a_val = sizeof(Elf64_Phdr); break;
            case AT_PHNUM: a->a_un.a_val = prog.phnum; break;
            case AT_BASE: a->a_un.a_val = both ? start.bias : 0; break;
            case AT_ENTRY: a->a_un.a_val = prog.entry; break;
            /* (AT_EXECFN stays the kernel's: linuxity writes the program's name
             * into the string it points at, which the kernel's own copy of
             * this vector names too) */
            default: break;
        }
    }
    /* (the stack the program starts with goes along: linuxity names it there, AT_EXECFN) */
    sys6(NR_close, start.fd, (long)start.entry, (long)LX_EXEC_STUB_DONE, (long)sp, 0, 0);
    enter(start.entry, (uintptr_t)sp);
}
