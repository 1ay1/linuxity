#!/bin/bash
# exec_stub.sh LINUXITY STUB ROOT: programs started the way an Android app has
# to start them, by a program of ours that maps them (guest/linuxity-exec.c),
# with the libraries as the image has them and as linuxity rewrote them. The
# stub zeroed .bss and not the rest of its page, where glibc's loader makes
# its first objects: SIGSEGV before main, for programs of Ubuntu's that were
# not started through a rewritten loader.
set -u
L=$(readlink -f "$1"); S=$(readlink -f "$2"); R=$3
[ -x "$S" ] || { echo "SKIP: no exec stub built"; exit 77; }
d=$(mktemp -d "${TMPDIR:-/tmp}/lx-stub.XXXXXX")
trap 'rm -rf "$d"' EXIT
rc=0
for how in "" LINUXITY_NO_DSO_PATCH=1 LINUXITY_TEST_ALL_TRAP=1 "LINUXITY_NO_DSO_PATCH=1 LINUXITY_TEST_HOST_REFUSES=1"; do
    out=$(env LINUXITY_EXEC_STUB="$S" $how timeout 60 "$L" --quiet --root "$R" /bin/sh -c 'ls / >/dev/null && echo a | cat && (exit 7); echo $?' 2>&1)
    [ "$out" = "a
7" ] || { echo "exec_stub${how:+ ($how)}: $(echo "$out" | head -n 5)"; rc=1; }
done
# whatever the image's loader is laid out like: past the end of .bss its page
# is zeros, not what the file had there (its symbols and section headers)
# (no libc: its .bss would be larger than what is left of the page)
cat > "$d/t.c" <<'EOF'
extern char _end[];
int full[3] = {1, 2, 3};
int empty[5];
static long sys3(long n, long a, long b, long c) {
#if defined(__x86_64__)
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
#else
    register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
#endif
}
#if defined(__x86_64__)
enum { WRITE = 1, EXIT = 231 };
#else
enum { WRITE = 64, EXIT = 94 };
#endif
void _start(void) {
    int bad = empty[1];
    for (volatile char* p = _end; (unsigned long)p & 4095; ++p) bad += *p != 0;
    if (bad) sys3(WRITE, 1, (long)"not zero\n", 9);
    else sys3(WRITE, 1, (long)"zero\n", 5);
    sys3(EXIT, full[0] - 1, 0, 0);
    for (;;) {}
}
EOF
mkdir -p "$d/root/bin" "$d/root/proc" "$d/root/tmp"
if cc -static -nostdlib -ffreestanding -fno-stack-protector -O1 -g -o "$d/root/bin/t" "$d/t.c" 2>/dev/null; then
    out=$(LINUXITY_EXEC_STUB="$S" timeout 60 "$L" --quiet --root "$d/root" /bin/t 2>&1)
    [ "$out" = "zero" ] || { echo "exec_stub: past .bss the page is $out"; rc=1; }
fi
[ $rc = 0 ] && echo "ok"
exit $rc
