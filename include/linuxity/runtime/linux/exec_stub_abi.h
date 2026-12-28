/* linuxity/runtime/linux/exec_stub_abi.h -- what linuxity and its exec stub
 * (src/guest/linuxity-exec.c) agree on. C, for the stub's sake.
 *
 * linuxity runs   execve(STUB, { PATH, LX_EXEC_STUB_MARK, argv... }, envp)
 * and the stub does for PATH what the kernel would have done for
 * execve(PATH, { argv... }, envp). Its calls run untranslated until the last,
 * close(fd, entry, LX_EXEC_STUB_DONE), when the image is in place.
 *
 * Or   execve(STUB, { LOADER, LX_EXEC_STUB_BOTH, PATH, argv... }, envp)
 * for a program and the loader it names, both mapped, as the kernel does it.
 * Otherwise a dynamic program is run as `LOADER PATH argv...`, and glibc's
 * loader before 2.36 loses the auxiliary vector then on arm64 (its bug 23293:
 * it moves the stack down over its own arguments and goes on reading the
 * vector where it was). getauxval() knew nothing, and GLib aborts at that. */
#ifndef LINUXITY_EXEC_STUB_ABI_H
#define LINUXITY_EXEC_STUB_ABI_H

#define LX_EXEC_STUB_MARK "\001linuxity-exec"
#define LX_EXEC_STUB_BOTH "\001linuxity-exec-both"
#define LX_EXEC_STUB_NEXT 0x4c58454eul /* "LXEN": the first of the two is mapped */
#define LX_EXEC_STUB_DONE 0x4c584558ul /* "LXEX" */

#endif
