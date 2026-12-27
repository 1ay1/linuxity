/* linuxity/runtime/linux/exec_stub_abi.h -- what linuxity and its exec stub
 * (src/guest/linuxity-exec.c) agree on. C, for the stub's sake.
 *
 * linuxity runs   execve(STUB, { PATH, LX_EXEC_STUB_MARK, argv... }, envp)
 * and the stub does for PATH what the kernel would have done for
 * execve(PATH, { argv... }, envp). Its calls run untranslated until the last,
 * close(fd, entry, LX_EXEC_STUB_DONE), when the image is in place. */
#ifndef LINUXITY_EXEC_STUB_ABI_H
#define LINUXITY_EXEC_STUB_ABI_H

#define LX_EXEC_STUB_MARK "\001linuxity-exec"
#define LX_EXEC_STUB_DONE 0x4c584558ul /* "LXEX" */

#endif
