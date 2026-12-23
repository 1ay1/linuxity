// System V IPC between the guest's users.
//
// On a host with SysV IPC the objects are the host's, and all of them belong
// to the one host user linuxity runs as. So nobody in the guest was ever
// refused: any user could read, change and remove root's queues, and *_STAT
// showed the host user as everybody's owner.
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc =
    "#define _GNU_SOURCE\n"
    "#include <errno.h>\n"
    "#include <grp.h>\n"
    "#include <stdio.h>\n"
    "#include <string.h>\n"
    "#include <sys/ipc.h>\n"
    "#include <sys/msg.h>\n"
    "#include <sys/sem.h>\n"
    "#include <sys/shm.h>\n"
    "#include <sys/wait.h>\n"
    "#include <unistd.h>\n"
    "#define FAILS(call, want, code) do { errno = 0; if ((long)(call) != -1 || errno != (want)) return code; } while (0)\n"
    "struct m { long t; char b[8]; };\n"
    "static struct m msg = { 1, \"hi\" }, got;\n"
    "static int q, s, h, open_q; static key_t key;\n"
    "static int proc_has(const char* f, int id, unsigned mode, int uid) {\n"
    "  FILE* p = fopen(f, \"r\"); char l[512]; int ok = 0;\n"
    "  if (!p) return 1;\n"
    "  while (fgets(l, sizeof l, p)) {\n"
    "    long long v[12] = {0}; int k, i; unsigned m;\n"
    "    int n = sscanf(l, \"%d %d %o %lld %lld %lld %lld %lld\", &k, &i, &m, v, v+1, v+2, v+3, v+4);\n"
    "    if (n >= 8 && i == id) ok = (m & 0777) == mode && v[strstr(f, \"sem\") ? 1 : 4] == uid;\n"
    "  }\n"
    "  fclose(p); return ok;\n"
    "}\n"
    "static int stranger(void) {\n"
    "  struct msqid_ds md; struct semid_ds sd; struct shmid_ds hd; struct sembuf up = {0, 1, IPC_NOWAIT}, zero = {0, 0, IPC_NOWAIT};\n"
    "  if (setgroups(0, 0) || setgid(1000) || setuid(1000)) return 20;\n"
    "  FAILS(msgsnd(q, &msg, 2, 0), EACCES, 21);\n"
    "  FAILS(msgrcv(q, &got, 8, 0, IPC_NOWAIT), EACCES, 22);\n"
    "  FAILS(msgctl(q, IPC_STAT, &md), EACCES, 23);\n"
    "  FAILS(msgctl(q, IPC_RMID, 0), EPERM, 24);\n"
    "  FAILS(msgget(key, 0600), EACCES, 25);\n"
    "  if (msgget(key, 0) != q) return 26;\n"
    "  FAILS(msgget(key, IPC_CREAT | IPC_EXCL | 0600), EEXIST, 27);\n"
    // 0604: others may read
    "  FAILS(semop(s, &up, 1), EACCES, 31);\n"
    "  if (semop(s, &zero, 1) != -1 || errno != EAGAIN) return 32;\n"
    "  if (semctl(s, 0, GETVAL) != 3) return 33;\n"
    "  FAILS(semctl(s, 0, SETVAL, 1), EACCES, 34);\n"
    "  if (semctl(s, 0, IPC_STAT, &sd) || sd.sem_perm.uid != 0 || (sd.sem_perm.mode & 0777) != 0604 || sd.sem_nsems != 2) return 35;\n"
    "  FAILS(semctl(s, 0, IPC_RMID), EPERM, 36);\n"
    "  FAILS(semget(0x5eed0002, 3, 0), EINVAL, 37);\n"
    "  FAILS(shmat(h, 0, 0), EACCES, 41);\n"
    "  void* p = shmat(h, 0, SHM_RDONLY);\n"
    "  if (p == (void*)-1 || strcmp(p, \"root's\")) return 42;\n"
    "  if (shmctl(h, IPC_STAT, &hd) || hd.shm_nattch != 3 || hd.shm_cpid != getppid() || hd.shm_lpid != getpid()) return 43;\n"
    "  if (shmdt(p)) return 44;\n"
    "  hd.shm_perm.mode = 0666;\n"
    "  FAILS(shmctl(h, IPC_SET, &hd), EPERM, 45);\n"
    "  FAILS(shmctl(h, IPC_RMID, 0), EPERM, 46);\n"
    // and its own things are its own
    "  int mine = msgget(IPC_PRIVATE, 0200);\n"
    "  if (mine < 0 || msgsnd(mine, &msg, 2, 0)) return 47;\n"
    "  FAILS(msgrcv(mine, &got, 8, 0, 0), EACCES, 48);\n"
    "  if (!proc_has(\"/proc/sysvipc/msg\", mine, 0200, 1000)) return 49;\n"
    "  if (msgctl(mine, IPC_RMID, 0)) return 50;\n"
    // handed over by root
    "  if (msgsnd(open_q, &msg, 2, 0) || msgrcv(open_q, &got, 8, 0, 0) != 2 || msgctl(open_q, IPC_STAT, &md)) return 51;\n"
    "  if (md.msg_perm.uid != 1000 || md.msg_perm.cuid != 0 || md.msg_lspid != getpid() || md.msg_lrpid != getpid()) return 52;\n"
    "  return msgctl(open_q, IPC_RMID, 0) ? 53 : 0;\n"
    "}\n"
    "int main(void) {\n"
    "  struct msqid_ds md; struct shmid_ds hd; struct semid_ds sd; int w;\n"
    "  key = 0x5eed0001;\n"
    "  if ((w = msgget(key, 0)) >= 0) msgctl(w, IPC_RMID, 0);\n"
    "  if ((w = semget(0x5eed0002, 0, 0)) >= 0) semctl(w, 0, IPC_RMID);\n"
    "  q = msgget(key, IPC_CREAT | IPC_EXCL | 0600);\n"
    "  s = semget(0x5eed0002, 2, IPC_CREAT | 0604);\n"
    "  h = shmget(IPC_PRIVATE, 4096, 0604);\n"
    "  open_q = msgget(IPC_PRIVATE, 0600);\n"
    "  if (q < 0 || s < 0 || h < 0 || open_q < 0) return 1;\n"
    "  if (semctl(s, 0, SETVAL, 3) || semctl(s, 0, GETPID) != getpid()) return 2;\n"
    "  char* p = shmat(h, 0, 0);\n"
    "  if (p == (void*)-1) return 3;\n"
    "  strcpy(p, \"root's\");\n"
    "  if (msgctl(open_q, IPC_STAT, &md)) return 4;\n"
    "  if (md.msg_perm.uid != 0 || (md.msg_perm.mode & 0777) != 0600 || md.msg_qbytes == 0) return 5;\n"
    "  md.msg_perm.uid = 1000;\n"
    "  if (msgctl(open_q, IPC_SET, &md)) return 6;\n"
    "  FAILS(msgctl(open_q, IPC_SET, (void*)-1), EFAULT, 7);\n"
    "  if (!proc_has(\"/proc/sysvipc/sem\", s, 0604, 0)) return 8;\n"
    "  pid_t c = fork();\n"
    "  if (c == 0) _exit(stranger());\n"
    "  if (waitpid(c, &w, 0) != c || !WIFEXITED(w)) return 9;\n"
    "  if (WEXITSTATUS(w)) return WEXITSTATUS(w);\n"
    "  if (shmctl(h, IPC_RMID, 0) || shmctl(h, IPC_STAT, &hd) || !(hd.shm_perm.mode & SHM_DEST) || hd.shm_nattch != 1) return 10;\n"
    "  if (shmdt(p)) return 11;\n"
    "  FAILS(shmctl(h, IPC_STAT, &hd), EINVAL, 12);\n"
    "  if (msgctl(q, IPC_RMID, 0) || semctl(s, 0, IPC_RMID)) return 13;\n"
    "  FAILS(semctl(s, 0, IPC_STAT, &sd), EINVAL, 14);\n"
    "  return 77;\n"
    "}\n";

int main(int argc, char** argv) {
    // --source: the guest program alone, to hold it against a real kernel
    if (argc > 1 && std::string_view{argv[1]} == "--source") { std::fputs(kSrc, stdout); return 0; }
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_sysv_perms: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const auto tree = lxtest::make_tree("sysv_perms", true, "true");
    if (!lxtest::compile_guest("run_sysv_perms", tree, kSrc)) return 0;
    const auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_sysv_perms: skipped (ptrace unavailable)"); return 0; }
    if (*r == 77) {
        std::puts("run_sysv_perms: queues, semaphores and segments belong to the guest user who made them, exit=77");
        return 0;
    }
    std::printf("run_sysv_perms: FAIL guest exit=%d (see the return codes in kSrc)\n", *r);
    return 1;
#endif
}
