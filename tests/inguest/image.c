/* image.c: files of the image, looked at (so that what they are is known),
   then changed every way there is, and looked at again by the process that did
   it and by one that had looked as well. Run as root in a throwaway upper. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static int bad;
#define OK(c) do { if (!(c)) { if (bad++ < 20) printf("line %d, file %s (errno %d)\n", __LINE__, f, errno); } } while (0)

static int to[2], from[2];
/* the other process: what is at `f`? 0 nothing, else 1 + its size, mode and owner */
static struct ans { int err; struct stat st; int xattr; int fd_ok; } other;
static void look(const char* f, struct ans* a) {
    memset(a, 0, sizeof *a);
    a->err = lstat(f, &a->st) ? errno : 0;
    a->xattr = (int)llistxattr(f, 0, 0);
    int d = open(f, O_RDONLY | O_NOFOLLOW);
    struct stat s;
    a->fd_ok = d >= 0 && fstat(d, &s) == 0 && s.st_ino == a->st.st_ino && s.st_size == a->st.st_size;
    if (d >= 0) close(d);
}
static void ask(const char* f) {
    char b[256] = {0};
    strncpy(b, f, sizeof b - 1);
    if (write(to[1], b, sizeof b) != sizeof b || read(from[0], &other, sizeof other) != sizeof other) exit(3);
}
/* both see: there (size, mode), or not there */
#define BOTH_GONE() do { struct ans a; look(f, &a); OK(a.err == ENOENT); ask(f); OK(other.err == ENOENT); } while (0)
#define BOTH(cond) do { struct ans a, *w = &a; look(f, w); OK(!w->err && w->fd_ok && (cond)); ask(f); w = &other; OK(!w->err && w->fd_ok && (cond)); } while (0)

static int files(const char* dir, char out[][256], int max) {
    DIR* d = opendir(dir);
    int n = 0;
    for (struct dirent* e; d && n < max && (e = readdir(d));) {
        char p[256];
        struct stat s;
        if (snprintf(p, sizeof p, "%s/%s", dir, e->d_name) < 256 && !lstat(p, &s) && S_ISREG(s.st_mode) && s.st_size > 0 && s.st_nlink == 1) strcpy(out[n++], p);
    }
    if (d) closedir(d);
    return n;
}

int main(int argc, char** argv) {
    static char list[64][256];
    const char* f = "-";
    if (pipe(to) || pipe(from)) return 2;
    const pid_t kid = fork();
    if (!kid) {
        char b[256];
        while (read(to[0], b, sizeof b) == sizeof b) { struct ans a; look(b, &a); if (write(from[1], &a, sizeof a) != sizeof a) _exit(1); if (!b[0]) _exit(0); }
        _exit(1);
    }
    for (int i = 1; i < argc; i++) {
        const int n = files(argv[i], list, 16);
        if (n < 8) { printf("%s: too few files\n", argv[i]); bad++; continue; }
        char dir[256], q[300];
        strcpy(dir, argv[i]);
        for (int k = 0; k < n; k++) {
            f = list[k];
            struct stat was;
            OK(lstat(f, &was) == 0);
            BOTH(w->st.st_size == was.st_size && w->st.st_ino == was.st_ino);
            snprintf(q, sizeof q, "%s.not", f);
            { const char* keep = f; f = q; BOTH_GONE(); f = keep; }
            switch (k % 8) {
                case 0: OK(unlink(f) == 0); BOTH_GONE(); { int d = open(f, O_CREAT | O_EXCL | O_WRONLY, 0600); OK(d >= 0 && write(d, "ab", 2) == 2); close(d); } BOTH(w->st.st_size == 2 && (w->st.st_mode & 07777) == 0600); break;
                case 1: OK(truncate(f, 1) == 0); BOTH(w->st.st_size == 1); break;
                case 2: OK(chmod(f, 0640) == 0); BOTH((w->st.st_mode & 07777) == 0640 && w->st.st_size == was.st_size); OK(chown(f, 12, 34) == 0); BOTH(w->st.st_uid == 12 && w->st.st_gid == 34); break;
                case 3: OK(rename(f, q) == 0); BOTH_GONE(); { const char* keep = f; f = q; BOTH(w->st.st_size == was.st_size); OK(rename(q, keep) == 0); BOTH_GONE(); f = keep; } BOTH(w->st.st_size == was.st_size); break;
                case 4: { int d = open(f, O_WRONLY | O_APPEND); OK(d >= 0 && write(d, "tail", 4) == 4); BOTH(w->st.st_size == was.st_size + 4); close(d); } break;
                case 5: { OK(symlink("/etc/passwd", q) == 0); OK(rename(q, f) == 0); struct ans a; look(f, &a); OK(S_ISLNK(a.st.st_mode)); ask(f); OK(S_ISLNK(other.st.st_mode)); struct stat s, p; OK(!stat(f, &s) && !stat("/etc/passwd", &p) && s.st_ino == p.st_ino); OK(unlink(f) == 0); BOTH_GONE(); } break;
                case 6: { struct timespec t[2] = {{1000, 0}, {2000, 0}}; OK(utimensat(AT_FDCWD, f, t, 0) == 0); BOTH(w->st.st_mtime == 2000); OK(link(f, q) == 0); BOTH(w->st.st_size == was.st_size); OK(unlink(q) == 0); BOTH(w->st.st_size == was.st_size); } break;
                case 7: if (setxattr(f, "user.img", "1", 1, 0) == 0) { BOTH(w->xattr >= 9); OK(removexattr(f, "user.img") == 0); } BOTH(w->st.st_size == was.st_size); OK(unlink(f) == 0); OK(mkdir(f, 0700) == 0); { struct ans a; look(f, &a); OK(S_ISDIR(a.st.st_mode)); ask(f); OK(S_ISDIR(other.st.st_mode)); } OK(rmdir(f) == 0); BOTH_GONE(); break;
            }
            /* a name beside it, made and removed */
            { const char* keep = f; f = q; int d = open(q, O_CREAT | O_WRONLY, 0644); OK(d >= 0); close(d); BOTH(w->st.st_size == 0); OK(unlink(q) == 0); BOTH_GONE(); f = keep; }
        }
        /* its directory goes and another comes in its place */
        f = list[n - 1];
        snprintf(q, sizeof q, "%s.was", dir);
        struct stat s;
        if (rename(dir, q) == 0) {
            for (int k = 0; k < n; k++) { f = list[k]; BOTH_GONE(); }
            OK(mkdir(dir, 0755) == 0);
            for (int k = 0; k < n; k++) { f = list[k]; BOTH_GONE(); }
            OK(rmdir(dir) == 0 && rename(q, dir) == 0);
            f = list[1];
            OK(lstat(f, &s) == 0 && s.st_size == 1);
            BOTH(w->st.st_size == 1);
        } else OK(errno == EXDEV);
    }
    /* a program that wants no one to read the clock is answered as ever */
#ifdef PR_SET_TSC
    f = "/etc/passwd";
    const pid_t t = fork();
    if (!t) { struct stat s; if (prctl(PR_SET_TSC, PR_TSC_SIGSEGV)) _exit(0); for (int i = 0; i < 20; i++) if (stat(f, &s) || !S_ISREG(s.st_mode) || stat("/etc/nothing-here", &s) == 0) _exit(1); _exit(0); }
    int st; OK(waitpid(t, &st, 0) == t && st == 0);
#endif
    char z[256] = {0};
    if (write(to[1], z, sizeof z) != sizeof z) bad++;
    waitpid(kid, 0, 0);
    printf(bad ? "image: %d BAD\n" : "image: all good\n", bad);
    return bad != 0;
}
