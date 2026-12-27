/* noexec ALLOWED... -- CMD: run CMD where only files under ALLOWED may be
 * execve()d. Mapping code from anywhere stays allowed, which is what SELinux
 * gives an Android app of target API 29+ over its own data. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char** argv) {
    struct landlock_ruleset_attr a = {.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE};
    const int rs = (int)syscall(SYS_landlock_create_ruleset, &a, sizeof a, 0);
    if (rs < 0) { perror("landlock"); return 77; }
    int i = 1;
    for (; i < argc && strcmp(argv[i], "--"); ++i) {
        struct landlock_path_beneath_attr p = {.allowed_access = LANDLOCK_ACCESS_FS_EXECUTE,
                                               .parent_fd = open(argv[i], O_PATH | O_CLOEXEC)};
        if (p.parent_fd < 0 || syscall(SYS_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &p, 0)) {
            perror(argv[i]);
            return 77;
        }
    }
    if (i + 1 >= argc) return 2;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || syscall(SYS_landlock_restrict_self, rs, 0)) { perror("restrict"); return 77; }
    execv(argv[i + 1], argv + i + 1);
    perror(argv[i + 1]);
    return 126;
}
