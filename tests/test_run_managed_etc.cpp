// The calls systemd-tmpfiles makes on the files linuxity manages in /etc.
//
// Every pacman transaction that ships a tmpfiles.d snippet runs
// `systemd-tmpfiles --create`, and on Arch it failed every time ("error:
// command failed to execute correctly"), for two reasons:
//
// 1. `C /etc/hosts` copies the factory file only if the name is free:
//    openat(etc, "hosts", O_CREAT|O_EXCL) and EEXIST means "already there".
//    /etc/hosts is a VIRTUAL file (the hostname appended to the image's), and
//    the virtual branch answered EACCES for any write -- but the kernel checks
//    O_EXCL against an existing name before permission.
//
// 2. `L /etc/mtab` verifies the link: openat(etc, "mtab", O_PATH|O_NOFOLLOW)
//    then fstat must say S_IFLNK. The image's link points into the virtual
//    /proc, and fstat re-resolved the fd's path FOLLOWING it, so the guest
//    was told the link was the synthesized mount table -- "Symlink we just
//    created is not a symlink, refusing."
#include "guest_harness.hpp"

#include <cstdio>

static const char* kSrc =
    "#define _GNU_SOURCE\n"
    "#include <errno.h>\n"
    "#include <fcntl.h>\n"
    "#include <sys/stat.h>\n"
    "#include <sys/vfs.h>\n"
    "#include <unistd.h>\n"
    "int main(void){\n"
    "  int d = open(\"/etc\", O_DIRECTORY | O_PATH | O_CLOEXEC);\n"
    "  if (d < 0) return 9;\n"
    "  struct stat st;\n"
    "  int fd = openat(d, \"mtab\", O_NOFOLLOW | O_PATH | O_CLOEXEC);\n"
    "  if (fd < 0) return 10;\n"
    "  if (fstat(fd, &st) != 0 || !S_ISLNK(st.st_mode)) return 11;\n"
    "  if (fstatat(fd, \"\", &st, AT_EMPTY_PATH) != 0 || !S_ISLNK(st.st_mode)) return 12;\n"
    "  close(fd);\n"
    // following the link still lands on the mount table
    "  char b[64];\n"
    "  fd = open(\"/etc/mtab\", O_RDONLY | O_CLOEXEC);\n"
    "  if (fd < 0 || read(fd, b, sizeof b) <= 0) return 13;\n"
    "  close(fd);\n"
    "  if (openat(d, \"hosts\", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644) >= 0) return 14;\n"
    "  if (errno != EEXIST) return errno == EACCES ? 15 : 16;\n"
    // the managed file is on the image's filesystem, not a disk of its own (df)
    "  struct statfs root, sf;\n"
    "  if (statfs(\"/\", &root) || statfs(\"/etc/hosts\", &sf)) return 17;\n"
    "  if (sf.f_type != root.f_type || sf.f_blocks != root.f_blocks) return 17;\n"
    "  fd = open(\"/etc/hosts\", O_RDONLY);\n"
    "  if (fd < 0 || fstatfs(fd, &sf) || sf.f_type != root.f_type || sf.f_blocks != root.f_blocks) return 18;\n"
    "  return 77;\n"
    "}\n";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_managed_etc: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const std::string root = "/tmp/lx_managed_etc_root";
    const auto tree = lxtest::make_tree("managed_etc", true,
                                        "mkdir -p " + root + "/etc && ln -s ../proc/self/mounts " + root + "/etc/mtab");
    if (!lxtest::compile_guest("run_managed_etc", tree, kSrc)) return 0;
    // what guest_files.hpp serves when network.manage-hosts is on
    auto r = lxtest::run_guest(tree, {.files = {{"/etc/hosts", "127.0.0.1\tlocalhost\n"}}});
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_managed_etc: skipped (ptrace unavailable)"); return 0; }
    switch (*r) {
        case 77:
            std::puts("run_managed_etc: an O_PATH fd on /etc/mtab is the link, and "
                      "O_EXCL over the managed /etc/hosts is EEXIST, exit=77");
            return 0;
        case 11: case 12:
            std::printf("run_managed_etc: FAIL fstat of an O_PATH|O_NOFOLLOW fd on a link into "
                        "/proc reported the target, not the link (code %d) -- "
                        "systemd-tmpfiles refuses `L /etc/mtab`.\n", *r);
            return 1;
        case 15:
            std::puts("run_managed_etc: FAIL O_CREAT|O_EXCL over a virtual file is EACCES, "
                      "not EEXIST -- systemd-tmpfiles fails `C /etc/hosts`.");
            return 1;
        default:
            std::printf("run_managed_etc: FAIL guest exit=%d\n", *r);
            return 1;
    }
#endif
}
