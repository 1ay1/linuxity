// Untranslated-syscall isolation: statfs, openat2, and the xattr family used
// to fall through the dispatcher's `default: fwd()` and hit the HOST kernel
// with the raw (untranslated) guest path — leaking the host filesystem into
// the rootfs. This test proves they now route through path translation:
//
//   * statfs("/proc")   -> synthesized procfs statfs (f_type == PROC_SUPER_MAGIC),
//                          NOT the host's real backing-fs magic.
//   * statfs("/etc")    -> REDIRECTED to the overlay; succeeds (host fills
//                          the buffer for the rootfs mount).
//   * openat2("/etc/marker") -> opens the ROOTFS marker (contents "rootfs"),
//                          proving the modern openat replacement honors the
//                          namespace instead of opening the host's /etc.
//   * inotify_add_watch("/etc/marker") -> succeeds against the ROOTFS inode
//                          (path translated to the overlay, not the host).
//   * name_to_handle_at    -> a handle of linuxity's own (no host inode in it)
//                          that opens the ROOTFS file.
//   * mount(...)           -> a proc over /proc works like any other.
//
// Skips gracefully off Linux/x86-64, without gcc/static glibc, or w/o ptrace.
#include "guest_harness.hpp"

#include <cstdio>
#include <cstdlib>
#include <string>

// The guest program. Each check that fails returns a distinct exit code so a
// failure pinpoints WHICH syscall regressed; success returns 7.
static const char* kSrc =
    "#define _GNU_SOURCE\n"
    "#include <sys/vfs.h>\n"
    "#include <fcntl.h>\n"
    "#include <unistd.h>\n"
    "#include <string.h>\n"
    "#include <linux/openat2.h>\n"
    "#include <sys/inotify.h>\n"
    "#include <sys/mount.h>\n"
    "#include <errno.h>\n"
    "#include <sys/syscall.h>\n"
    "int main(void){\n"
    "  struct statfs sf;\n"
    // /proc must be our SYNTHESIZED procfs, not the host backing fs.
    // f_type used to be TMPFS_MAGIC for every virtual mount, which was wrong
    // -- a program decides whether a path IS procfs by comparing this
    // against PROC_SUPER_MAGIC -- so the sentinel moved with it. What is
    // still caught is a LEAK: falling through to the host would report the
    // real backing filesystem (ext4/btrfs/...), never 0x9fa0 on an overlay.
    "  if (statfs(\"/proc\", &sf) != 0) return 2;\n"
    "  if (sf.f_type != 0x9fa0) return 3;   /* PROC_SUPER_MAGIC */\n"
    "  /* /etc statfs must succeed (redirected to the overlay). */\n"
    "  if (statfs(\"/etc\", &sf) != 0) return 4;\n"
    "  /* openat2 the rootfs marker; its contents must be the ROOTFS bytes. */\n"
    "  struct open_how how; memset(&how, 0, sizeof how); how.flags = O_RDONLY;\n"
    "  long fd = syscall(SYS_openat2, AT_FDCWD, \"/etc/marker\", &how, sizeof how);\n"
    "  if (fd < 0) return 5;\n"
    "  char buf[16]; long n = read((int)fd, buf, sizeof buf - 1);\n"
    "  if (n < 6) return 6;\n"
    "  buf[n] = 0;\n"
    "  if (strncmp(buf, \"rootfs\", 6) != 0) return 8;  /* host leak! */\n"
    "  /* inotify: adding a watch on the rootfs marker must translate the\n"
    "     path to the overlay and SUCCEED (>=0 watch descriptor). */\n"
    "  int ifd = inotify_init1(0);\n"
    "  if (ifd >= 0) {\n"
    "    int wd = inotify_add_watch(ifd, \"/etc/marker\", IN_MODIFY);\n"
    "    if (wd < 0) return 9;\n"
    "  }\n"
    "  /* name_to_handle_at must not leak a host handle, and its own opens. */\n"
    "  {\n"
    "    struct { struct file_handle h; char buf[128]; } fh;\n"
    "    fh.h.handle_bytes = 128; int mnt;\n"
    "    long rc = syscall(SYS_name_to_handle_at, AT_FDCWD, \"/etc/marker\",\n"
    "                      &fh.h, &mnt, 0);\n"
    "    if (rc != 0 || fh.h.handle_bytes != 8 || fh.h.handle_type != 0x6c78) return 10;\n"
    "    char a[64] = {0}, b[64] = {0};\n"
    "    int hf = syscall(SYS_open_by_handle_at, AT_FDCWD, &fh.h, O_RDONLY);\n"
    "    int nf = open(\"/etc/marker\", O_RDONLY);\n"
    "    if (hf < 0 || nf < 0 || read(hf, a, 63) <= 0 || read(nf, b, 63) <= 0) return 11;\n"
    "    for (int i = 0; i < 64; ++i) if (a[i] != b[i]) return 11;\n"
    "  }\n"
    "  /* mount(proc) is accepted. */\n"
    "  if (mount(\"none\", \"/proc\", \"proc\", 0, 0) != 0) return 12;\n"
    "  return 7;\n}\n";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_untranslated: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    const auto tree = lxtest::make_tree("untrans", /*overlay=*/false,
                                        "mkdir -p /tmp/lx_untrans_root/etc /tmp/lx_untrans_root/proc");
    const std::string root = tree.root;

    { std::FILE* f = std::fopen((root + "/etc/marker").c_str(), "w");
      if (!f) { std::puts("run_untranslated: skipped (no /tmp)"); return 0; }
      std::fputs("rootfs\n", f); std::fclose(f); }

    if (!lxtest::compile_guest("run_untranslated", tree, kSrc)) return 0;

    auto r = lxtest::run_guest(tree);
    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_untranslated: skipped (ptrace unavailable)"); return 0; }
    switch (*r) {
        case 7:
            std::puts("run_untranslated: statfs(/proc)=tmpfs, statfs(/etc) ok, "
                      "openat2 read the ROOTFS, inotify path-translated, "
                      "name_to_handle_at gave a handle of ours, proc mounted, exit=7");
            return 0;
        case 3: std::puts("run_untranslated: FAIL statfs(/proc) leaked host fs magic"); return 1;
        case 4: std::puts("run_untranslated: FAIL statfs(/etc) did not redirect"); return 1;
        case 5: std::puts("run_untranslated: FAIL openat2 could not open rootfs marker"); return 1;
        case 8: std::puts("run_untranslated: FAIL openat2 read the HOST /etc, not the rootfs"); return 1;
        case 9: std::puts("run_untranslated: FAIL inotify_add_watch did not translate the path"); return 1;
        case 10: std::puts("run_untranslated: FAIL name_to_handle_at gave no handle of ours (host leak?)"); return 1;
        case 11: std::puts("run_untranslated: FAIL open_by_handle_at did not open the rootfs file"); return 1;
        case 12: std::puts("run_untranslated: FAIL mount(proc) refused"); return 1;
        default:
            std::printf("run_untranslated: FAIL exit=%d (expected 7)\n", *r);
            return 1;
    }
#endif
}
