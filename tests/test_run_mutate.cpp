// Namespace MUTATION: a package manager writes its whole world into the
// rootfs — mkdir, create+write, chmod, rename, symlink, chown (vacuous root
// no-op), unlink. Every path is a GUEST path that must be translated to the
// overlay UPPER host layer (never the host's own /usr, /etc), and the pristine
// lower rootfs must stay untouched. This test drives one static guest through
// the whole sequence and asserts each step succeeded end to end; it also
// checks, from the host side, that the writes landed in the upper layer and
// NOT in the read-only lower. Skips gracefully off Linux/x86-64, without gcc,
// or without ptrace.
#include "guest_harness.hpp"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <sys/stat.h>

// The guest exercises the mutating-path family with libc wrappers and returns
// 42 iff every step succeeds. /base exists only in the read-only LOWER rootfs;
// creating children of it forces the overlay to mirror it into upper.
static const char* kSrc =
    "#include <stdio.h>\n"
    "#include <string.h>\n"
    "#include <errno.h>\n"
    "#include <unistd.h>\n"
    "#include <fcntl.h>\n"
    "#include <sys/stat.h>\n"
    "int main(void){\n"
    "  if (mkdir(\"/base/pkg\", 0755) != 0) return 1;\n"
    "  if (mkdir(\"/base/pkg/bin\", 0755) != 0) return 2;\n"
    "  int fd = open(\"/base/pkg/bin/greet\", O_WRONLY|O_CREAT|O_TRUNC, 0644);\n"
    "  if (fd < 0) return 3;\n"
    "  if (write(fd, \"hello\\n\", 6) != 6) return 4;\n"
    "  close(fd);\n"
    "  if (chmod(\"/base/pkg/bin/greet\", 0755) != 0) return 5;\n"
    "  if (chown(\"/base/pkg/bin/greet\", 0, 0) != 0) return 6;\n"
    "  if (rename(\"/base/pkg/bin/greet\", \"/base/pkg/bin/hello\") != 0) return 7;\n"
    "  if (symlink(\"/base/pkg/bin/hello\", \"/base/pkg/link\") != 0) return 8;\n"
    "  char buf[128]; ssize_t n = readlink(\"/base/pkg/link\", buf, sizeof buf-1);\n"
    "  if (n <= 0) return 9; buf[n] = 0;\n"
    "  if (strcmp(buf, \"/base/pkg/bin/hello\") != 0) return 10;\n"
    "  char rd[16]; int rf = open(\"/base/pkg/bin/hello\", O_RDONLY);\n"
    "  if (rf < 0) return 11;\n"
    "  if (read(rf, rd, 6) != 6 || memcmp(rd, \"hello\\n\", 6) != 0) return 12;\n"
    "  close(rf);\n"
    "  if (unlink(\"/base/pkg/link\") != 0) return 13;\n"
    "  if (access(\"/base/pkg/link\", F_OK) == 0) return 14;\n"
    // WHITEOUT: /lower_only exists ONLY in the read-only lower rootfs. unlink
    // must SUCCEED (overlay view), the path must then read back as absent, and
    // the pristine lower file must survive (asserted host-side). Forwarding
    // the unlink to the lower path would destroy the rootfs.
    "  if (access(\"/lower_only\", F_OK) != 0) return 15;\n"
    "  if (unlink(\"/lower_only\") != 0) return 16;\n"
    "  if (access(\"/lower_only\", F_OK) == 0) return 17;\n"
    // Re-create at the whited-out path: it must reappear (whiteout cleared).
    "  int rf2 = open(\"/lower_only\", O_WRONLY|O_CREAT|O_TRUNC, 0644);\n"
    "  if (rf2 < 0) return 18;\n"
    "  close(rf2);\n"
    "  if (access(\"/lower_only\", F_OK) != 0) return 19;\n"
    // fchdir cwd tracking: open a dir fd, fchdir into it, then create a file
    // with a RELATIVE path. It must land INSIDE that dir (guest cwd tracked),
    // not at the root. This is what `mkdir -p`, `tar -C`, and pacman scriptlets
    // rely on.
    "  if (mkdir(\"/base/cwd\", 0755) != 0) return 20;\n"
    "  int dfd = open(\"/base/cwd\", O_RDONLY|O_DIRECTORY);\n"
    "  if (dfd < 0) return 21;\n"
    "  if (fchdir(dfd) != 0) return 22;\n"
    "  int relf = open(\"rel.txt\", O_WRONLY|O_CREAT|O_TRUNC, 0644);\n"
    "  if (relf < 0) return 23;\n"
    "  close(relf); close(dfd);\n"
    "  if (access(\"/base/cwd/rel.txt\", F_OK) != 0) return 24;\n"
    // chmod +x must make the file REALLY executable on the host inode (a
    // scriptlet is chmod 0755'd then execve'd) — verify via access(X_OK).
    "  int xf = open(\"/base/cwd/script\", O_WRONLY|O_CREAT|O_TRUNC, 0644);\n"
    "  if (xf < 0) return 25;\n"
    "  if (write(xf, \"#!/bin/true\\n\", 11) != 11) return 26;\n"
    "  close(xf);\n"
    "  if (chmod(\"/base/cwd/script\", 0755) != 0) return 27;\n"
    "  if (access(\"/base/cwd/script\", X_OK) != 0) return 28;\n"
    // O_CREAT|O_EXCL over a file only the read-only lower has: the guest
    // sees it, so the name is taken, as on Linux (an exclusive create that
    // "succeeded" here truncated it: systemd-tmpfiles wiped /etc/passwd).
    // The libarchive / pacman pattern is unlink first, then O_EXCL: that
    // must create, even though the lower still holds the bytes.
    "  if (access(\"/excl_lower\", F_OK) != 0) return 29;\n"
    "  if (open(\"/excl_lower\", O_WRONLY|O_CREAT|O_EXCL, 0644) >= 0 || errno != EEXIST) return 30;\n"
    "  if (unlink(\"/excl_lower\") != 0) return 30;\n"
    "  int ef = open(\"/excl_lower\", O_WRONLY|O_CREAT|O_EXCL, 0644);\n"
    "  if (ef < 0) return 30;\n"
    "  if (write(ef, \"new\\n\", 4) != 4) return 31;\n"
    "  close(ef);\n"
    "  char eb[8]; int erf = open(\"/excl_lower\", O_RDONLY);\n"
    "  if (erf < 0) return 32;\n"
    "  if (read(erf, eb, 4) != 4 || memcmp(eb, \"new\\n\", 4) != 0) return 33;\n"
    "  close(erf);\n"
    // DUP fd-binding: open a dir, create a file in it, then dup the DIR fd
    // (fcntl F_DUPFD, as coreutils fts does) and unlinkat the file THROUGH the
    // dup. The relative name resolves against the dup's dir only if the dup
    // inherited the source fd's path binding — without it the unlink misses
    // (ENOENT) and a following rmdir sees the dir non-empty (the `rm -rf` bug).
    "  if (mkdir(\"/base/dupdir\", 0755) != 0) return 34;\n"
    "  int df = open(\"/base/dupdir/victim\", O_WRONLY|O_CREAT|O_TRUNC, 0644);\n"
    "  if (df < 0) return 35; close(df);\n"
    "  int dd = open(\"/base/dupdir\", O_RDONLY|O_DIRECTORY);\n"
    "  if (dd < 0) return 36;\n"
    "  int dd2 = fcntl(dd, F_DUPFD, 20);\n"
    "  if (dd2 < 0) return 37;\n"
    "  if (unlinkat(dd2, \"victim\", 0) != 0) return 38;\n"
    "  close(dd); close(dd2);\n"
    "  if (access(\"/base/dupdir/victim\", F_OK) == 0) return 39;\n"
    "  if (rmdir(\"/base/dupdir\") != 0) return 40;\n"
    // UNLINK then O_EXCL -- what libarchive (so pacman) actually does when it
    // overwrites a file: remove the old one, then create exclusively. Both
    // layers have to be right.
    //
    // Lower-only first. unlink records a whiteout, and the O_EXCL that
    // follows must NOT see the pristine lower copy. The whiteout used to be
    // cleared by the create's own path classification, a moment BEFORE
    // O_EXCL asked whether the name was taken -- so it found the lower file
    // and every pacman extract failed with "Can't create <path>".
    "  if (unlink(\"/unlink_excl_lower\") != 0) return 41;\n"
    "  int uf = open(\"/unlink_excl_lower\", O_WRONLY|O_CREAT|O_EXCL, 0644);\n"
    "  if (uf < 0) return 43;\n"
    "  if (write(uf, \"fresh\\n\", 6) != 6) return 44;\n"
    "  close(uf);\n"
    // Now the SAME path again. It lives in the upper this time, so unlink is
    // a real unlink -- but the lower copy is still there and would reappear
    // once the upper one goes, so a whiteout is needed for that case too.
    "  if (unlink(\"/unlink_excl_lower\") != 0) return 45;\n"
    "  if (access(\"/unlink_excl_lower\", F_OK) == 0) return 46;\n"
    "  int uf2 = open(\"/unlink_excl_lower\", O_WRONLY|O_CREAT|O_EXCL, 0644);\n"
    "  if (uf2 < 0) return 47;\n"
    "  if (write(uf2, \"again\\n\", 6) != 6) return 48;\n"
    "  close(uf2);\n"
    // A lower-only SYMLINK replaced by a regular file, as pacman does when a
    // package turns a link into a file: O_EXCL over the link is EEXIST, and
    // after unlink it creates a file at the NAME, leaving the target alone.
    "  if (open(\"/lower_link\", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0644) >= 0 || errno != EEXIST) return 50;\n"
    "  if (unlink(\"/lower_link\") != 0) return 51;\n"
    "  int lf = open(\"/lower_link\", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0644);\n"
    "  if (lf < 0) return 52;\n"
    "  if (write(lf, \"file\\n\", 5) != 5) return 52;\n"
    "  close(lf);\n"
    // Writing under a lower-only directory MIRRORS its ancestors into the
    // upper layer. They must arrive with the mode they have in the LOWER
    // layer, not a hardcoded 0755 masked by whatever umask the host happens
    // to run with -- Android's adb shell is umask 000, a desktop 022, so the
    // same mirror produced different modes per host and pacman reported
    // "directory permissions differ on /etc/, filesystem: 777 package: 755".
    "  int pf = open(\"/priv/sub/f\", O_WRONLY|O_CREAT|O_TRUNC, 0644);\n"
    "  if (pf < 0) return 49;\n"
    "  close(pf);\n"
    // What `mkdir -p` does in a directory only the LOWER layer has: go there,
    // make one, look at it. Over and over from the same call sites, so the
    // in-guest handler answers the later rounds; it was told the parent has no
    // upper copy as the mkdir was making one, and said the new one isn't there.
    "  for (char c = 'a'; c <= 'l'; ++c) {\n"
    "    char d[] = \"/ml/x\"; d[4] = c; struct stat ms;\n"
    "    if (stat(d, &ms) != 0 || chdir(d) != 0) return 54;\n"
    "    if (mkdir(\"new\", 0755) != 0) return 55;\n"
    "    if (stat(\"new\", &ms) != 0) return 56;\n"
    "    int nd = open(\"new\", O_RDONLY|O_DIRECTORY|O_NOFOLLOW);\n"
    "    if (nd < 0) return 57;\n"
    "    if (fchdir(nd) != 0 || mkdir(\"sub\", 0755) != 0) return 58;\n"
    "    close(nd);\n"
    "  }\n"
    "  return 42;\n}\n";

int main() {
#if !defined(__linux__) || !defined(__x86_64__)
    std::puts("run_mutate: skipped (needs Linux/x86-64 host)");
    return 0;
#else
    // /base exists only in the read-only LOWER, so creating children of it
    // forces the overlay to mirror it into upper. lower_only/excl_lower are
    // the whiteout and O_EXCL-over-lower fixtures.
    const auto tree = lxtest::make_tree("mutate", /*overlay=*/true,
        "mkdir -p /tmp/lx_mutate_root/base"
        " && for c in a b c d e f g h i j k l; do mkdir -p /tmp/lx_mutate_root/ml/$c; done"
        " && mkdir -p -m 750 /tmp/lx_mutate_root/priv/sub"
        " && printf lower > /tmp/lx_mutate_root/lower_only"
        " && printf old > /tmp/lx_mutate_root/excl_lower"
        " && printf pristine > /tmp/lx_mutate_root/unlink_excl_lower"
        " && printf target > /tmp/lx_mutate_root/link_target"
        " && ln -s link_target /tmp/lx_mutate_root/lower_link");
    if (!lxtest::compile_guest("run_mutate", tree, kSrc)) return 0;

    const std::string root  = tree.root;
    const std::string upper = tree.upper;
    auto r = lxtest::run_guest(tree);

    // Host-side invariants: the write landed in UPPER, the LOWER stayed clean.
    auto exists = [](const std::string& p) {
        struct ::stat st{}; return ::stat(p.c_str(), &st) == 0;
    };
    bool upper_has  = exists(upper + "/base/pkg/bin/hello");
    bool lower_clean = !exists(root + "/base/pkg");
    // The whited-out lower-only file must STILL exist on the pristine rootfs.
    bool lower_only_survives = exists(root + "/lower_only");
    // fchdir-relative create must have landed inside /base/cwd in the UPPER.
    bool fchdir_rel = exists(upper + "/base/cwd/rel.txt");
    // chmod 0755 must have physically set +x on the host inode.
    auto is_exec = [](const std::string& p) {
        struct ::stat st{};
        return ::stat(p.c_str(), &st) == 0 && (st.st_mode & 0111) != 0;
    };
    bool chmod_exec = is_exec(upper + "/base/cwd/script");
    // O_CREAT|O_EXCL overwrite of a lower-only file must have materialized the
    // NEW contents in the upper (and the pristine lower must be untouched).
    auto read1 = [](const std::string& p) -> std::string {
        std::FILE* f = std::fopen(p.c_str(), "r");
        if (!f) return {};
        char b[64]; std::size_t n = std::fread(b, 1, sizeof b, f);
        std::fclose(f); return std::string(b, n);
    };
    bool excl_upper_new = read1(upper + "/excl_lower") == "new\n";
    bool excl_lower_old = read1(root  + "/excl_lower") == "old";
    // unlink-then-O_EXCL (what pacman does) must leave the SECOND create's
    // contents in the upper, and the pristine lower untouched throughout.
    bool unlink_excl_new   = read1(upper + "/unlink_excl_lower") == "again\n";
    bool unlink_excl_lower = read1(root  + "/unlink_excl_lower") == "pristine";
    const bool link_replaced = read1(upper + "/lower_link") == "file\n" &&
                               read1(root + "/link_target") == "target";
    if (!link_replaced) {
        std::puts("run_mutate: FAIL replacing a lower symlink with a file wrote the wrong place");
        return 1;
    }
    // The mirrored ancestors must carry the LOWER layer's mode, exactly.
    auto mode_of = [](const std::string& p) -> unsigned {
        struct ::stat st{};
        return ::stat(p.c_str(), &st) == 0 ? (st.st_mode & 07777u) : 0u;
    };
    const unsigned priv_lower = mode_of(root  + "/priv");
    const unsigned priv_upper = mode_of(upper + "/priv");
    const unsigned sub_lower  = mode_of(root  + "/priv/sub");
    const unsigned sub_upper  = mode_of(upper + "/priv/sub");

    lxtest::remove_tree(tree);

    if (!r) { std::puts("run_mutate: skipped (ptrace unavailable)"); return 0; }
    if (*r != 42) {
        std::printf("run_mutate: FAIL guest exit=%d (expected 42; a "
                    "mutating-path syscall failed)\n", *r);
        return 1;
    }
    if (!upper_has) {
        std::puts("run_mutate: FAIL the write did not land in the overlay upper layer");
        return 1;
    }
    if (!lower_clean) {
        std::puts("run_mutate: FAIL the pristine lower rootfs was mutated");
        return 1;
    }
    if (!lower_only_survives) {
        std::puts("run_mutate: FAIL unlink of a lower-only file DESTROYED the "
                  "pristine rootfs (whiteout not applied)");
        return 1;
    }
    if (!fchdir_rel) {
        std::puts("run_mutate: FAIL fchdir cwd not tracked — a relative create "
                  "after fchdir landed in the wrong overlay location");
        return 1;
    }
    if (!chmod_exec) {
        std::puts("run_mutate: FAIL chmod 0755 did not set +x on the host inode "
                  "(scriptlet execve would EACCES)");
        return 1;
    }
    if (!excl_upper_new || !excl_lower_old) {
        std::puts("run_mutate: FAIL O_CREAT|O_EXCL overwrite of a lower-only "
                  "file did not materialize fresh contents in the upper "
                  "(copy-up-then-O_EXCL would EEXIST: 'Can't create <path>')");
        return 1;
    }
    if (priv_upper != priv_lower || sub_upper != sub_lower) {
        std::printf("run_mutate: FAIL a mirrored directory did not keep the "
                    "lower layer's mode: /priv %04o -> %04o, /priv/sub "
                    "%04o -> %04o. mkdir's mode is masked by the HOST umask "
                    "(000 under adb, 022 on a desktop), so a hardcoded 0755 "
                    "lands differently per host \u2014 pacman reads it back and "
                    "warns \"directory permissions differ\"\n",
                    priv_lower, priv_upper, sub_lower, sub_upper);
        return 1;
    }
    if (!unlink_excl_new || !unlink_excl_lower) {
        std::puts("run_mutate: FAIL unlink-then-O_CREAT|O_EXCL (what libarchive "
                  "and so pacman does) did not land fresh contents in the "
                  "upper — the whiteout was dropped before O_EXCL asked "
                  "whether the name was taken, so the create saw the "
                  "pristine lower file: 'warning given when extracting "
                  "<path> (Can't create ...)' on every file in a package");
        return 1;
    }
    std::puts("run_mutate: mkdir/write/chmod/chown/rename/symlink/unlink all "
              "translate to the overlay upper layer, lower stays pristine, "
              "lower-only unlink whiteouts (rootfs survives), unlink-then-O_EXCL "
              "re-creates, fchdir tracks cwd, chmod +x lands on the inode, "
              "exit=42");
    return 0;
#endif
}
