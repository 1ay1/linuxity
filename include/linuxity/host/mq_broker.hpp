// Message queues larger than the host lets its user make.
//
// A guest's root may make a POSIX queue of up to 65536 messages of 16 MiB
// (CAP_SYS_RESOURCE); linuxity's host user may make one of what
// /proc/sys/fs/mqueue allows, 10 messages of 8 KiB by default. But those
// limits belong to an IPC namespace, and whoever owns a namespace may raise
// them. So a helper process makes itself one (inside a user namespace of its
// own, which an unprivileged user may), raises its limits to the kernel's
// hard ones, mounts the namespace's queues at its own /dev/mqueue and then
// does as it is told over a socket: make a queue, remove one. The guest opens
// such a queue as the file it is, through the helper's root. A queue's file
// works the same from any namespace.
//
// What stays the host's: how many bytes of queues its user may have in all
// (RLIMIT_MSGQUEUE).
#pragma once

#if defined(__linux__)
#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace lx::host {

#if defined(__linux__)
// Does the host have POSIX message queues? Without them (Android) they are
// linuxity's own (abi/mqueue_handlers.inc), as with LINUXITY_EMULATE_MQUEUE=1.
[[nodiscard]] inline bool has_posix_mq() {
    static const bool has = !std::getenv("LINUXITY_EMULATE_MQUEUE") &&
                            (::syscall(SYS_mq_unlink, "linuxity.none") == 0 || errno != ENOSYS);
    return has;
}
#endif

class MqBroker {
public:
    MqBroker() = default;
    MqBroker(const MqBroker&) = delete;
    MqBroker& operator=(const MqBroker&) = delete;
    ~MqBroker() {
#if defined(__linux__)
        if (fd_ >= 0) ::close(fd_);   // the helper ends at that, and its queues with it
#endif
    }

    // The kernel's own bounds, which no limit goes past.
    static constexpr std::int64_t kHardMsgs = 65536, kHardSize = 16 * 1024 * 1024;

    // Make queue `name` there. 0, or the errno it failed with (ENOSYS: this
    // host lets no helper be made).
    [[nodiscard]] int create(const std::string& name, std::uint32_t mode, std::int64_t maxmsg, std::int64_t msgsize) {
        return ask('c', name, mode, maxmsg, msgsize);
    }
    [[nodiscard]] int unlink(const std::string& name) { return ask('u', name, 0, 0, 0); }
    // The host path queue `name` is opened by.
    [[nodiscard]] std::string path_of(const std::string& name) const {
        return "/proc/" + std::to_string(pid_) + "/root/dev/mqueue/" + name;
    }

private:
    struct Msg {
        char what;
        char name[256];
        std::uint32_t mode;
        std::int64_t maxmsg, msgsize;
    };

    [[nodiscard]] int ask(char what, const std::string& name, std::uint32_t mode, std::int64_t maxmsg, std::int64_t msgsize) {
#if defined(__linux__)
        if (name.empty() || name.size() > 255) return ENAMETOOLONG;
        if (!start()) return ENOSYS;
        Msg m{};
        m.what = what;
        std::memcpy(m.name, name.data(), name.size());
        m.mode = mode;
        m.maxmsg = maxmsg;
        m.msgsize = msgsize;
        std::int32_t err = EIO;
        if (::send(fd_, &m, sizeof m, MSG_NOSIGNAL) != static_cast<::ssize_t>(sizeof m) ||
            ::recv(fd_, &err, sizeof err, 0) != static_cast<::ssize_t>(sizeof err)) {
            ::close(fd_);
            fd_ = -1;
            failed_ = true;
            return ENOSYS;
        }
        return err;
#else
        (void)what; (void)name; (void)mode; (void)maxmsg; (void)msgsize;
        return ENOSYS;
#endif
    }

#if defined(__linux__)
    static bool put(const char* path, const std::string& text) {
        const int fd = ::open(path, O_WRONLY | O_CLOEXEC);
        if (fd < 0) return false;
        const bool ok = ::write(fd, text.data(), text.size()) == static_cast<::ssize_t>(text.size());
        ::close(fd);
        return ok;
    }
    // The helper: never returns.
    [[noreturn]] static void serve(int fd, ::uid_t uid, ::gid_t gid) {
        std::int32_t ready = 0;
        // root of a user namespace of its own, and so of the IPC namespace made with it
        if (::unshare(CLONE_NEWUSER | CLONE_NEWIPC | CLONE_NEWNS) != 0) ::_exit(1);
        (void)put("/proc/self/setgroups", "deny");
        if (!put("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1") ||
            !put("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1"))
            ::_exit(1);
        (void)put("/proc/sys/fs/mqueue/msg_max", std::to_string(kHardMsgs));
        (void)put("/proc/sys/fs/mqueue/msgsize_max", std::to_string(kHardSize));
        (void)put("/proc/sys/fs/mqueue/queues_max", "65536");
        if (::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
            ::mount("mqueue", "/dev/mqueue", "mqueue", 0, nullptr) != 0)
            ::_exit(1);
        ready = 1;
        if (::send(fd, &ready, sizeof ready, MSG_NOSIGNAL) != static_cast<::ssize_t>(sizeof ready)) ::_exit(0);
        for (;;) {
            Msg m{};
            if (::recv(fd, &m, sizeof m, 0) != static_cast<::ssize_t>(sizeof m)) ::_exit(0);   // linuxity is gone
            m.name[sizeof m.name - 1] = '\0';
            std::int32_t err = 0;
            if (m.what == 'c') {
                struct { long flags, maxmsg, msgsize, curmsgs, pad[4]; } attr{0, static_cast<long>(m.maxmsg), static_cast<long>(m.msgsize), 0, {}};
                const long q = ::syscall(SYS_mq_open, m.name, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, m.mode | 0600u, &attr);
                if (q < 0) err = errno;
                else ::close(static_cast<int>(q));
            } else if (m.what == 'u') {
                if (::syscall(SYS_mq_unlink, m.name) != 0) err = errno;
            } else {
                err = EINVAL;
            }
            if (::send(fd, &err, sizeof err, MSG_NOSIGNAL) != static_cast<::ssize_t>(sizeof err)) ::_exit(0);
        }
    }
    // Start the helper, once. It is nobody's child (made by a child that
    // ends at once), so no wait of linuxity's ever meets it; it ends when
    // its socket does.
    [[nodiscard]] bool start() {
        if (fd_ >= 0) return true;
        if (failed_) return false;
        failed_ = true;
        int sv[2], pv[2];
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return false;
        if (::pipe2(pv, O_CLOEXEC) != 0) { ::close(sv[0]); ::close(sv[1]); return false; }
        const ::uid_t uid = ::geteuid();
        const ::gid_t gid = ::getegid();
        const ::pid_t mid = ::fork();
        if (mid < 0) { ::close(sv[0]); ::close(sv[1]); ::close(pv[0]); ::close(pv[1]); return false; }
        if (mid == 0) {
            const ::pid_t helper = ::fork();
            if (helper != 0) {
                std::int32_t told = helper;
                (void)!::write(pv[1], &told, sizeof told);
                ::_exit(0);
            }
            ::close(sv[0]);
            // only the socket: a descriptor of linuxity's kept here would outlive it
            if (sv[1] > 3) (void)::syscall(SYS_close_range, 3u, static_cast<unsigned>(sv[1] - 1), 0u);
            (void)::syscall(SYS_close_range, static_cast<unsigned>(sv[1] + 1), ~0u, 0u);
            serve(sv[1], uid, gid);
        }
        ::close(sv[1]);
        ::close(pv[1]);
        std::int32_t helper = -1, ready = 0;
        const bool told = ::read(pv[0], &helper, sizeof helper) == static_cast<::ssize_t>(sizeof helper);
        ::close(pv[0]);
        int st = 0;
        while (::waitpid(mid, &st, 0) < 0 && errno == EINTR) {}
        if (!told || helper <= 0 || ::recv(sv[0], &ready, sizeof ready, 0) != static_cast<::ssize_t>(sizeof ready) || ready != 1) {
            ::close(sv[0]);
            return false;
        }
        fd_ = sv[0];
        pid_ = helper;
        failed_ = false;
        return true;
    }
#endif

    int fd_{-1};
    int pid_{0};
    bool failed_{false};
};

}  // namespace lx::host
