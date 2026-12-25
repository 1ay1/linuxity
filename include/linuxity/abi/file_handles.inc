// name_to_handle_at / open_by_handle_at, included inside class Syscalls
// (abi/syscall.hpp).
//
// The handle is linuxity's own, a number for a file it knows, not the host's:
// that one takes host privilege to open and says nothing of the overlay.
#include "linuxity/host/win_posix.hpp"

    struct HandleFile { std::string path; std::uint64_t dev, ino; };
    std::vector<HandleFile> handles_;
    std::map<std::pair<std::uint64_t, std::uint64_t>, std::uint64_t> handle_of_;
    static constexpr std::uint32_t kHandleBytes = 8, kHandleType = 0x6c78, kMaxHandle = 128;

    // The number a file's handle holds.
    [[nodiscard]] std::uint64_t handle_id(const std::string& abs, std::uint64_t dev, std::uint64_t ino) {
        const auto [it, fresh] = handle_of_.try_emplace({dev, ino}, handles_.size());
        if (fresh) handles_.push_back({abs, dev, ino});
        else handles_[it->second].path = abs;
        return it->second;
    }

    // name_to_handle_at(dirfd, path, handle, mount_id, flags)
    [[nodiscard]] Outcome do_name_to_handle(const Regs& r) {
        constexpr std::uint64_t kFollow = 0x400, kEmpty = 0x1000;
        const std::uint64_t flags = r.arg[4];
        if (flags & ~(kFollow | kEmpty)) return eno(Errno::einval);
        std::array<std::uint32_t, 2> head{};   // handle_bytes, handle_type
        if (!mem_.copy_in(uaddr(r.arg[2]), std::as_writable_bytes(std::span{head}))) return eno(Errno::efault);
        if (head[0] > kMaxHandle) return eno(Errno::einval);
        if (r.arg[1] == 0 || bad_cstr(r, 1)) return eno(Errno::efault);
        if (const Errno e = dirfd_error(r, 1, 0); e != Errno::ok) return eno(e);
        std::string abs;
        if (empty_cstr_arg(r, 1)) {
            if (!(flags & kEmpty)) return eno(Errno::enoent);
            const int fd = static_cast<std::int32_t>(r.arg[0]);
            abs = std::string{fd == wire::kAtFdCwd ? k_.files().cwd() : k_.files().path_of_fd(fd)};
            if (abs.empty()) return eno(Errno::ebadf);
        } else {
            abs = resolve_arg(r, 1, /*at=*/true, (flags & kFollow) != 0);
            if (flags & kFollow) abs = k_.files().resolve_links(abs);
        }
        const auto pc = k_.files().classify(abs, /*for_write=*/false, /*follow=*/false);
        if (pc.realm == kernel::Realm2::virtual_file) return eno(Errno::enotsup);
        struct ::stat st{};
        if (pc.host_path.empty() || ::lstat(pc.host_path.c_str(), &st) != 0)
            return eno(resolve_failure_errno(abs, Errno::enoent));
        const bool fits = head[0] >= kHandleBytes;
        head = {kHandleBytes, kHandleType};
        const auto mount = static_cast<std::uint32_t>(k_.files().mount_of(abs).id);
        if (!mem_.copy_out(uaddr(r.arg[2]), std::as_bytes(std::span{head})) || !put_u32(r.arg[3], mount))
            return eno(Errno::efault);
        if (!fits) return eno(Errno::eoverflow);   // the size it takes is in the head
        const std::array<std::uint64_t, 1> id{handle_id(abs, static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino))};
        return mem_.copy_out(uaddr(r.arg[2] + 8), std::as_bytes(std::span{id})) ? val(0) : eno(Errno::efault);
    }

    // open_by_handle_at(mount_fd, handle, flags)
    [[nodiscard]] Outcome do_open_by_handle(const Regs& r) {
        std::uint64_t mount_dev = 0;   // the device mount_fd's file is on, 0: not known
        if constexpr (requires { mem_.host_tid(); }) {
            const int mfd = static_cast<std::int32_t>(r.arg[0]);
            struct ::stat mst{};
            if (mfd != wire::kAtFdCwd && host_fstat(mfd, mst) != Errno::ok) return eno(Errno::ebadf);
            if (mfd != wire::kAtFdCwd) mount_dev = static_cast<std::uint64_t>(mst.st_dev);
        }
        if (!creds::capable(me(), creds::kCapDacReadSearch)) return eno(Errno::eperm);
        std::array<std::uint32_t, 2> head{};
        if (!mem_.copy_in(uaddr(r.arg[1]), std::as_writable_bytes(std::span{head}))) return eno(Errno::efault);
        if (head[0] == 0 || head[0] > kMaxHandle) return eno(Errno::einval);
        if (head[0] < kHandleBytes || head[1] != kHandleType) return eno(Errno::estale);
        std::array<std::uint64_t, 1> id{};
        if (!mem_.copy_in(uaddr(r.arg[1] + 8), std::as_writable_bytes(std::span{id}))) return eno(Errno::efault);
        if (id[0] >= handles_.size()) return eno(Errno::estale);
        const HandleFile h = handles_[id[0]];
        // the fd says which filesystem the handle is of: by its path's mount,
        // or (a pipe, a terminal, a file from outside) by the device it is on
        if (const std::string at{k_.files().path_of_fd(static_cast<std::int32_t>(r.arg[0]))}; !at.empty()) {
            if (k_.files().mount_of(at).id != k_.files().mount_of(h.path).id) return eno(Errno::estale);
        } else if (mount_dev && mount_dev != h.dev) {
            return eno(Errno::estale);
        }
        auto pc = k_.files().classify(h.path, /*for_write=*/false, /*follow=*/false);
        struct ::stat st{};
        if (pc.host_path.empty() || ::lstat(pc.host_path.c_str(), &st) != 0 ||
            static_cast<std::uint64_t>(st.st_dev) != h.dev || static_cast<std::uint64_t>(st.st_ino) != h.ino)
            return eno(Errno::estale);
        if (S_ISLNK(st.st_mode) && !wire::has_for(arch_, r.arg[2], wire::OpenFlag::path)) return eno(Errno::eloop);
        if ((r.arg[2] & 3) != 0) {
            if (k_.files().read_only(h.path)) return eno(Errno::erofs);
            pc = k_.files().classify(h.path, /*for_write=*/true, /*follow=*/false, Wi::copy_leaf);
            if (pc.host_path.empty()) return eno(pc.error);
        }
        GuestCalls gc;
        gc.strings = {pc.host_path};
        gc.steps = {{Sysno::openat, {static_cast<std::uint64_t>(wire::kAtFdCwd), GuestCalls::str0, r.arg[2], 0, 0, 0}}};
        gc.before_resume = [this, path = h.path](std::int64_t fd) {
            if (fd >= 0) k_.files().bind_fd(static_cast<int>(fd), path);
        };
        return gc;
    }
