// linuxity/abi/wire/io_uring.hpp
//
// io_uring's shared-memory ABI: the submission entry a program writes into
// the ring, the completion it reads back, and what io_uring_setup tells it
// about where those live. Values only: who maps the ring and what is done
// with an entry is the backend's (runtime/linux/uring.inc).
#pragma once

#include <cstdint>

namespace lx::abi::wire::uring {

// struct io_uring_sqe. The unions are named for their commonest member; the
// others are spelled out where they are used.
struct Sqe {
    std::uint8_t  opcode;
    std::uint8_t  flags;        // IOSQE_*
    std::uint16_t ioprio;
    std::int32_t  fd;
    std::uint64_t off;          // also addr2
    std::uint64_t addr;
    std::uint32_t len;
    std::uint32_t op_flags;     // open_flags, statx_flags, rename_flags, msg_flags, nop_flags, ...
    std::uint64_t user_data;
    std::uint16_t buf_index;
    std::uint16_t personality;
    std::uint32_t file_index;   // also splice_fd_in, and addr_len in its low half
    std::uint64_t addr3;
    std::uint64_t pad;
};
static_assert(sizeof(Sqe) == 64);

// struct io_uring_cqe (the 16-byte form)
struct Cqe {
    std::uint64_t user_data;
    std::int32_t  res;
    std::uint32_t flags;
};
static_assert(sizeof(Cqe) == 16);

// struct io_sqring_offsets, io_cqring_offsets, io_uring_params
struct SqOff {
    std::uint32_t head, tail, ring_mask, ring_entries, flags, dropped, array, resv1;
    std::uint64_t user_addr;
};
struct CqOff {
    std::uint32_t head, tail, ring_mask, ring_entries, overflow, cqes, flags, resv1;
    std::uint64_t user_addr;
};
struct Params {
    std::uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd;
    std::uint32_t resv[3];
    SqOff sq_off;
    CqOff cq_off;
};
static_assert(sizeof(Params) == 120);

// struct io_uring_rsrc_update: one registered ring descriptor
struct RsrcUpdate {
    std::uint32_t offset, resv;
    std::uint64_t data;
};
static_assert(sizeof(RsrcUpdate) == 16);

// struct io_uring_probe's head, and one of the entries after it
struct ProbeHead {
    std::uint8_t  last_op, ops_len;
    std::uint16_t resv;
    std::uint32_t resv2[3];
};
struct ProbeOp {
    std::uint8_t  op, resv;
    std::uint16_t flags;        // bit 0: supported
    std::uint32_t resv2;
};
static_assert(sizeof(ProbeHead) == 16 && sizeof(ProbeOp) == 8);

// struct io_uring_restriction
struct Restriction {
    std::uint16_t opcode;       // 1: an operation allowed, 2: flags allowed, 3: flags required
    std::uint8_t  arg, resv;
    std::uint32_t resv2[3];
};
static_assert(sizeof(Restriction) == 16);

// enum io_uring_op, the ones named here
namespace op {
inline constexpr std::uint8_t nop = 0, readv = 1, writev = 2, fsync = 3, read_fixed = 4, write_fixed = 5,
                              sync_file_range = 8, fallocate = 17, fadvise = 24, madvise = 25, recv = 27,
                              epoll_ctl = 29, shutdown = 34,
                              sendmsg = 9, connect = 16, openat = 18, close = 19, statx = 21, read = 22, write = 23,
                              send = 26, openat2 = 28, renameat = 35, unlinkat = 36, mkdirat = 37,
                              symlinkat = 38, linkat = 39, msg_ring = 40, fsetxattr = 41, setxattr = 42,
                              fgetxattr = 43, getxattr = 44, socket = 45, send_zc = 47, sendmsg_zc = 48,
                              waitid = 50, ftruncate = 55, bind = 56, pipe = 62, nop128 = 63, uring_cmd128 = 64;
// the last one this was written against (IORING_OP_URING_CMD128)
inline constexpr std::uint8_t last_known = 64;
}  // namespace op

// IOSQE_*
inline constexpr std::uint8_t kSqeFixedFile = 1u << 0, kSqeLink = 1u << 2, kSqeHardlink = 1u << 3,
                              kSqeBufferSelect = 1u << 5, kSqeSkipSuccess = 1u << 6;
// IORING_CQE_F_*
inline constexpr std::uint32_t kCqeSkip = 1u << 5, kCqe32 = 1u << 15;

// IORING_SETUP_*
inline constexpr std::uint32_t kSetupIoPoll = 1u << 0, kSetupSqPoll = 1u << 1, kSetupSqAff = 1u << 2,
                               kSetupRDisabled = 1u << 6, kSetupCoopTaskrun = 1u << 8, kSetupTaskrunFlag = 1u << 9,
                               kSetupSqe128 = 1u << 10, kSetupCqe32 = 1u << 11, kSetupSingleIssuer = 1u << 12, kSetupDeferTaskrun = 1u << 13,
                               kSetupNoMmap = 1u << 14, kSetupRegisteredFdOnly = 1u << 15,
                               kSetupNoSqArray = 1u << 16, kSetupCqeMixed = 1u << 18, kSetupSqeMixed = 1u << 19, kSetupSqRewind = 1u << 20;
// ...the ones this was written against: a ring with a newer one isn't made
inline constexpr std::uint32_t kSetupKnown = (1u << 21) - 1;

// IORING_SQ_*, IORING_ENTER_*, IORING_REGISTER_*, the mmap offsets, IORING_NOP_*, IORING_FILE_INDEX_ALLOC
inline constexpr std::uint32_t kSqNeedWakeup = 1u << 0;
inline constexpr std::uint32_t kEnterGetevents = 1u << 0, kEnterSqWakeup = 1u << 1, kEnterSqWait = 1u << 2, kEnterExtArg = 1u << 3, kEnterRegisteredRing = 1u << 4;
inline constexpr std::uint32_t kRegisterFilesUpdate = 6, kRegisterProbe = 8, kRegisterPersonality = 9,
                               kUnregisterPersonality = 10, kRegisterRestrictions = 11, kRegisterEnableRings = 12,
                               kRegisterRingFds = 20, kUnregisterRingFds = 21, kRegisterFileAllocRange = 25,
                               kRegisterResizeRings = 33, kRegisterBpfFilter = 37,
                               kRegisterUseRegisteredRing = 1u << 31;
inline constexpr std::uint64_t kOffSqRing = 0, kOffCqRing = 0x8000000, kOffSqes = 0x10000000;
inline constexpr std::uint32_t kNopInjectResult = 1u << 0;
inline constexpr std::uint32_t kFileIndexAlloc = ~0u;

}  // namespace lx::abi::wire::uring
