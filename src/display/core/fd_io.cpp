// src/display/core/fd_io.cpp -- see fd_io.hpp.
#include "fd_io.hpp"

#include <cerrno>
#include <memory>
#include <utility>

#include <fcntl.h>
#include <unistd.h>

namespace lx::display {

namespace {

// Write a string into an fd without blocking the compositor, then close it.
class FdWriter : public std::enable_shared_from_this<FdWriter> {
public:
    static void start(EventLoop& loop, wire::Fd fd, std::string data) {
        auto w = std::make_shared<FdWriter>();
        w->fd_ = std::move(fd);
        w->data_ = std::move(data);
        (void)::fcntl(w->fd_.get(), F_SETFL, ::fcntl(w->fd_.get(), F_GETFL) | O_NONBLOCK);
        w->src_ = loop.on_writable(w->fd_.get(), [w] { w->pump(); });
    }
private:
    void pump() {
        while (at_ < data_.size()) {
            const ssize_t n = ::write(fd_.get(), data_.data() + at_, data_.size() - at_);
            if (n > 0) { at_ += static_cast<std::size_t>(n); continue; }
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
            break;
        }
        auto keep = shared_from_this();
        src_.reset();   // drops the loop's reference: we end here
    }
    wire::Fd fd_;
    std::string data_;
    std::size_t at_{0};
    std::unique_ptr<EventLoop::Source> src_;
};

// Read an fd to EOF without blocking, then hand the bytes over.
class FdReader : public std::enable_shared_from_this<FdReader> {
public:
    static void start(EventLoop& loop, wire::Fd fd, std::function<void(std::string)> done) {
        auto r = std::make_shared<FdReader>();
        r->fd_ = std::move(fd);
        r->done_ = std::move(done);
        (void)::fcntl(r->fd_.get(), F_SETFL, ::fcntl(r->fd_.get(), F_GETFL) | O_NONBLOCK);
        r->src_ = loop.on_readable(r->fd_.get(), [r] { r->pump(); });
    }
private:
    void pump() {
        char buf[16384];
        for (;;) {
            const ssize_t n = ::read(fd_.get(), buf, sizeof buf);
            if (n > 0) {
                data_.append(buf, static_cast<std::size_t>(n));
                if (data_.size() > (16u << 20)) break;   // not a clipboard any more
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
            break;
        }
        auto keep = shared_from_this();
        src_.reset();
        if (done_) done_(std::move(data_));
    }
    wire::Fd fd_;
    std::string data_;
    std::function<void(std::string)> done_;
    std::unique_ptr<EventLoop::Source> src_;
};

}  // namespace

void write_all(EventLoop& loop, wire::Fd fd, std::string data) { FdWriter::start(loop, std::move(fd), std::move(data)); }
void read_all(EventLoop& loop, wire::Fd fd, std::function<void(std::string)> done) { FdReader::start(loop, std::move(fd), std::move(done)); }

}  // namespace lx::display
