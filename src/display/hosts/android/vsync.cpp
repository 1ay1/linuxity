// src/display/hosts/android/vsync.cpp -- see vsync.hpp.
#include "vsync.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <future>
#include <thread>
#include <type_traits>
#include <utility>

#include <android/choreographer.h>
#include <android/looper.h>
#include <dlfcn.h>
#include <pthread.h>
#include <sys/resource.h>
#include <unistd.h>

namespace lx::display {

namespace {

class Choreographer final : public Vsync {
public:
    explicit Choreographer(std::function<void()> at) : at_(std::move(at)) {
        std::promise<ALooper*> up;
        auto looper = up.get_future();
        thread_ = std::thread([this, &up] {
            pthread_setname_np(pthread_self(), "linuxity-vsync");
            (void)::setpriority(PRIO_PROCESS, 0, -8);       // (this thread's; what the display's own are)
            ALooper* const l = ALooper_prepare(0);
            choreographer_ = AChoreographer_getInstance();
            ALooper_acquire(l);
            up.set_value(l);
            while (!stop_) {
                (void)ALooper_pollOnce(-1, nullptr, nullptr, nullptr);
                if (asked_.exchange(false)) post();
            }
        });
        looper_ = looper.get();
    }
    ~Choreographer() override {
        stop_ = true;
        ALooper_wake(looper_);
        thread_.join();
        ALooper_release(looper_);
    }
    void ask() override {
        asked_ = true;
        ALooper_wake(looper_);
    }

private:
    void post() {
        // (the 64-bit one is Android 10's; the time it tells better is not used)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        AChoreographer_postFrameCallback(choreographer_, [](long, void* me) { static_cast<Choreographer*>(me)->at_(); }, this);
#pragma clang diagnostic pop
    }
    std::function<void()> at_;
    std::atomic<bool> stop_{false}, asked_{false};
    AChoreographer* choreographer_{nullptr};
    ALooper* looper_{nullptr};
    std::thread thread_;
};

}  // namespace

std::unique_ptr<Vsync> make_vsync(std::function<void()> at_refresh) { return std::make_unique<Choreographer>(std::move(at_refresh)); }

namespace {

// APerformanceHint_*, looked up: older Androids lack it.
class Hints final : public Deadline {
public:
    struct Api {
        void* (*manager)();
        void* (*create)(void*, const std::int32_t*, std::size_t, std::int64_t);
        int (*report)(void*, std::int64_t);
        void (*close)(void*);
    };
    Hints(Api api, void* session) : api_(api), session_(session) {}
    ~Hints() override { api_.close(session_); }
    void took(std::chrono::nanoseconds work) override { (void)api_.report(session_, std::max<std::int64_t>(1, work.count())); }
private:
    Api api_;
    void* session_;
};

}  // namespace

std::unique_ptr<Deadline> make_deadline(std::chrono::nanoseconds target) {
    void* const lib = ::dlopen("libandroid.so", RTLD_NOW);
    if (!lib) return nullptr;
    Hints::Api api{};
    const auto find = [lib](auto& to, const char* name) { to = reinterpret_cast<std::remove_reference_t<decltype(to)>>(::dlsym(lib, name)); };
    find(api.manager, "APerformanceHint_getManager");
    find(api.create, "APerformanceHint_createSession");
    find(api.report, "APerformanceHint_reportActualWorkDuration");
    find(api.close, "APerformanceHint_closeSession");
    if (!api.manager || !api.create || !api.report || !api.close) return nullptr;
    void* const m = api.manager();
    const std::int32_t me = ::gettid();
    void* const s = m ? api.create(m, &me, 1, target.count()) : nullptr;
    return s ? std::make_unique<Hints>(api, s) : nullptr;
}

}  // namespace lx::display
