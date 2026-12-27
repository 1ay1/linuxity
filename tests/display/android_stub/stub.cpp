// The Android host's GL and frame clock where there is no Android: nothing is
// drawn, and the screen refreshes 60 times a second (test_android_host.cpp).
#include "hosts/android/gl.hpp"
#include "hosts/android/vsync.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <thread>

int g_paints = 0;

namespace lx::display {

Fence::~Fence() = default;
Gl::Gl() { program_ = 1; }
Gl::~Gl() = default;
EGLSurface Gl::surface_for(ANativeWindow* w) { return reinterpret_cast<EGLSurface>(w); }
void Gl::drop(EGLSurface) {}
void Gl::upload(Texture& t, const Pixels& p, Rect) { t.name = 1; t.width = p.width; t.height = p.height; }
void Gl::free(Texture& t) { t = {}; }
bool Gl::begin(EGLSurface, int, int) { return true; }
void Gl::clip(RectF) {}
void Gl::draw(Texture&, SourceRect, RectF) {}
void Gl::fill(RectF, float, float, float, float) {}
bool Gl::end(EGLSurface) { ++g_paints; return true; }

namespace {
class Clock final : public Vsync {
public:
    explicit Clock(std::function<void()> at) : thread_([this, at = std::move(at)] {
        const auto t0 = std::chrono::steady_clock::now();
        std::unique_lock lk{m_};
        while (!stop_) {
            cv_.wait(lk, [&] { return stop_ || asked_; });
            if (stop_) return;
            asked_ = false;
            constexpr std::chrono::microseconds period{16667};
            const auto n = (std::chrono::steady_clock::now() - t0) / period + 1;
            cv_.wait_until(lk, t0 + n * period, [&] { return stop_; });
            if (stop_) return;
            lk.unlock();
            at();
            lk.lock();
        }
    }) {}
    ~Clock() override {
        { const std::lock_guard lk{m_}; stop_ = true; }
        cv_.notify_all();
        thread_.join();
    }
    void ask() override {
        { const std::lock_guard lk{m_}; asked_ = true; }
        cv_.notify_all();
    }
private:
    std::mutex m_;
    std::condition_variable cv_;
    bool stop_{false}, asked_{false};
    std::thread thread_;
};
}  // namespace

std::unique_ptr<Vsync> make_vsync(std::function<void()> at) { return std::make_unique<Clock>(std::move(at)); }
std::unique_ptr<Deadline> make_deadline(std::chrono::nanoseconds) { return nullptr; }

}  // namespace lx::display
