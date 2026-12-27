// src/display/hosts/android/gl.hpp -- the little GL the Android host needs:
// textured rectangles onto a window.
#pragma once

#include "core/host.hpp"

#include <EGL/egl.h>
#include <GLES3/gl3.h>

#include <cstdint>

struct ANativeWindow;

namespace lx::display {

struct RectF { double x{0}, y{0}, w{0}, h{0}; };

struct Texture {
    GLuint name{0};
    std::int32_t width{0}, height{0};
    PixelFormat format{PixelFormat::argb8888};
    std::uint64_t generation{0};
};

class Gl {
public:
    Gl();
    ~Gl();
    Gl(const Gl&) = delete;
    Gl& operator=(const Gl&) = delete;

    [[nodiscard]] bool ok() const noexcept { return program_ != 0; }
    [[nodiscard]] EGLSurface surface_for(ANativeWindow* w);
    void drop(EGLSurface s);

    // `damage` (pixels) is copied when the shape is unchanged, else all of it
    void upload(Texture& t, const Pixels& p, Rect damage);
    void free(Texture& t);

    // Begin a frame on `s`, `width` x `height` pixels; false: it is gone.
    [[nodiscard]] bool begin(EGLSurface s, int width, int height);
    void clip(RectF r);                    // what the next draws may touch
    void draw(const Texture& t, SourceRect src, RectF dst);
    void fill(RectF dst, float r, float g, float b, float a);
    [[nodiscard]] bool end(EGLSurface s);

private:
    void quad(RectF dst);
    EGLDisplay display_{EGL_NO_DISPLAY};
    EGLConfig config_{};
    EGLContext context_{EGL_NO_CONTEXT};
    EGLSurface none_{EGL_NO_SURFACE};      // current while no window is
    GLuint program_{0}, vao_{0};
    GLint u_dst_{-1}, u_src_{-1}, u_kind_{-1}, u_color_{-1};
    int width_{0}, height_{0};
};

}  // namespace lx::display
