// src/display/hosts/android/gl.hpp -- the little GL the Android host needs:
// textured rectangles onto a window.
#pragma once

#include "core/host.hpp"

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl3.h>
#include <GLES2/gl2ext.h>

#include <cstdint>
#include <memory>
#include <vector>

struct ANativeWindow;
struct AHardwareBuffer;

namespace lx::display {

struct RectF { double x{0}, y{0}, w{0}, h{0}; };

// The end of a frame's drawing, which may be long after we asked for it.
struct Fence {
    GLsync sync{nullptr};
    Fence() = default;
    Fence(const Fence&) = delete;
    Fence& operator=(const Fence&) = delete;
    ~Fence();
};

// A surface's pixels, for the GPU. Anything larger than an icon is in memory
// both it and we can address (AHardwareBuffer), so new pixels are one copy
// away from being shown. glTexSubImage2D into a texture the last frame still
// reads took 5 to 8 ms for a phone's screen, on the thread that handles
// input; this takes 0.6. What the GPU is reading must not be written, so
// there are up to three of them, made as they are needed.
struct Texture {
    struct Store {
        AHardwareBuffer* buffer{nullptr};
        EGLImageKHR image{EGL_NO_IMAGE_KHR};
        GLuint name{0};
        std::int32_t stride{0};               // pixels
        Rect stale;                           // what changed since it was written
        std::shared_ptr<Fence> read;          // the last frame that shows it
    };
    GLuint name{0};                           // what to draw
    std::int32_t width{0}, height{0};
    PixelFormat format{PixelFormat::argb8888};
    std::uint64_t generation{0};
    std::vector<Store> stores;                // empty: `name` is a plain texture
    std::size_t now{0};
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
    void draw(Texture& t, SourceRect src, RectF dst);
    void fill(RectF dst, float r, float g, float b, float a);
    [[nodiscard]] bool end(EGLSurface s);

private:
    void quad(RectF dst);
    void blend(bool on);
    [[nodiscard]] bool current(EGLSurface s);
    [[nodiscard]] bool store_into(Texture& t, const Pixels& p, Rect damage);
    [[nodiscard]] bool new_store(Texture& t);
    void drop_store(Texture::Store& s);

    EGLDisplay display_{EGL_NO_DISPLAY};
    EGLConfig config_{};
    EGLContext context_{EGL_NO_CONTEXT};
    EGLSurface none_{EGL_NO_SURFACE};      // current while no window is
    EGLSurface current_{EGL_NO_SURFACE};
    GLuint program_{0}, vao_{0};
    GLint u_dst_{-1}, u_src_{-1}, u_kind_{-1}, u_color_{-1};
    int width_{0}, height_{0};
    bool blending_{false};
    std::shared_ptr<Fence> frame_;         // the one being drawn
    std::vector<std::byte> scratch_;
    PFNEGLGETNATIVECLIENTBUFFERANDROIDPROC client_buffer_{nullptr};    // all three, or none
    PFNEGLCREATEIMAGEKHRPROC create_image_{nullptr};
    PFNEGLDESTROYIMAGEKHRPROC destroy_image_{nullptr};
    PFNGLEGLIMAGETARGETTEXTURE2DOESPROC image_texture_{nullptr};
};

}  // namespace lx::display
