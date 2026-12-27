// src/display/hosts/android/gl.cpp -- see gl.hpp.
#include "gl.hpp"

#include <algorithm>
#include <cstddef>
#include <string_view>
#include <utility>

#include <android/hardware_buffer.h>

namespace lx::display {

namespace {

constexpr const char* kVertex = R"(#version 300 es
uniform vec4 dst;   // x, y, w, h in clip space
uniform vec4 src;   // x, y, w, h in texture space
out vec2 uv;
void main() {
    vec2 c = vec2(gl_VertexID & 1, gl_VertexID >> 1);
    uv = src.xy + c * src.zw;
    gl_Position = vec4(dst.xy + c * dst.zw, 0.0, 1.0);
})";

// kind: 0 a colour; else 1 + PixelFormat (B,G,R order; opaque)
constexpr const char* kFragment = R"(#version 300 es
precision mediump float;
uniform sampler2D tex;
uniform int kind;
uniform vec4 color;
in highp vec2 uv;
out vec4 o;
void main() {
    if (kind == 0) { o = color; return; }
    vec4 t = texture(tex, uv);
    if (kind <= 2) t = t.bgra;
    if (kind == 2 || kind == 4) t.a = 1.0;
    o = t;
})";
static_assert(static_cast<int>(PixelFormat::argb8888) == 0 && static_cast<int>(PixelFormat::xrgb8888) == 1 &&
              static_cast<int>(PixelFormat::abgr8888) == 2 && static_cast<int>(PixelFormat::xbgr8888) == 3);

GLuint shader(GLenum kind, const char* text) {
    const GLuint s = glCreateShader(kind);
    glShaderSource(s, 1, &text, nullptr);
    glCompileShader(s);
    return s;
}

void clamped(GLuint name) {
    glBindTexture(GL_TEXTURE_2D, name);
    for (const GLenum f : {GL_TEXTURE_MIN_FILTER, GL_TEXTURE_MAG_FILTER}) glTexParameteri(GL_TEXTURE_2D, f, GL_LINEAR);
    for (const GLenum w : {GL_TEXTURE_WRAP_S, GL_TEXTURE_WRAP_T}) glTexParameteri(GL_TEXTURE_2D, w, GL_CLAMP_TO_EDGE);
}

constexpr std::size_t kStores = 3;
constexpr std::int32_t kPlain = 128 * 128;      // pixels: a texture this small is copied at once

}  // namespace

Fence::~Fence() { if (sync) glDeleteSync(sync); }

Gl::Gl() {
    display_ = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (display_ == EGL_NO_DISPLAY || !eglInitialize(display_, nullptr, nullptr)) return;
    const EGLint want[] = {EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT, EGL_SURFACE_TYPE, EGL_WINDOW_BIT | EGL_PBUFFER_BIT,
                           EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8, EGL_NONE};
    EGLint n = 0;
    if (!eglChooseConfig(display_, want, &config_, 1, &n) || n < 1) return;
    const EGLint three[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
    context_ = eglCreateContext(display_, config_, EGL_NO_CONTEXT, three);
    const EGLint one[] = {EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE};
    none_ = eglCreatePbufferSurface(display_, config_, one);
    if (!eglMakeCurrent(display_, none_, none_, context_)) return;
    current_ = none_;
    if (const char* x = eglQueryString(display_, EGL_EXTENSIONS);
        x && std::string_view{x}.contains("EGL_ANDROID_get_native_client_buffer") &&
        std::string_view{x}.contains("EGL_ANDROID_image_native_buffer")) {
        client_buffer_ = reinterpret_cast<PFNEGLGETNATIVECLIENTBUFFERANDROIDPROC>(eglGetProcAddress("eglGetNativeClientBufferANDROID"));
        create_image_ = reinterpret_cast<PFNEGLCREATEIMAGEKHRPROC>(eglGetProcAddress("eglCreateImageKHR"));
        destroy_image_ = reinterpret_cast<PFNEGLDESTROYIMAGEKHRPROC>(eglGetProcAddress("eglDestroyImageKHR"));
        image_texture_ = reinterpret_cast<PFNGLEGLIMAGETARGETTEXTURE2DOESPROC>(eglGetProcAddress("glEGLImageTargetTexture2DOES"));
        if (!create_image_ || !destroy_image_ || !image_texture_) client_buffer_ = nullptr;
    }

    const GLuint p = glCreateProgram(), v = shader(GL_VERTEX_SHADER, kVertex), f = shader(GL_FRAGMENT_SHADER, kFragment);
    glAttachShader(p, v);
    glAttachShader(p, f);
    glLinkProgram(p);
    glDeleteShader(v);
    glDeleteShader(f);
    GLint linked = 0;
    glGetProgramiv(p, GL_LINK_STATUS, &linked);
    if (!linked) return;
    program_ = p;
    u_dst_ = glGetUniformLocation(p, "dst");
    u_src_ = glGetUniformLocation(p, "src");
    u_kind_ = glGetUniformLocation(p, "kind");
    u_color_ = glGetUniformLocation(p, "color");
    glUseProgram(p);
    glGenVertexArrays(1, &vao_);
    glBindVertexArray(vao_);
    glEnable(GL_BLEND);
    blending_ = true;
    glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);     // Wayland's alpha is premultiplied
    glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
}

Gl::~Gl() {
    if (display_ == EGL_NO_DISPLAY) return;
    frame_.reset();
    eglMakeCurrent(display_, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    if (none_ != EGL_NO_SURFACE) eglDestroySurface(display_, none_);
    if (context_ != EGL_NO_CONTEXT) eglDestroyContext(display_, context_);
    // not eglTerminate: the app's own renderer shares the display
}

EGLSurface Gl::surface_for(ANativeWindow* w) { return eglCreateWindowSurface(display_, config_, w, nullptr); }

void Gl::drop(EGLSurface s) {
    if (s == EGL_NO_SURFACE) return;
    (void)current(none_);
    eglDestroySurface(display_, s);
}

bool Gl::current(EGLSurface s) {
    if (s == current_) return true;
    if (!eglMakeCurrent(display_, s, s, context_)) return false;
    current_ = s;
    // never wait for the screen in here: one hidden or slow window would hold
    // up every other, and all input. The host draws once a refresh.
    if (s != none_) eglSwapInterval(display_, 0);
    return true;
}

// -- pixels -----------------------------------------------------------------------

void Gl::drop_store(Texture::Store& s) {
    if (s.name) glDeleteTextures(1, &s.name);
    if (s.image != EGL_NO_IMAGE_KHR) destroy_image_(display_, s.image);
    if (s.buffer) AHardwareBuffer_release(s.buffer);
    s = {};
}

bool Gl::new_store(Texture& t) {
    AHardwareBuffer_Desc d{};
    d.width = static_cast<std::uint32_t>(t.width);
    d.height = static_cast<std::uint32_t>(t.height);
    d.layers = 1;
    d.format = AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM;
    d.usage = AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN | AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE;
    Texture::Store s;
    if (AHardwareBuffer_allocate(&d, &s.buffer) != 0) return false;
    AHardwareBuffer_describe(s.buffer, &d);
    s.stride = static_cast<std::int32_t>(d.stride);
    s.stale = {0, 0, t.width, t.height};
    const EGLint keep[] = {EGL_IMAGE_PRESERVED_KHR, EGL_TRUE, EGL_NONE};
    s.image = create_image_(display_, EGL_NO_CONTEXT, EGL_NATIVE_BUFFER_ANDROID, client_buffer_(s.buffer), keep);
    if (s.image != EGL_NO_IMAGE_KHR) {
        while (glGetError() != GL_NO_ERROR) {}
        glGenTextures(1, &s.name);
        clamped(s.name);
        image_texture_(GL_TEXTURE_2D, s.image);
    }
    if (s.image == EGL_NO_IMAGE_KHR || glGetError() != GL_NO_ERROR) { drop_store(s); return false; }
    t.stores.push_back(std::move(s));
    return true;
}

bool Gl::store_into(Texture& t, const Pixels& p, Rect damage) {
    for (auto& s : t.stores) s.stale = s.stale.united(damage);
    const auto reading = [](Texture::Store& s, GLuint64 wait) {
        if (!s.read) return false;
        if (s.read->sync && glClientWaitSync(s.read->sync, 0, wait) == GL_TIMEOUT_EXPIRED) return true;
        s.read.reset();
        return false;
    };
    // the one on show if it is free (the least to copy), else another
    std::size_t at = t.now;
    for (std::size_t k = 0; k < t.stores.size() && reading(t.stores[at], 0); ++k) at = (at + 1) % t.stores.size();
    if (t.stores.empty() || reading(t.stores[at], 0)) {
        if (t.stores.size() < kStores && new_store(t)) at = t.stores.size() - 1;
        else if (t.stores.empty()) return false;
        else { at = (t.now + 1) % t.stores.size(); (void)reading(t.stores[at], 100'000'000); }
    }
    Texture::Store& s = t.stores[at];
    const std::int32_t x0 = std::clamp(s.stale.x, 0, p.width), y0 = std::clamp(s.stale.y, 0, p.height);
    const std::int32_t x1 = std::clamp(s.stale.x + s.stale.w, x0, p.width), y1 = std::clamp(s.stale.y + s.stale.h, y0, p.height);
    if (x1 > x0 && y1 > y0) {
        void* to = nullptr;
        if (AHardwareBuffer_lock(s.buffer, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN, -1, nullptr, &to) != 0) return false;
        const bool read = p.copy({x0, y0, x1 - x0, y1 - y0},
                                 static_cast<std::byte*>(to) + (static_cast<std::ptrdiff_t>(y0) * s.stride + x0) * 4,
                                 static_cast<std::size_t>(s.stride) * 4);
        (void)AHardwareBuffer_unlock(s.buffer, nullptr);
        if (!read) return true;       // the app took them away: what is on show stays, this is stale yet
    }
    s.stale = {};
    t.now = at;
    t.name = s.name;
    return true;
}

void Gl::upload(Texture& t, const Pixels& p, Rect d) {
    if (p.width <= 0 || p.height <= 0) return;
    const bool fresh = !t.name || t.width != p.width || t.height != p.height;
    if (fresh) {
        const std::uint64_t generation = t.generation;
        free(t);
        t.width = p.width;
        t.height = p.height;
        t.generation = generation;
        d = {0, 0, p.width, p.height};
    }
    t.format = p.format;
    if (!t.stores.empty() || (fresh && client_buffer_ && p.width * p.height > kPlain)) {
        if (store_into(t, p, d)) return;
        // no such memory here: plain textures, from now on
        client_buffer_ = nullptr;
        for (auto& s : t.stores) drop_store(s);
        t.stores.clear();
        t.name = 0;
    }
    // plain ones: icons, cursors
    const bool all = !t.name;
    const std::int32_t x0 = all ? 0 : std::clamp(d.x, 0, p.width), y0 = all ? 0 : std::clamp(d.y, 0, p.height);
    const std::int32_t x1 = all ? p.width : std::clamp(d.x + d.w, x0, p.width), y1 = all ? p.height : std::clamp(d.y + d.h, y0, p.height);
    if (x1 == x0 || y1 == y0) return;
    const Rect r{x0, y0, x1 - x0, y1 - y0};
    scratch_.resize(static_cast<std::size_t>(r.w) * static_cast<std::size_t>(r.h) * 4);
    if (!p.copy(r, scratch_.data(), static_cast<std::size_t>(r.w) * 4)) return;
    if (all) {
        glGenTextures(1, &t.name);
        clamped(t.name);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, p.width, p.height, 0, GL_RGBA, GL_UNSIGNED_BYTE, scratch_.data());
        return;
    }
    glBindTexture(GL_TEXTURE_2D, t.name);
    glTexSubImage2D(GL_TEXTURE_2D, 0, r.x, r.y, r.w, r.h, GL_RGBA, GL_UNSIGNED_BYTE, scratch_.data());
}

void Gl::free(Texture& t) {
    if (!t.stores.empty()) for (auto& s : t.stores) drop_store(s);      // (`name` is one of theirs)
    else if (t.name) glDeleteTextures(1, &t.name);
    t = {};
}

// -- frames ---------------------------------------------------------------------------

bool Gl::begin(EGLSurface s, int width, int height) {
    if (s == EGL_NO_SURFACE || !current(s)) return false;
    frame_ = std::make_shared<Fence>();
    width_ = width;
    height_ = height;
    glDisable(GL_SCISSOR_TEST);
    glViewport(0, 0, width, height);
    glClearColor(0.055f, 0.06f, 0.08f, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    return true;
}

void Gl::clip(RectF r) {
    glEnable(GL_SCISSOR_TEST);
    glScissor(static_cast<GLint>(r.x), static_cast<GLint>(height_ - r.y - r.h), static_cast<GLsizei>(std::max(0.0, r.w)),
              static_cast<GLsizei>(std::max(0.0, r.h)));
}

void Gl::quad(RectF r) {
    const auto x = static_cast<float>(2 * r.x / width_ - 1), y = static_cast<float>(1 - 2 * r.y / height_);
    glUniform4f(u_dst_, x, y, static_cast<float>(2 * r.w / width_), static_cast<float>(-2 * r.h / height_));
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
}

void Gl::blend(bool on) {
    if (std::exchange(blending_, on) == on) return;
    if (on) glEnable(GL_BLEND);
    else glDisable(GL_BLEND);
}

void Gl::draw(Texture& t, SourceRect s, RectF dst) {
    if (!t.name) return;
    if (!t.stores.empty()) t.stores[t.now].read = frame_;
    blend(t.format == PixelFormat::argb8888 || t.format == PixelFormat::abgr8888);
    if (s.whole()) s = {0, 0, static_cast<double>(t.width), static_cast<double>(t.height)};
    glBindTexture(GL_TEXTURE_2D, t.name);
    glUniform1i(u_kind_, 1 + static_cast<int>(t.format));
    glUniform4f(u_src_, static_cast<float>(s.x / t.width), static_cast<float>(s.y / t.height),
                static_cast<float>(s.w / t.width), static_cast<float>(s.h / t.height));
    quad(dst);
}

void Gl::fill(RectF dst, float r, float g, float b, float a) {
    glUniform1i(u_kind_, 0);
    blend(true);
    glUniform4f(u_color_, r * a, g * a, b * a, a);
    quad(dst);
}

bool Gl::end(EGLSurface s) {
    frame_->sync = glFenceSync(GL_SYNC_GPU_COMMANDS_COMPLETE, 0);
    frame_.reset();
    return eglSwapBuffers(display_, s) == EGL_TRUE;
}

}  // namespace lx::display
