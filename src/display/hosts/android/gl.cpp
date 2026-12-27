// src/display/hosts/android/gl.cpp -- see gl.hpp.
#include "gl.hpp"

#include <algorithm>
#include <cstddef>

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

}  // namespace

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
    glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);     // Wayland's alpha is premultiplied
    glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
}

Gl::~Gl() {
    if (display_ == EGL_NO_DISPLAY) return;
    eglMakeCurrent(display_, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    if (none_ != EGL_NO_SURFACE) eglDestroySurface(display_, none_);
    if (context_ != EGL_NO_CONTEXT) eglDestroyContext(display_, context_);
    // not eglTerminate: the app's own renderer shares the display
}

EGLSurface Gl::surface_for(ANativeWindow* w) { return eglCreateWindowSurface(display_, config_, w, nullptr); }

void Gl::drop(EGLSurface s) {
    if (s == EGL_NO_SURFACE) return;
    eglMakeCurrent(display_, none_, none_, context_);
    eglDestroySurface(display_, s);
}

void Gl::upload(Texture& t, const Pixels& p, Rect d) {
    if (p.width <= 0 || p.height <= 0) return;
    const bool fresh = !t.name || t.width != p.width || t.height != p.height;
    if (!t.name) {
        glGenTextures(1, &t.name);
        glBindTexture(GL_TEXTURE_2D, t.name);
        for (const GLenum f : {GL_TEXTURE_MIN_FILTER, GL_TEXTURE_MAG_FILTER}) glTexParameteri(GL_TEXTURE_2D, f, GL_LINEAR);
        for (const GLenum w : {GL_TEXTURE_WRAP_S, GL_TEXTURE_WRAP_T}) glTexParameteri(GL_TEXTURE_2D, w, GL_CLAMP_TO_EDGE);
    } else {
        glBindTexture(GL_TEXTURE_2D, t.name);
    }
    t.format = p.format;
    glPixelStorei(GL_UNPACK_ROW_LENGTH, p.stride / 4);
    if (fresh) {
        t.width = p.width;
        t.height = p.height;
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, p.width, p.height, 0, GL_RGBA, GL_UNSIGNED_BYTE, p.data.data());
        return;
    }
    const std::int32_t x0 = std::clamp(d.x, 0, p.width), y0 = std::clamp(d.y, 0, p.height);
    const std::int32_t x1 = std::clamp(d.x + d.w, x0, p.width), y1 = std::clamp(d.y + d.h, y0, p.height);
    if (x1 == x0 || y1 == y0) return;
    const std::byte* at = p.data.data() + static_cast<std::ptrdiff_t>(y0) * p.stride + static_cast<std::ptrdiff_t>(x0) * 4;
    glTexSubImage2D(GL_TEXTURE_2D, 0, x0, y0, x1 - x0, y1 - y0, GL_RGBA, GL_UNSIGNED_BYTE, at);
}

void Gl::free(Texture& t) {
    if (t.name) glDeleteTextures(1, &t.name);
    t = {};
}

bool Gl::begin(EGLSurface s, int width, int height) {
    if (s == EGL_NO_SURFACE || !eglMakeCurrent(display_, s, s, context_)) return false;
    // never wait for the screen here: one hidden or slow window would hold up
    // every other. Clients are paced by their frame callbacks.
    eglSwapInterval(display_, 0);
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

void Gl::draw(const Texture& t, SourceRect s, RectF dst) {
    if (!t.name) return;
    if (s.whole()) s = {0, 0, static_cast<double>(t.width), static_cast<double>(t.height)};
    glBindTexture(GL_TEXTURE_2D, t.name);
    glUniform1i(u_kind_, 1 + static_cast<int>(t.format));
    glUniform4f(u_src_, static_cast<float>(s.x / t.width), static_cast<float>(s.y / t.height),
                static_cast<float>(s.w / t.width), static_cast<float>(s.h / t.height));
    quad(dst);
}

void Gl::fill(RectF dst, float r, float g, float b, float a) {
    glUniform1i(u_kind_, 0);
    glUniform4f(u_color_, r * a, g * a, b * a, a);
    quad(dst);
}

bool Gl::end(EGLSurface s) { return eglSwapBuffers(display_, s) == EGL_TRUE; }

}  // namespace lx::display
