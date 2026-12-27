// android/native_window.h, for test_android_host off Android: the host only
// ever gives a window back.
#pragma once
struct ANativeWindow;
inline void ANativeWindow_release(ANativeWindow*) {}
