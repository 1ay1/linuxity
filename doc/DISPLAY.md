# linuxity-display — guest GUI apps as native host windows

A Linux GUI program in a linuxity guest opens a window, and a real window
appears on the host: a Mac window on macOS, with a native title bar, Retina
pixels, Mission Control, Cmd-Tab, and the system clipboard. No VM, no
XQuartz, no VNC. This page explains how, and how it extends to Android and
Windows.

```
  guest (Linux)                                     host
  ─────────────                                     ────
  GTK / Qt / SDL / foot …                ┌────────────────────────────────┐
        │  libwayland-client             │        linuxity-display        │
        │                                │                                │
  $XDG_RUNTIME_DIR/wayland-0 ──AF_UNIX──▶│  wire/   bytes + fds ⇄ messages│
  (/run/user/UID, via the file           │  core/   the compositor        │
   namespace: a real host socket)        │            surfaces, xdg-shell,│
                                         │            seat, clipboard     │
        memfd pixels ──SCM_RIGHTS──────▶ │  ─── Host interface ─────────  │
        (MAP_SHARED, same pages)         │  hosts/cocoa    NSWindow+CALayer│
                                         │  hosts/headless PPM dumps, CI  │
                                         └────────────────────────────────┘
```

## Why a compositor, and why Wayland

The guest's apps need *a display server*. Rather than translate one (X11 to
Quartz, say), linuxity-display **is** one: a Wayland compositor that runs
natively on the host and whose "screen" is the host's window system. Each
toplevel becomes a host window; each popup a child window; each surface a
GPU layer. The compositor makes every decision a desktop compositor makes —
roles, configure sequences, popup placement, focus, input routing — and the
host just shows windows and reports input.

Wayland is the right protocol for this:

- it is per-window by design (no root window to fake), so "one app window
  = one host window" is the natural mapping;
- clients draw their own pixels into shared memory and pass the fd; the
  compositor never renders widgets;
- it is what GTK 3/4, Qt 5/6, SDL2/3, Electron, Firefox and every modern
  terminal speak natively. X11 apps run through Xwayland (a Wayland client
  like any other) — see *X11* below.

## What makes it work on linuxity

Two properties of linuxity's runtime carry the whole design:

1. **Guest AF_UNIX sockets are host sockets.** A guest `connect()` to
   `/run/user/1000/wayland-0` resolves through the file namespace to a host
   path. A native host process listening there is reachable by guest
   clients exactly as a Linux compositor is.
2. **Guest memory sharing is real.** A guest `memfd_create` is a host file;
   `MAP_SHARED` maps the same pages into the guest (macOS: the VM's IPA
   range is backed by the file); `SCM_RIGHTS` carries the fd to the host
   peer. So `wl_shm` works with no copies on the way in.

Both were checked end to end before any compositor code was written
(a guest wrote a memfd, passed it over a socket to a host process, and
each saw the other's writes).

## Source layout

| Path | What |
|------|------|
| `src/display/wire/` | the wire format: header, args, strings, arrays, fds (`wire.hpp`); a byte+fd transport (`channel.hpp`) |
| `src/display/protocol/` | **generated** tables for every interface (`tools/wayland-tables.py` from `third_party/wayland-protocols/*.xml`) |
| `src/display/core/server.*` | objects, clients, dispatch, `wl_display`, `wl_registry`, globals |
| `src/display/core/surface.cpp` | `wl_compositor`, `wl_surface`, `wl_region`, `wl_subsurface`, `wl_shm` |
| `src/display/core/shell.cpp` | `xdg_wm_base`, toplevels, popups, positioners, `xdg-decoration`, KDE's `server-decoration` |
| `src/display/core/seat.cpp` | pointer, keyboard, `wl_data_device` (clipboard) |
| `src/display/core/compositor.*` | globals, `wl_output`, frame pacing, host events |
| `src/display/core/host.hpp` | **the platform seam** |
| `src/display/core/host_registry.hpp` | the backends in this build, how one is chosen |
| `src/display/core/soft_compose.*` | a `Scene` as one image (any bitmap-backed host) |
| `src/display/hosts/cocoa/` | macOS |
| `src/display/hosts/headless/` | no screen; software-composites into PPM files (also the reference backend) |
| `src/display_attach.hpp` | linuxity's side: find or start a compositor, give the guest a socket |
| `tests/display/test_display.cpp` | a scripted Wayland client against the headless host |
| `tests/display/test_hosts.cpp` | every backend in the build against the Host contract |

## The Host seam

`core/host.hpp` is the only thing a new platform implements. Six members
are required; every other one has the default of a platform without that
feature, so a first backend can be small and grow:

```cpp
class Host {
    // required
    EventLoop& loop();                                  // the platform's run loop
    void attach(HostSink&);                             // where host-wide input goes
    std::vector<OutputInfo> outputs();                  // screens, scale, refresh
    std::unique_ptr<HostWindow> create_window(const WindowSpec&, WindowSink&);
    // optional (defaults: no native frames, US keymap, default cursor, no
    // clipboard, no bell, ...)
    bool native_frames() const; KeyboardInfo keyboard();
    void set_cursor(const CursorImage&); void set_cursor_shape(CursorShape);
    HostClipboard* clipboard(); void bell(); void set_has_windows(bool);
};
class HostWindow {
    // required
    void present(const Scene&);                         // layers of pixels
    Rect work_area() const;                             // for popup placement
    // optional (defaults: the request is ignored, as by a platform that
    // can't do it -- the core keeps the client's state consistent)
    void set_title(...); set_decorations(...); set_maximized(...); ...
    void begin_move(); void begin_resize(edges);        // client-side frames
};
```

Data flows one way each:

- **out**: a `Scene` per window — the view rectangle, the window geometry,
  and back-to-front `Layer`s (`Pixels` + logical rect + buffer scale). Pixels
  are immutable and shared: a host may wrap them without copying (Cocoa
  hands them to a `CGImage` that keeps them alive).
- **in**: `WindowSink` (configure, close, focus, pointer, scroll, output)
  per window and `HostSink` (keys as Linux evdev codes, modifiers, outputs
  and keyboard changed, app activation) for the whole host.

The core never sees an `NSWindow`, an `HWND`, or a `Surface` from
`android.view`; the hosts never see a Wayland object.

## Adding a host

A backend is a directory and one CMake call; nothing else in the tree
names a platform.

1. **`src/display/hosts/<name>/`**: subclass `Host` and `HostWindow`.
   Reuse what is portable before writing anything:
   - `make_poll_loop()` (`core/loop.hpp`) is a complete `EventLoop` for any
     POSIX host without a UI run loop of its own;
   - `soft_compose(scene, scale)` (`core/soft_compose.hpp`) turns a `Scene`
     into one premultiplied BGRA image -- all a bitmap-backed window needs
     (Android `ANativeWindow_lock`, a Win32 DIB, a framebuffer). Hand layers
     to a platform compositor instead (as Cocoa does with `CALayer`s) only
     when that pays;
   - keys go to the core as Linux **evdev** codes; translate the platform's
     scancodes once in a table, as `hosts/cocoa` does.
2. **Register it**: define, in one of its sources,
   ```cpp
   const lx::display::HostBackend& lx_display_host_<name>() {
       static const lx::display::HostBackend b{
           .name = "<name>", .summary = "...", .priority = 100,
           .available = [] () noexcept { return /* a GUI session is here */ true; },
           .create = [](const lx::display::HostConfig& c) { return make_<name>_host(c); },
       };
       return b;
   }
   ```
   `available()` must be cheap and side-effect free (no window, no app
   registration): `linuxity-display` asks every backend, then starts the
   highest-priority one that can run (`--host NAME` picks one; `--list-hosts`
   shows the choice). Platform knobs come in `HostConfig::params`
   (`--host-opt key=value`), so no command-line plumbing is needed.
3. **Build it**: in `src/display/CMakeLists.txt`,
   ```cmake
   lx_display_host(<name> SOURCES hosts/<name>/<name>_host.cpp
                          LIBRARIES <platform libs>
                          CONDITION ${ANDROID})
   ```
   The backend becomes its own static library and a line of the generated
   `host_list.inc`. linuxity itself learns that it now has a compositor
   that can show windows (`kOwnCompositor` in `src/display_attach.hpp`).
4. **Test it**: `test_display_hosts` runs the Host contract against every
   backend in the build that is available where it runs -- outputs, window
   creation, presenting, every optional request, the loop. The protocol
   tests (`test_display`) run on headless and need nothing from a new host.
   Add a platform test like `test_cocoa.mm` for what only the platform
   half can get wrong: coordinate flips, scale, IME.

Why a generated list and not self-registering static objects: registrars in
a static library are dropped by the linker when nothing references their
object file, and their order is unspecified. The list is explicit, ordered
by priority, and a missing backend is a link error, not a silent absence.

### macOS (hosts/cocoa)

- Every toplevel is a real titled `NSWindow`: system shadow and corner
  shape, edge resizing with the resize cursors, Sequoia tiling, Mission
  Control, minimize, native full screen. Apps that draw their own title bar
  (GTK's headerbar) get the same window with a transparent title bar and
  hidden buttons; the core shows only their window geometry and tells them
  their edges are tiled, so they draw no shadow or resize margins of their
  own (`Host::native_frames`). Apps that want a native title bar get one.
- Resizing is synchronized: while you drag an edge, each step configures
  the app and waits up to a frame for its new buffer before AppKit shows
  the frame, so content and frame move together.
- Popups (menus, tooltips, combo lists) are borderless child windows at
  popup level, so they track their parent.
- Mac shortcuts behave as on a Mac: Cmd-Q quits the app in front (closes
  its windows, which may ask to save), Cmd-W closes the window, Cmd-M
  minimizes, Cmd-H / Opt-Cmd-H hide, Ctrl-Cmd-F is full screen, Cmd-` and
  the Window menu cycle windows. Other Command shortcuts go to the app as
  Control (Cmd-C copies); in terminals (foot, GNOME Terminal, kitty, ...)
  Cmd-C/V/T/N become Ctrl+Shift+C/V/T/N, their copy/paste/new-tab/window,
  so Cmd-C copies instead of interrupting. `--command-is-super` keeps
  Command as Super instead.
- Every surface of a window's tree is a `CALayer`; Core Animation
  composites on the GPU. Unchanged surfaces keep their layer contents.
- An app's own title bar drags and resizes through `xdg_toplevel.move/resize`
  (a native window drag, an event-driven edge resize).
- Keys are sent as evdev codes from the hardware keycode, so the guest's XKB
  layout interprets them exactly as on Linux; the keymap's layout is chosen
  from the Mac's input source. **Command acts as Control** by default
  (Cmd-C copies in Linux apps); `--command-is-super` keeps it as Super.
- Scrolling: trackpads send `finger` axis events with stop, mice send
  `value120` detents.
- The pasteboard is two-way: a Linux app's copy lands on the Mac clipboard,
  a Mac copy is offered to the focused Linux app.
- Text fields get the Mac's input methods (Pinyin, Kotoeri, dead keys,
  press-and-hold accents) through `zwp_text_input_v3`; plain typing still
  arrives as keys, so shortcuts and the guest's layout are unchanged.
- Every surface is an IOSurface-backed layer, updated only where it changed.
- The server is an accessory app (no Dock icon) until it has a window.

### Android (planned)

An Android host is the same core with `hosts/android/`: an `Activity` per
toplevel (or a freeform-window `SurfaceView`), `ANativeWindow_lock` or a
`SurfaceControl` per layer, input from `MotionEvent`/`KeyEvent` (Android
key codes map to evdev the way Cocoa's do), `ClipboardManager`, the
`Choreographer` for frame pacing as the `EventLoop` timer. Android sockets
are a host capability (`kernel/socket_ns.hpp`): where filesystem binds are
refused, the compositor listens on the abstract name the guest's path maps
to, and nothing else changes.

### Windows (planned)

`hosts/win32/`: an `HWND` per toplevel, a DirectComposition visual (or a
layered window) per layer, `WM_INPUT`/scancodes to evdev, the Win32
clipboard, a message loop as the `EventLoop`. On Windows guest sockets and
memfds are linuxity's own objects, so `wire::Channel` (the only code that
touches `sendmsg`) is replaced by an in-process channel that passes those
objects as handles; the rest of the compositor is unchanged.

## How linuxity attaches a guest (display_attach.hpp)

On every run (`lx`, `linuxity run`, `__run`, instances):

1. `display.wayland = off`, or the user named a compositor for the guest
   (`-e WAYLAND_DISPLAY=...`, `[env]` in env.vibe) → nothing.
2. The host has a compositor (a Linux desktop: Hyprland, sway, GNOME, i4,
   whatever `$WAYLAND_DISPLAY` of the caller names) → use it. Its socket is
   mounted in the guest as `$XDG_RUNTIME_DIR/wayland-0`, by path, so it is
   still right after the compositor restarts; its Xwayland's socket
   (`$DISPLAY`) and `$XAUTHORITY` go in the same way. The host's own
   `WAYLAND_DISPLAY` is not handed on: it names a socket in the host's
   runtime directory, which the guest's is not.
3. Otherwise start `linuxity-display` once per user (detached, its own
   session), at `$TMPDIR/linuxity-display-UID/wayland/wayland-0`, and reuse
   it for every environment.

A session of a running instance gets the display of whoever asked for it
(`lx` says where it sits): an instance that came up with none, at boot or
over ssh, shows windows for a terminal on the desktop, and one started on
one desktop serves a caller on another (`/run/linuxity/seat/N`).

The guest gets the standard layout: `XDG_RUNTIME_DIR=/run/user/UID`, private
per environment and guest user and writable (dconf, dbus, pipewire put
sockets there), containing `wayland-0` (a hard link to the compositor's
socket). Toolkit hints are set only if absent: `GDK_BACKEND=wayland,x11`,
`QT_QPA_PLATFORM=wayland;xcb`, `SDL_VIDEODRIVER=wayland,x11`,
`MOZ_ENABLE_WAYLAND=1`, `ELECTRON_OZONE_PLATFORM_HINT=auto`. With
linuxity-display, `LIBGL_ALWAYS_SOFTWARE=1` as well: there is no GPU to
share, so GL apps render with Mesa's llvmpipe (JIT, multithreaded) into
`wl_shm` buffers.

What a desktop program counts on besides a display is there too, as a
booted machine would have made it:

- a session bus. An instance runs the image's own `dbus-daemon` at
  `$XDG_RUNTIME_DIR/bus` (the service `bus` in `linuxity svc`, as the login
  user) and sessions get `DBUS_SESSION_BUS_ADDRESS`. An image without
  dbus has none. On a Mac it is started when first asked for.
- `/etc/machine-id`. An image comes with it empty or missing; it is written
  at the first start, among the environment's changes, and is the guest's
  from then on.
- `/run/user/UID` is its user's, mode 0700 (dbus-daemon refuses any other).
- `/dev/full`, also where the host keeps its own from an app (Android):
  bubblewrap's `--dev` binds it, and GTK loads every image in such a
  sandbox (glycin).

All of it lives under one 0700 directory of the host user's: no other
account on the machine can reach the compositor, the windows, or the
clipboard.

## Protocol coverage

| Interface | Version | Notes |
|-----------|---------|-------|
| wl_compositor, wl_surface | 6 | damage (both kinds), buffer scale, offset, frame callbacks, input regions, enter/leave, preferred_buffer_scale |
| wl_subcompositor, wl_subsurface | 1 | sync/desync (staged frames), restacking |
| wl_shm | 1 | ARGB/XRGB/ABGR/XBGR 8888; damage-only copies, buffer released at once; SIGBUS-safe |
| wp_viewporter | 1 | crop and scale (fractional source rects) |
| wp_fractional_scale_v1 | 1 | exact scale in 120ths; integer clients round up |
| wp_single_pixel_buffer_v1 | 1 | solid colours with no memory |
| xdg_wm_base, xdg_surface, xdg_toplevel, xdg_popup, xdg_positioner | 6 | full configure/ack protocol, wm_capabilities, configure_bounds, popup grabs, reposition, flip/slide/resize constraints |
| zxdg_decoration_manager_v1 | 1 | native title bars unless the client draws its own |
| org_kde_kwin_server_decoration_manager | 1 | the same for GTK 3 and 4, which ask this way: a window without a header bar draws no title bar of its own |
| xdg_activation_v1 | 1 | focus with a fresh input serial, attention (Dock bounce) without |
| xdg_system_bell_v1 | 1 | the platform alert; attention when unfocused |
| zwp_idle_inhibit_manager_v1 | 1 | a player keeps the screen on while its window is looked at |
| linuxity_x11_v1 | 1 | an Xwayland's window is called what is on its screen, and asked to be large enough for it (see *X11*) |
| wl_seat, wl_pointer, wl_keyboard | 8 | XKB keymap by RMLVO, repeat info, axis_value120, axis_stop |
| wp_cursor_shape_v1 | 1 | the platform's own cursors |
| zwp_text_input_v3 | 1 | the host's input methods: IME composition, dead keys, press-and-hold |
| wl_data_device_manager | 3 | clipboard both ways with the host; drag and drop between Wayland apps, by pointer or finger, its picture drawn with the window it is over |
| zwp_primary_selection_v1 | 1 | select / middle-click paste between guest apps |
| wl_output, zxdg_output_manager_v1 | 4, 3 | one per screen, scale, refresh, logical geometry |
| wp_content_type_v1 | 1 | accepted (a hint) |

Next, in order of what apps notice: drag and drop between X11 and Wayland
apps, and with the host's own; `linux-dmabuf` (once a GPU path exists).

The core is held to [WLCS](https://github.com/canonical/wlcs), the Wayland
conformance suite: `sh tests/display/wlcs/run.sh` fetches, builds and runs it.
Of the 1001 tests for protocols we have, 993 pass; the other 8 are listed, each
with the reason, in `tests/display/wlcs/known`. The rest of the suite is for
protocols we don't offer (wl_shell, xdg-shell v6, screen capture, ...).

When an app misbehaves, `LINUXITY_DISPLAY_HIDE=iface,iface` (in the
server's environment) stops advertising protocols, to find the one it
trips on.

## How pixels move

A client draws into its shm buffer and commits with damage. The core keeps
one copy of each surface's content and copies **only the damaged rows**
into it, then releases the buffer at once (the client never waits on us).
The scene handed to the host names each layer's damage and a generation
counter; the bytes are only valid during `present()`. The Cocoa host keeps a
small pool of IOSurfaces per layer, each remembering what it lacks, and
copies just that into one the window server isn't reading -- Core Animation
composites IOSurfaces directly on the GPU. A blinking cursor in a terminal
moves a few hundred bytes per frame end to end; an unchanged surface moves
none.

## GPU

Compositing is on the GPU: every surface is an IOSurface-backed Core
Animation layer, updated only where it changed, composited by the window
server. What still runs on the CPU is the apps' own drawing: the guest has
no GPU device, so GL apps render with Mesa's llvmpipe and GTK4 with it or
cairo.

Giving guests the Mac's GPU is a project of its own, and the known-good
shape of it is Venus: Mesa's Vulkan driver in the guest speaks the
virtio-gpu protocol, linuxity would provide a `/dev/dri/renderD128` that
accepts the virtgpu ioctls (context, blob resources, execbuffer, fences)
and hands the command stream to virglrenderer's Venus renderer on the host,
which runs it on MoltenVK/Metal; OpenGL apps get it through Zink on top.
The hard parts are mapping host GPU memory (blobs) into the guest's address
space and fence/poll semantics. Results would come back as dmabufs, which
is when `linux-dmabuf` joins the protocol list.

## Known issues

- The Mac menu bar names the app "linuxity-display" and one Dock icon
  stands for every Linux app; per-app icons and Cmd-Tab entries need a
  process per app (planned: thin per-app presenter processes fed IOSurfaces).
- Mesa's llvmpipe is capped at two raster threads (`LP_NUM_THREADS=2`):
  with more, GTK4 apps intermittently crash at renderer start-up on macOS.
  A multi-vCPU memory race in the runtime is suspected; the mmap race found
  on the way is fixed (ProcessState::mmap_lock).
- gtk4-demo still crashes intermittently at start-up (heap corruption,
  not display-related; reproduces with the earlier compositor too).

## Android

`hosts/android/` is the one host that is not part of `linuxity-display`: only
an app's own process can own a Surface, so the app
([linuxity-app](https://github.com/1ay1/linuxity-app)) compiles the core and
this host into its library, and names the socket to environments with
`LINUXITY_DISPLAY_SOCKET`. The compositor runs on a thread of its own; the
app passes on what its views hear (`AndroidHost`) and is told what to show
(`AndroidApp`).

- **One Android task per toplevel**, with its card in Recents. Windows open
  maximized (`Host::initial_state`); one that can't be as small as the screen
  is shown smaller.
- **Dialogs and popups** are drawn over their window on the same surface: a
  dialog centred, with what is behind it dimmed. Back closes the menu, then
  the dialog, then leaves the app. While a dialog is up the window is called
  what the dialog is (it has no title bar to say it in).
- **Pixels** go from `wl_shm` to a GLES texture, only where damaged, and are
  composed by the GPU.
- **Touch** goes to an app as `wl_touch` if it takes it. For one that doesn't,
  or when the user prefers a trackpad with a cursor, `core/gestures.hpp`
  makes a pointer of it: tap, hold for the right button, drag, two-finger
  scroll, pinch to zoom. An app that does take touch gets a right click too
  where a finger was held still and the app opened nothing for it (`Hold`):
  GTK 3 has no long press, and its context menus could not be reached.
- **A keyboard or a turn of the phone** asks the app for a new size once.
  Until it answers (400 ms at most) its window keeps its scale and place;
  only one that can't be that small is shown smaller.
- **Typing** goes through `text-input-v3` where a text field has the focus,
  and as key presses elsewhere; characters the layout has no key for borrow
  a spare one (`Seat::type`).
- **Out of sight**, a window gets no frame callbacks, so apps stop drawing.
- **The bar** under a window is the window manager a phone has room for: the
  keyboard, touch or trackpad, the window's name (a tap lists every Linux
  window, to go to or to close, with the way back to the terminal and to the
  apps; a swipe along it goes to the next), the size of things and the whole
  screen, close.
- **X11 programs** are windows like the others: see *X11*.

## X11

X11 programs run under the environment's own **Xwayland**, a Wayland client
of the display like any other. Where the display is linuxity's (the app on a
phone, `linuxity-display` on a Mac), an instance runs `linuxity-x11`
(`src/guest/linuxity-x11.c`: one static binary, embedded in linuxity like the
bridge, a service of the instance called `x11`):

- It listens on the sockets of displays `:0` to `:7` and does nothing else.
  Each session of the environment gets the next `DISPLAY` in turn, so each
  program launched has an X screen, and so a host window, of its own.
- When a program connects it starts `Xwayland :N -listenfd ... -wm ...`,
  rootful: the X screen is one Wayland toplevel. No Xwayland in the
  environment: the connection is closed, the program says it found no
  display, and the app offers to install it (`LinuxApps.installX11Command`;
  Alpine needs `xkeyboard-config` with it).
- It is that screen's window manager, speaking X as it is on the wire (it
  links nothing): a program's window fills the screen and has no frame, a
  transient or fixed-size window keeps its size and is centred, the newest
  window has the keyboard, `_NET_WM_STATE_FULLSCREEN` and
  `_NET_ACTIVE_WINDOW` are honoured, and the screen turning or the keyboard
  coming up resizes them all. Menus and tooltips are the server's own
  business.
- It tells the compositor what is on the screen with `linuxity_x11_v1`
  (`third_party/wayland-protocols/linuxity-x11.xml`): the window's title, its
  class (the Android task is named and gets its icon by it) and the least
  size it can be drawn at. Asked for less than that (a desktop program on a
  phone), the compositor asks the server for a screen of the same shape that
  is large enough, and the host shows it smaller: the whole window is in
  view, and a pinch zooms in.
- Three seconds after its last window went, the server is stopped and the
  display is listened on again.

An abstract X socket name (`@/tmp/.X11-unix/X0`, which X clients try first)
is the host's, and every other environment's: where an instance has displays
of its own, that name means the socket in its own `/tmp`
(`kernel::own_x11`, `do_sockaddr_un`).

On a desktop whose own compositor is used, its Xwayland is what the guest
sees and none of this runs.

## Running and debugging

```sh
lx @ubuntu gtk4-demo               # starts linuxity-display if needed
linuxity config ubuntu display.wayland off      # opt out per environment

linuxity-display --verbose --socket /tmp/w.sock       # by hand, logging
linuxity-display --dump /tmp/frames --socket /tmp/w.sock   # headless, PPM per present
lx @ubuntu -e WAYLAND_DISPLAY=/tmp/w.sock -v /tmp:/tmp foot
```

The server logs to `$TMPDIR/linuxity-display-UID.log`. `WAYLAND_DEBUG=1`
in the guest shows the client's side of the conversation.
