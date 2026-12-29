cmake_minimum_required(VERSION 3.28)
project(linuxity
    VERSION 0.1.0
    DESCRIPTION "A portable, type-theoretic implementation of the Linux userspace ABI"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# There are no modules here. Scanning for them preprocessed every file twice,
# and the -fmodules-ts it adds makes ccache give up on every compile.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
if(NOT CMAKE_CXX_COMPILER_LAUNCHER)
    find_program(LX_CCACHE ccache)
    if(LX_CCACHE)
        set(CMAKE_C_COMPILER_LAUNCHER ${LX_CCACHE})
        set(CMAKE_CXX_COMPILER_LAUNCHER ${LX_CCACHE})
    endif()
endif()

# Default to an OPTIMIZED build. linuxity is a runtime: every guest syscall
# runs through this code, so a Debug default made everything ~35% slower
# per syscall and doubled process startup (measured: getpid 1.47 -> 1.02 us,
# screenfetch 1.45 -> 0.78 s). RelWithDebInfo keeps symbols for sample(1)
# and crash reports. Pass -DCMAKE_BUILD_TYPE=Debug to develop.
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "" FORCE)
endif()
set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "-O2 -g -DNDEBUG" CACHE STRING "" FORCE)

if(MSVC)
    # The GCC/Clang warning set below has no MSVC spelling; /W4 is the
    # nearest equivalent, and /Zc:preprocessor is needed for a conforming
    # preprocessor (the WHP headers rely on it).
    add_compile_options(/W4 /permissive- /Zc:preprocessor /EHsc)
else()
    add_compile_options(
        -Wall -Wextra -Wpedantic
        -Wshadow -Wconversion -Wsign-conversion
        $<$<COMPILE_LANGUAGE:CXX>:-Wnon-virtual-dtor>
        $<$<COMPILE_LANGUAGE:CXX>:-Wold-style-cast>
        $<$<COMPILE_LANGUAGE:CXX>:-Woverloaded-virtual>
        $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>)
endif()

# ---- Sanitizers (opt-in: -DLX_SANITIZE=address,undefined) ----------------
#
# Off by default because the live guest tests drive ptrace and read another
# process's memory, which ASan's bookkeeping slows down -- but this codebase
# is exactly the kind that hides UB. It pokes guest memory through
# PTRACE_PEEKDATA, writes raw ABI structs into another address space, and
# hand-manages an fd table and an interval map. A warning flag cannot see any
# of that; a sanitizer can.
#
# `undefined` matters as much as `address` here: abi/wire does a lot of
# shifting and masking on guest values, and a signed shift or a misaligned
# load is precisely the fault that works on x86-64 and breaks on aarch64.
set(LX_SANITIZE "" CACHE STRING
    "Comma-separated -fsanitize list, e.g. address,undefined")
if(LX_SANITIZE AND NOT MSVC)
    message(STATUS "linuxity: sanitizers enabled (${LX_SANITIZE})")
    add_compile_options(-fsanitize=${LX_SANITIZE} -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=${LX_SANITIZE})
endif()

# ---- The runtime core: host-agnostic Linux ABI ---------------------------
add_library(linuxity_core INTERFACE)
target_include_directories(linuxity_core INTERFACE ${CMAKE_SOURCE_DIR}/include)
target_compile_features(linuxity_core INTERFACE cxx_std_23)

# ---- libvibe: the parser for env.vibe (vendored single header, MIT) -------
enable_language(C)
add_library(linuxity_vibe STATIC third_party/vibe/vibe_impl.c)
target_include_directories(linuxity_vibe PUBLIC ${CMAKE_SOURCE_DIR}/third_party/vibe)
set_target_properties(linuxity_vibe PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
# third-party code: our C++ warning set doesn't apply to it
target_compile_options(linuxity_vibe PRIVATE -w)
target_link_libraries(linuxity_core INTERFACE linuxity_vibe)

# ---- XZ Embedded: the .xz decoder for images (vendored, 0BSD) --------------
# Most distributions publish their root filesystems as .tar.xz, and a phone
# has no `xz` to hand them to: env/archive.hpp decodes them itself with this.
if(NOT WIN32)
    add_library(linuxity_xz STATIC
        third_party/xz-embedded/xz_crc32.c third_party/xz-embedded/xz_crc64.c
        third_party/xz-embedded/xz_sha256.c third_party/xz-embedded/xz_dec_stream.c
        third_party/xz-embedded/xz_dec_lzma2.c third_party/xz-embedded/xz_dec_bcj.c)
    target_include_directories(linuxity_xz PUBLIC ${CMAKE_SOURCE_DIR}/third_party/xz-embedded)
    # every integrity check an .xz may carry, streams one after another (xz -T,
    # pixz), and the filters distributions' own tools may have applied
    target_compile_definitions(linuxity_xz PUBLIC XZ_DEC_CONCATENATED XZ_USE_CRC64 XZ_USE_SHA256
        PRIVATE XZ_DEC_X86 XZ_DEC_ARM XZ_DEC_ARMTHUMB XZ_DEC_ARM64 XZ_DEC_RISCV XZ_DEC_POWERPC XZ_DEC_IA64 XZ_DEC_SPARC)
    set_target_properties(linuxity_xz PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
    target_compile_options(linuxity_xz PRIVATE -w -O2)
endif()

# ---- Win32: the host calls the UCRT lacks (host/win_posix.hpp, entropy) ----
# Declared in headers, implemented here, so <windows.h> -- and the `near`,
# `far` and `interface` macros it defines -- never reaches a portable header.
# Every consumer of the core gets it, as every consumer on a POSIX host gets
# libc.
if(WIN32)
    add_library(linuxity_win_host STATIC
        src/host/win_posix.cpp
        src/host/win_symlink.cpp
        src/host/win_entropy.cpp
        src/host/win_dns.cpp)
    target_include_directories(linuxity_win_host PUBLIC ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(linuxity_win_host PUBLIC cxx_std_23)
    target_link_libraries(linuxity_core INTERFACE linuxity_win_host)
    # Winsock for guest sockets (runtime/windows/net.hpp), the IP helper for
    # the host's DNS servers (host/dns_servers.hpp).
    target_link_libraries(linuxity_win_host PUBLIC ws2_32 iphlpapi)
endif()

# ---- The one entry point -------------------------------------------------
# One linuxity, one main(): src/main.cpp is the command line on every host
# (flags, usage, verbs), src/cli.cpp the environment verbs on the POSIX ones,
# and src/run_<host>.cpp the ONLY per-host part -- how a guest runs
# (src/host_run.hpp is the seam).
set(LX_MAIN_SOURCES src/main.cpp)
set(LX_MAIN_LIBS linuxity_core)
set_source_files_properties(src/cli.cpp PROPERTIES
    COMPILE_DEFINITIONS LINUXITY_VERSION="${PROJECT_VERSION}")
if(NOT WIN32)
    list(APPEND LX_MAIN_SOURCES src/cli.cpp)
    list(APPEND LX_MAIN_LIBS z linuxity_xz)   # env import/export (archive.hpp)
endif()

# ---- Host backends -------------------------------------------------------
# The core above is header-only and host-agnostic. The executable needs a
# trap backend; today those are ptrace (Linux), Hypervisor.framework
# (macOS/arm64) and WHP (Windows/x86-64).
#
# ANDROID IS A PTRACE HOST. The NDK sets CMAKE_SYSTEM_NAME to "Android", not
# "Linux", so matching only "Linux" silently defined no `linuxity` target at
# all -- the build succeeded and produced nothing, which is a worse failure
# than an error. Android has the same kernel, the same ptrace ABI and the same
# seccomp; what differs (bionic vs glibc, no /etc/resolv.conf, SELinux policy)
# is handled behind the seams in runtime/ and kernel/, not here.
#
# One list, so a new Linux-ABI platform is one entry rather than a condition
# repeated per target.
set(LX_PTRACE_HOSTS Linux Android)
if(CMAKE_SYSTEM_NAME IN_LIST LX_PTRACE_HOSTS)
    add_subdirectory(src/host)
    # The guest side of the host bridge: static, so it runs in any distro.
    # It's embedded in linuxity (one file to ship); an instance writes it out
    # and puts it on the guest's PATH as xdg-open, wl-copy, notify-send.
    add_executable(linuxity-bridge src/guest/linuxity-bridge.c)
    # A GUEST binary: the host's LX_SANITIZE must not reach it. ASan cannot
    # link -static at all (the sanitizers job died here), and its runtime
    # would be the wrong thing inside a guest anyway. Same as the in-guest
    # blob below.
    target_compile_options(linuxity-bridge PRIVATE -O2 -w -fno-sanitize=all)
    target_link_options(linuxity-bridge PRIVATE -static -fno-sanitize=all)
    set_target_properties(linuxity-bridge PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    enable_language(ASM)
    set(LX_BRIDGE_BIN ${CMAKE_BINARY_DIR}/linuxity-bridge)
    file(WRITE ${CMAKE_BINARY_DIR}/bridge_blob.S
        ".section .rodata\n.balign 16\n.global lx_bridge_blob\nlx_bridge_blob:\n"
        ".incbin \"${LX_BRIDGE_BIN}\"\n.global lx_bridge_blob_end\nlx_bridge_blob_end:\n"
        ".section .note.GNU-stack,\"\",%progbits\n")
    set_source_files_properties(${CMAKE_BINARY_DIR}/bridge_blob.S PROPERTIES OBJECT_DEPENDS ${LX_BRIDGE_BIN})

    # X11 programs where the display is Wayland: starts the environment's
    # Xwayland when one connects, and is its window manager. Static and
    # embedded, like the bridge.
    add_executable(linuxity-x11 src/guest/linuxity-x11.c)
    target_compile_options(linuxity-x11 PRIVATE -O2 -fno-sanitize=all)
    target_link_options(linuxity-x11 PRIVATE -static -fno-sanitize=all)
    set_target_properties(linuxity-x11 PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    set(LX_X11_BIN ${CMAKE_BINARY_DIR}/linuxity-x11)
    file(WRITE ${CMAKE_BINARY_DIR}/x11_blob.S
        ".section .rodata\n.balign 16\n.global lx_x11_blob\nlx_x11_blob:\n"
        ".incbin \"${LX_X11_BIN}\"\n.global lx_x11_blob_end\nlx_x11_blob_end:\n"
        ".section .note.GNU-stack,\"\",%progbits\n")
    set_source_files_properties(${CMAKE_BINARY_DIR}/x11_blob.S PROPERTIES OBJECT_DEPENDS ${LX_X11_BIN})

    # What an Android app hands the kernel to exec in place of a guest program
    # (host/exec_stub.hpp). Named as a library because an APK only installs
    # those; a guest-side binary, so no sanitizer here either.
    add_executable(linuxity_exec src/guest/linuxity-exec.c)
    target_include_directories(linuxity_exec PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_options(linuxity_exec PRIVATE -O2 -fPIE -ffreestanding -fno-builtin -fno-stack-protector
        -fno-asynchronous-unwind-tables -fvisibility=hidden -fno-sanitize=all -U_FORTIFY_SOURCE)
    target_link_options(linuxity_exec PRIVATE -nostdlib -static-pie -fno-sanitize=all
        -Wl,--build-id=none -Wl,-z,noexecstack -Wl,-z,max-page-size=16384)
    set_target_properties(linuxity_exec PROPERTIES
        PREFIX lib SUFFIX .so RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/exec-stub)

    # the in-guest handler (src/inguest): freestanding, position
    # independent, linked flat with no relocations, embedded like the bridge.
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
        set(LX_IG_ENTRY ${CMAKE_SOURCE_DIR}/src/inguest/entry_x86_64.S)
        set(LX_IG_ARCH_FLAGS -fcf-protection=none)
    else()
        set(LX_IG_ENTRY ${CMAKE_SOURCE_DIR}/src/inguest/entry_aarch64.S)
        set(LX_IG_ARCH_FLAGS -mno-outline-atomics)
    endif()
    # clang takes small functions in far more readily than gcc: 79 KB on x86-64,
    # and there are 64 (LX_IG_CODE_MAX)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        list(APPEND LX_IG_ARCH_FLAGS "SHELL:-mllvm -inline-threshold=100")
    endif()
    add_library(linuxity_ig_objs OBJECT src/inguest/handler.c ${LX_IG_ENTRY})
    target_include_directories(linuxity_ig_objs PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_options(linuxity_ig_objs PRIVATE
        $<$<COMPILE_LANGUAGE:C>:-O2 -fPIC -ffreestanding -fno-builtin -fno-stack-protector
            -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-jump-tables
            -mgeneral-regs-only -fno-sanitize=all -U_FORTIFY_SOURCE ${LX_IG_ARCH_FLAGS} -w>)
    set(LX_IG_ELF ${CMAKE_BINARY_DIR}/linuxity-inguest.elf)
    set(LX_IG_BIN ${CMAKE_BINARY_DIR}/linuxity-inguest.bin)
    if(CMAKE_C_COMPILER_TARGET)
        set(LX_IG_TARGET --target=${CMAKE_C_COMPILER_TARGET})
    endif()
    add_custom_command(OUTPUT ${LX_IG_BIN}
        COMMAND ${CMAKE_C_COMPILER} ${LX_IG_TARGET} -nostdlib -static -fno-sanitize=all
            -Wl,-T,${CMAKE_SOURCE_DIR}/src/inguest/blob.ld -Wl,--no-dynamic-linker -Wl,--no-undefined
            -Wl,--build-id=none -o ${LX_IG_ELF} $<TARGET_OBJECTS:linuxity_ig_objs>
        # No object may address anything through a GOT: that needs a runtime
        # relocation the flat blob never gets (see src/inguest/blob.ld).
        COMMAND sh ${CMAKE_SOURCE_DIR}/src/inguest/no_got.sh ${CMAKE_OBJDUMP} $<TARGET_OBJECTS:linuxity_ig_objs>
        COMMAND ${CMAKE_OBJCOPY} -O binary ${LX_IG_ELF} ${LX_IG_BIN}
        DEPENDS linuxity_ig_objs $<TARGET_OBJECTS:linuxity_ig_objs> ${CMAKE_SOURCE_DIR}/src/inguest/blob.ld
        COMMAND_EXPAND_LISTS VERBATIM)
    add_custom_target(linuxity-inguest DEPENDS ${LX_IG_BIN})
    file(WRITE ${CMAKE_BINARY_DIR}/inguest_blob.S
        ".section .rodata\n.balign 16\n.global lx_inguest_blob\nlx_inguest_blob:\n"
        ".incbin \"${LX_IG_BIN}\"\n.global lx_inguest_blob_end\nlx_inguest_blob_end:\n"
        ".section .note.GNU-stack,\"\",%progbits\n")
    set_source_files_properties(${CMAKE_BINARY_DIR}/inguest_blob.S PROPERTIES OBJECT_DEPENDS ${LX_IG_BIN})

    # The engine, one file per half so they compile side by side; the live
    # tests link the same objects.
    add_library(linuxity_engine STATIC src/engine/syscalls.cpp src/engine/cpu.cpp)
    target_include_directories(linuxity_engine PUBLIC src)
    target_link_libraries(linuxity_engine PUBLIC linuxity_core)

    add_executable(linuxity ${LX_MAIN_SOURCES} src/run_linux.cpp
                            ${CMAKE_BINARY_DIR}/bridge_blob.S ${CMAKE_BINARY_DIR}/x11_blob.S
                            ${CMAKE_BINARY_DIR}/inguest_blob.S)
    target_link_libraries(linuxity PRIVATE ${LX_MAIN_LIBS} linuxity_engine linuxity_host)
    # Every guest exec re-runs nothing of ours, but every linuxity run does:
    # resolving symbols against a shared libstdc++ was 0.7ms of a 0.9ms
    # start. Linked in, it is a few hundred relative relocations.
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND NOT ANDROID)
        target_link_options(linuxity PRIVATE -static-libstdc++ -static-libgcc)
    endif()
    add_dependencies(linuxity linuxity-bridge linuxity-x11 linuxity-inguest)
elseif(APPLE AND CMAKE_SYSTEM_PROCESSOR STREQUAL "arm64")
    # macOS: the Hypervisor.framework backend. hv_vm_create is entitlement-
    # gated, so sign ad-hoc with com.apple.security.hypervisor after linking.
    add_executable(linuxity ${LX_MAIN_SOURCES} src/run_darwin.cpp)
    target_link_libraries(linuxity PRIVATE ${LX_MAIN_LIBS} "-framework Hypervisor")
    add_custom_command(TARGET linuxity POST_BUILD
        COMMAND codesign -s - --entitlements
                ${CMAKE_SOURCE_DIR}/tests/hypervisor.entitlements
                -f $<TARGET_FILE:linuxity>
        COMMENT "Signing linuxity with the hypervisor entitlement"
        VERBATIM)
elseif(WIN32 AND CMAKE_SIZEOF_VOID_P EQUAL 8)
    # Windows: the WHP backend. Guest syscalls are intercepted by clearing
    # IA32_EFER.SCE (so `syscall` raises #UD) and routing vector 6 to the host
    # through the partition's ExceptionExitBitmap -- no guest kernel needed.
    #
    # WinHvPlatform.dll is resolved at RUNTIME (see runtime/windows/api.hpp), NOT
    # linked, so the binary still starts on a machine where the "Windows
    # Hypervisor Platform" feature is off and can print a real diagnostic
    # instead of dying in the loader with 0xC0000135.
    add_executable(linuxity ${LX_MAIN_SOURCES} src/run_windows.cpp)
    target_link_libraries(linuxity PRIVATE ${LX_MAIN_LIBS})
    # The same reasoning for the toolchain runtime: a MinGW build otherwise
    # needs libstdc++-6.dll, libgcc_s_seh-1.dll and libwinpthread-1.dll on
    # PATH, and without them Windows refuses to start it (0xC0000135). From
    # PowerShell that refusal prints NOTHING -- `linuxity new` looked like it
    # ran and did nothing. Linked in, the exe runs from anywhere.
    if(MINGW)
        target_link_options(linuxity PRIVATE -static)
    endif()
    message(STATUS "linuxity: WHP backend (Windows x86-64); "
                   "WinHvPlatform.dll is loaded on demand at runtime")
else()
    message(STATUS "linuxity: no trap backend for ${CMAKE_SYSTEM_NAME} yet; "
                   "building the portable core + tests only")
endif()

# `lx` is linuxity under another name: argv[0] picks the front door.
if(TARGET linuxity AND NOT WIN32)
    add_custom_command(TARGET linuxity POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E create_symlink linuxity ${CMAKE_BINARY_DIR}/lx
        VERBATIM)
    include(GNUInstallDirs)
    install(TARGETS linuxity RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(CODE "execute_process(COMMAND ${CMAKE_COMMAND} -E create_symlink linuxity
        \$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/lx)")
endif()

# ---- Tests ---------------------------------------------------------------
enable_testing()

# ---- The display server ------------------------------------------------------
# Guest GUI apps as native host windows (src/display/). POSIX hosts for now.
option(LX_DISPLAY "Build linuxity-display, the native Wayland compositor" ON)
if(LX_DISPLAY AND NOT WIN32)
    include(GNUInstallDirs)
    add_subdirectory(src/display)
    if(TARGET linuxity)
        add_dependencies(linuxity linuxity-display)
        # whether our compositor can show windows here: any backend besides
        # headless (src/display_attach.hpp), straight from the backend list
        set(_native ${LX_DISPLAY_HOSTS})
        list(REMOVE_ITEM _native headless)
        if(_native)
            target_compile_definitions(linuxity PRIVATE LX_DISPLAY_NATIVE_HOST=1)
        endif()
    endif()
endif()

add_subdirectory(tests)
