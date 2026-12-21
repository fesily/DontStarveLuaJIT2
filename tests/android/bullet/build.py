#!/usr/bin/env python3
"""Build a Bullet 2.82 full-replacement preload for DST Android 2.3.1.

Compiles 3rd/bullet282 with the selected feature profile (stock by default)
for aarch64-linux-android21, links it with bullet_full_replace.cc, and emits
bullet_symbols.inc mapping the module's exported Bullet symbols to ELF offsets.
The module's constructor redirects libDontStarve's Bullet PLT/GOT slots,
data relocations and vtable function words to the module.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
DEFAULT_SOURCE = REPO / "3rd" / "bullet282"
DEFAULT_OUTPUT = REPO / "builds" / "android-bullet282-stock"
DEFAULT_CONTRACTS = REPO / "builds" / "sdk-android" / "android-contracts"
WRAPPER_SRC = HERE / "bullet_full_replace.cc"

# Fork-only files; not part of the stock upstream build.
EXCLUDED_SOURCES = {
    "btDbvtBulk282.cpp",
    "btNewPairs282.cpp",
    "btParallelNarrowphase.cpp",
    "btParallelIslandSolver.cpp",
}
PARALLEL_SOURCES = {
    "btParallelNarrowphase.cpp",
    "btParallelIslandSolver.cpp",
}
PARALLEL_DEFINES = [
    "-DBULLET282_PARALLEL=1",
    "-DBULLET282_PARALLEL_INTEGRATION=1",
    "-DBULLET282_PARALLEL_NARROWPHASE=1",
    "-DBULLET282_PARALLEL_ISLANDS=1",
]
MOTION_PROFILES = ("dst_direct", "dst_motion")
PAIR_CACHE = ("SINGLE_CHILD", "COMPOUND_LEAF", "PAIR_CACHE")
COLLISION_VARIANTS = {
    "single_child": ("SINGLE_CHILD",),
    "compound_leaf": ("SINGLE_CHILD", "COMPOUND_LEAF"),
    "pair_cache": PAIR_CACHE,
    **{name: PAIR_CACHE for name in MOTION_PROFILES},
    "neon_capsule": ("NEON_CAPSULE",),
    "combined": ("SINGLE_CHILD", "NEON_CAPSULE"),
}


def find_lld() -> str:
    candidates = [
        shutil.which("ld.lld"),
        "/opt/homebrew/opt/llvm@16/bin/ld.lld",
        "/opt/homebrew/opt/llvm@17/bin/ld.lld",
        "/opt/homebrew/opt/llvm/bin/ld.lld",
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    raise SystemExit("ld.lld not found")


def write_minimal_headers(directory: Path, parallel: bool = False) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    headers = {
        "cstddef": "#pragma once\n#include <stddef.h>\nnamespace std { using size_t = __SIZE_TYPE__; using ptrdiff_t = __PTRDIFF_TYPE__; }\nusing std::size_t;\n#define offsetof(T,m) __builtin_offsetof(T,m)\n",
        "stddef.h": "#pragma once\ntypedef __SIZE_TYPE__ size_t;\ntypedef __PTRDIFF_TYPE__ ptrdiff_t;\n#define NULL 0\n#define offsetof(T,m) __builtin_offsetof(T,m)\n",
        "stdint.h": "#pragma once\ntypedef signed char int8_t; typedef unsigned char uint8_t; typedef short int16_t; typedef unsigned short uint16_t; typedef int int32_t; typedef unsigned int uint32_t; typedef long long int64_t; typedef unsigned long long uint64_t; typedef long intptr_t; typedef unsigned long uintptr_t;\n",
        "cstdint": "#pragma once\n#include <stdint.h>\nnamespace std { using ::int8_t; using ::uint8_t; using ::int16_t; using ::uint16_t; using ::int32_t; using ::uint32_t; using ::int64_t; using ::uint64_t; using ::intptr_t; using ::uintptr_t; }\n",
        "float.h": "#pragma once\n#define FLT_MAX __FLT_MAX__\n#define FLT_MIN __FLT_MIN__\n#define FLT_EPSILON __FLT_EPSILON__\n#define DBL_MAX __DBL_MAX__\n#define DBL_MIN __DBL_MIN__\n#define DBL_EPSILON __DBL_EPSILON__\n",
        "limits.h": "#pragma once\n#define INT_MAX 2147483647\n#define INT_MIN (-2147483647-1)\n#define UINT_MAX 4294967295u\n#define SHRT_MAX 32767\n#define CHAR_BIT 8\n",
        "assert.h": "#pragma once\n#define assert(x) ((void)0)\n",
        "stdio.h": "#pragma once\nextern \"C\" { int printf(const char*, ...); int sprintf(char*, const char*, ...); int fprintf(void*, const char*, ...); extern void* stderr; }\n",
        "cstdio": "#pragma once\n#include <stdio.h>\n",
        "string.h": "#pragma once\n#include <stddef.h>\nextern \"C\" { void *memcpy(void *, const void *, size_t); void *memmove(void *, const void *, size_t); void *memset(void *, int, size_t); int memcmp(const void *, const void *, size_t); size_t strlen(const char *); int strcmp(const char *, const char *); int strncmp(const char *, const char *, size_t); char *strcpy(char *, const char *); char *strncpy(char *, const char *, size_t); char *strcat(char *, const char *); }\n",
        "cstring": "#pragma once\n#include <string.h>\nnamespace std { using ::memcpy; using ::memmove; using ::memset; using ::memcmp; using ::strlen; using ::strcmp; using ::strncmp; }\n",
        "memory.h": "#pragma once\n#include <string.h>\n",
        "stdlib.h": "#pragma once\n#include <stddef.h>\nextern \"C\" { void *malloc(size_t); void free(void *); void *calloc(size_t, size_t); void *realloc(void *, size_t); void abort(void); int rand(void); void srand(unsigned); int abs(int); long labs(long); double strtod(const char*, char**); int atoi(const char*); }\n",
        "cstdlib": "#pragma once\n#include <stdlib.h>\nnamespace std { using ::malloc; using ::free; using ::calloc; using ::realloc; using ::abort; using ::abs; }\n",
        "math.h": "#pragma once\n#define HUGE_VAL __builtin_huge_val()\n#define HUGE_VALF __builtin_huge_valf()\n#define INFINITY __builtin_inff()\n#define NAN __builtin_nanf(\"\")\nextern \"C\" { double sqrt(double); float sqrtf(float); double fabs(double); float fabsf(float); float cosf(float); float sinf(float); float tanf(float); double cos(double); double sin(double); double tan(double); float acosf(float); float asinf(float); float atanf(float); float atan2f(float,float); float expf(float); float logf(float); float powf(float,float); float fmodf(float,float); double acos(double); double asin(double); double atan(double); double atan2(double,double); double exp(double); double log(double); double pow(double,double); double fmod(double,double); double floor(double); double ceil(double); float floorf(float); float ceilf(float); }\n",
        "cmath": "#pragma once\n#include <math.h>\nnamespace std { using ::sqrt; using ::sqrtf; using ::fabs; using ::fabsf; using ::floor; using ::ceil; using ::fmod; using ::sin; using ::cos; using ::tan; }\n",
        "new": "#pragma once\n#include <stddef.h>\nextern \"C\" void* malloc(size_t); extern \"C\" void free(void*);\nstruct nothrow_t {};\nnamespace std { extern const nothrow_t nothrow; }\ninline void* operator new(size_t n) { return malloc(n); }\ninline void* operator new[](size_t n) { return malloc(n); }\ninline void* operator new(size_t n, const nothrow_t&) noexcept { return malloc(n); }\ninline void* operator new[](size_t n, const nothrow_t&) noexcept { return malloc(n); }\ninline void operator delete(void* p) noexcept { free(p); }\ninline void operator delete[](void* p) noexcept { free(p); }\ninline void operator delete(void* p, size_t) noexcept { free(p); }\ninline void operator delete[](void* p, size_t) noexcept { free(p); }\ninline void* operator new(size_t, void* p) noexcept { return p; }\ninline void* operator new[](size_t, void* p) noexcept { return p; }\ninline void operator delete(void*, void*) noexcept {}\ninline void operator delete[](void*, void*) noexcept {}\n",
        "typeinfo": "#pragma once\nnamespace std {\nclass type_info {\npublic:\n    virtual ~type_info();\n    const char* name() const { return __name; }\n    bool operator==(const type_info& rhs) const {\n        const char* a = __name; const char* b = rhs.__name;\n        while (*a && *a == *b) { ++a; ++b; }\n        return *a == *b;\n    }\n    bool operator!=(const type_info& rhs) const { return !(*this == rhs); }\nprivate:\n    const char* __name;\n    type_info(const type_info&);\n    type_info& operator=(const type_info&);\n};\n}\n",
        "type_traits": "#pragma once\n#include <cstddef>\nnamespace std { template<class T, T v> struct integral_constant { static constexpr T value = v; }; using true_type = integral_constant<bool,true>; using false_type = integral_constant<bool,false>; template<class T> struct is_integral : false_type {}; template<> struct is_integral<int> : true_type {}; }\n",
        "memory": "#pragma once\nnamespace std { template<class T> struct default_delete { void operator()(T* p) const { delete p; } }; template<class T, class D = default_delete<T>> class unique_ptr { T* p_; public: explicit unique_ptr(T* p = nullptr) : p_(p) {} ~unique_ptr() { if (p_) D()(p_); } unique_ptr(const unique_ptr&) = delete; unique_ptr& operator=(const unique_ptr&) = delete; unique_ptr(unique_ptr&& o) : p_(o.p_) { o.p_ = nullptr; } unique_ptr& operator=(unique_ptr&& o) { if (this != &o) { if (p_) D()(p_); p_ = o.p_; o.p_ = nullptr; } return *this; } T* get() const { return p_; } T* release() { T* t = p_; p_ = nullptr; return t; } T& operator*() const { return *p_; } T* operator->() const { return p_; } explicit operator bool() const { return p_ != nullptr; } }; template<class T> unique_ptr<T[]> make_unique() = delete; }\n",
        "limits": "#pragma once\n#include <limits.h>\n",
        "atomic": """#pragma once
namespace std {
enum memory_order { memory_order_relaxed, memory_order_consume, memory_order_acquire,
                    memory_order_release, memory_order_acq_rel, memory_order_seq_cst };
template<class T> class atomic {
    T value_;
public:
    constexpr atomic(T value) : value_(value) {}
    T load(memory_order order = memory_order_seq_cst) const { return __atomic_load_n(&value_, order); }
    void store(T value, memory_order order = memory_order_seq_cst) { __atomic_store_n(&value_, value, order); }
    T fetch_add(T delta, memory_order order = memory_order_seq_cst) {
        return __atomic_fetch_add(&value_, delta, order);
    }
    T operator++() { return fetch_add(1) + 1; }
    T operator++(int) { return fetch_add(1); }
    operator T() const { return load(); }
};
}
""",
        "array": "#pragma once\n#include <cstddef>\nnamespace std {\ntemplate<class T, size_t N> class array {\npublic:\n    T v_[N];\n    T& operator[](size_t i) { return v_[i]; }\n    const T& operator[](size_t i) const { return v_[i]; }\n    T* begin() { return v_; }\n    T* end() { return v_ + N; }\n    const T* begin() const { return v_; }\n    const T* end() const { return v_ + N; }\n    size_t size() const { return N; }\n};\n}\n",
        "numeric": "#pragma once\nnamespace std {\ntemplate<class It, class T> void iota(It first, It last, T value) { for (; first != last; ++first, ++value) *first = value; }\n}\n",
        "algorithm": "#pragma once\nnamespace std {\ntemplate<class It> It max_element(It first, It last) { if (first == last) return last; It best = first; for (++first; first != last; ++first) if (*first > *best) best = first; return best; }\ntemplate<class It> It min_element(It first, It last) { if (first == last) return last; It best = first; for (++first; first != last; ++first) if (*first < *best) best = first; return best; }\ntemplate<class It, class Cmp> void sort(It first, It last, Cmp cmp) { for (It i = first; i != last; ++i) for (It j = i; j != first && cmp(*j, *(j - 1)); --j) { auto tmp = *j; *j = *(j - 1); *(j - 1) = tmp; } }\n}\n",
        "memory": "#pragma once\n#include <new>\nnamespace std {\ntemplate<class T> class unique_ptr {\n    T* ptr_;\npublic:\n    unique_ptr() : ptr_(nullptr) {}\n    explicit unique_ptr(T* p) : ptr_(p) {}\n    ~unique_ptr() { delete ptr_; }\n    unique_ptr(const unique_ptr&) = delete;\n    unique_ptr& operator=(const unique_ptr&) = delete;\n    unique_ptr(unique_ptr&& other) : ptr_(other.ptr_) { other.ptr_ = nullptr; }\n    unique_ptr& operator=(unique_ptr&& other) { if (this != &other) { delete ptr_; ptr_ = other.ptr_; other.ptr_ = nullptr; } return *this; }\n    void reset(T* p = nullptr) { T* old = ptr_; ptr_ = p; delete old; }\n    T* get() const { return ptr_; }\n    T* release() { T* p = ptr_; ptr_ = nullptr; return p; }\n    T& operator*() const { return *ptr_; }\n    T* operator->() const { return ptr_; }\n    explicit operator bool() const { return ptr_ != nullptr; }\n};\n}\n",
        "vector": """#pragma once
#include <cstddef>
#include <new>
extern "C" void* realloc(void*, unsigned long);
namespace std {
template<class T> class vector {
    static_assert(__is_trivially_copyable(T) && __is_trivially_destructible(T),
                  "fixture vector only supports trivial storage");
    T* data_ = nullptr;
    size_t size_ = 0, cap_ = 0;
public:
    vector() = default;
    explicit vector(size_t n) { resize(n); }
    ~vector() { free(data_); }
    vector(const vector&) = delete;
    vector& operator=(const vector&) = delete;
    void reserve(size_t n) {
        if (n <= cap_) return;
        if (n > size_t(-1) / sizeof(T)) __builtin_trap();
        T* next = static_cast<T*>(realloc(data_, n * sizeof(T)));
        if (!next) __builtin_trap();
        data_ = next;
        cap_ = n;
    }
    void resize(size_t n) {
        reserve(n);
        for (size_t i = size_; i < n; ++i) new (data_ + i) T{};
        size_ = n;
    }
    void assign(size_t n, T value) {
        reserve(n);
        for (size_t i = 0; i < n; ++i) new (data_ + i) T(value);
        size_ = n;
    }
    void push_back(T value) {
        if (size_ == cap_) {
            if (cap_ > size_t(-1) / 2) __builtin_trap();
            reserve(cap_ ? cap_ * 2 : 8);
        }
        new (data_ + size_++) T(value);
    }
    size_t size() const { return size_; }
    size_t capacity() const { return cap_; }
    bool empty() const { return size_ == 0; }
    T* data() { return data_; }
    const T* data() const { return data_; }
    T& operator[](size_t i) { return data_[i]; }
    const T& operator[](size_t i) const { return data_[i]; }
    T* begin() { return data_; }
    T* end() { return data_ + size_; }
    const T* begin() const { return data_; }
    const T* end() const { return data_ + size_; }
};
}
""",
        "unordered_map": "#pragma once\n",
        "functional": "#pragma once\n",
    }
    if parallel:
        headers["LinearMath/btParallelFor282.h"] = (
            "#pragma once\n"
            "extern \"C\" void btAndroidParallelFor282(int, void (*)(int, void *), void *);\n"
            "template<class Function>\n"
            "inline void btParallelFor282(int count, Function function) {\n"
            "    if (count <= 1) { if (count == 1) function(0); return; }\n"
            "    struct Wrapper { static void call(int i, void* p) { (*static_cast<Function*>(p))(i); } };\n"
            "    btAndroidParallelFor282(count, &Wrapper::call, &function);\n"
            "}\n"
        )
        (directory / "LinearMath").mkdir(parents=True, exist_ok=True)
    for name, content in headers.items():
        (directory / name).write_text(content, encoding="utf-8")


def core_sources(source: Path, parallel: bool = False) -> list[Path]:
    roots = [source / "src" / "LinearMath",
             source / "src" / "BulletCollision",
             source / "src" / "BulletDynamics"]
    files = []
    for root in roots:
        for path in sorted(root.rglob("*.cpp")):
            if path.name in EXCLUDED_SOURCES and not (
                    parallel and path.name in PARALLEL_SOURCES):
                continue
            files.append(path)
    return files


def patch_sources(overlay: Path, patch: str, sources: list[Path]) -> None:
    """Apply the patch outside the repository, never to the submodule."""
    overlay.mkdir(exist_ok=True)
    for path in sources:
        shutil.copyfile(path, overlay / path.name)
    subprocess.run(["git", "apply", "-p1", str(HERE / patch)],
                   cwd=overlay, check=True,
                   env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(overlay.parent)))


def diagnostic_sources(source: Path, overlay: Path) -> None:
    root = source / "src" / "BulletCollision"
    patch_sources(overlay, "collision_diag.patch", [
        root / "CollisionDispatch/btCollisionWorld.cpp",
        root / "CollisionDispatch/btCollisionDispatcher.cpp",
        root / "CollisionDispatch/btParallelNarrowphase.cpp",
        root / "NarrowPhaseCollision/btPersistentManifold.cpp",
    ])


def motion_source(source: Path, overlay: Path) -> None:
    """Time the same complete sync loop on both arms, including the native flush."""
    world = source / "src/BulletDynamics/Dynamics/btDiscreteDynamicsWorld.cpp"
    patch_sources(overlay, "dst_motion.patch", [world])


def module_name(profile: str, diagnostics: bool, trace_lua: bool) -> str:
    suffix = "_diag" if diagnostics else ""
    if trace_lua:
        suffix += "_lua"
    return f"libbullet282_{profile}{suffix}.so"


def dynsym_defined(elf_path: Path) -> dict[str, int]:
    data = elf_path.read_bytes()
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize = struct.unpack_from("<H", data, 0x3a)[0]
    shnum = struct.unpack_from("<H", data, 0x3c)[0]
    shstrndx = struct.unpack_from("<H", data, 0x3e)[0]
    sections = []
    for i in range(shnum):
        sections.append(struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize))
    shstr = sections[shstrndx]
    shstrdata = data[shstr[4]:shstr[4] + shstr[5]]

    def sec_name(sh):
        end = shstrdata.find(b"\0", sh[0])
        return shstrdata[sh[0]:end].decode()

    names = {sec_name(sh): sh for sh in sections}
    dynsym = names[".dynsym"]
    dynstr = names[".dynstr"]
    strdata = data[dynstr[4]:dynstr[4] + dynstr[5]]
    syms = {}
    off, size, entsize = dynsym[4], dynsym[5], dynsym[9]
    for i in range(size // entsize):
        st_name, st_info, st_other, st_shndx, st_value, st_size = \
            struct.unpack_from("<IBBHQQ", data, off + i * entsize)
        if st_shndx == 0 or st_value == 0:
            continue
        end = strdata.find(b"\0", st_name)
        name = strdata[st_name:end].decode("utf-8", "replace")
        if name:
            syms[name] = st_value
    return syms


def write_symbol_inc(path: Path, symbols: dict[str, int]) -> None:
    lines = ["static const BulletSymbolEntry kBulletSymbols[] = {"]
    for name in sorted(symbols):
        escaped = name.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'    {{"{escaped}", 0x{symbols[name]:x}}},')
    lines.append("};")
    lines.append(f"static const unsigned kBulletSymbolCount = {len(symbols)};")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_own_symbols_inc(path: Path, symbols: dict[str, int]) -> None:
    names = ("_ZTV23btDiscreteDynamicsWorld",
             "_ZN23btDiscreteDynamicsWorld25predictUnconstraintMotionEf")
    for name in names:
        if name not in symbols:
            raise SystemExit(f"missing Bullet module symbol: {name}")
    path.write_text("\n".join([
        "extern \"C\" char _ZTV23btDiscreteDynamicsWorld[];",
        "extern \"C\" void _ZN23btDiscreteDynamicsWorld25predictUnconstraintMotionEf();",
        "static u64 own_world_vtable_symbol() {",
        "    return reinterpret_cast<u64>(_ZTV23btDiscreteDynamicsWorld) + 2 * sizeof(void *);",
        "}",
        "static u64 own_world_predict_symbol() {",
        "    return reinterpret_cast<u64>(&_ZN23btDiscreteDynamicsWorld25predictUnconstraintMotionEf);",
        "}",
    ]) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--contracts", type=Path, default=DEFAULT_CONTRACTS,
                        help="generated sdk-android contracts (DstSdk.hpp)")
    parser.add_argument("--profile", choices=("stock", "parallel", *COLLISION_VARIANTS), default="stock")
    parser.add_argument("--collision-diagnostics", action="store_true",
                        help="instrument dispatch guards and sample serial pairs (not a timing baseline)")
    parser.add_argument("--trace-lua-contacts", action="store_true",
                        help="diagnostic only: identify synchronous Lua collision calls")
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    if args.trace_lua_contacts and not args.collision_diagnostics:
        parser.error("--trace-lua-contacts requires --collision-diagnostics")
    source = args.source.resolve()
    output = args.output.resolve()
    contracts = args.contracts.resolve()
    if not (source / "src/btBulletDynamicsCommon.h").is_file():
        parser.error(f"Bullet source not found: {source}; run git submodule update --init 3rd/bullet282")
    if not (contracts / "DstSdk.hpp").is_file():
        parser.error(f"generated Android contracts not found: {contracts}; build sdk-android first")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    output.mkdir(parents=True, exist_ok=True)

    parallel = args.profile == "parallel"
    minimal = output / "minimal"
    write_minimal_headers(minimal, parallel=parallel)
    obj_dir = output / "obj"
    if obj_dir.exists():
        shutil.rmtree(obj_dir)
    obj_dir.mkdir()

    clangxx = shutil.which("clang++") or "/usr/bin/clang++"
    lld = find_lld()
    common_flags = [
        "--target=aarch64-linux-android21", "-std=c++17", "-O2", "-fPIC",
        "-fno-exceptions", "-fno-stack-protector", "-mno-outline-atomics",
        "-DBT_NO_PROFILE", "-DNDEBUG", "-w",
        f"-I{minimal}", f"-I{source / 'src'}", f"-I{contracts}",
    ]
    # Keep RTTI, optimization and link order identical across profiles.
    if parallel:
        common_flags.extend(PARALLEL_DEFINES)
    features = COLLISION_VARIANTS.get(args.profile, ())
    for feature in features:
        common_flags.append(f"-DBULLET282_{feature}=1")
        if args.collision_diagnostics:
            common_flags.append(f"-DBULLET282_TEST_{feature}=1")
    if "NEON_CAPSULE" in features:
        # The fork intentionally supports a scalar fallback. A named NEON
        # benchmark must fail rather than silently measuring that fallback.
        subprocess.run([clangxx, *common_flags, "-x", "c++", "-fsyntax-only", "-"],
                       check=True, text=True, input="""
#include "BulletCollision/CollisionDispatch/btNeonCapsule282.h"
#if !BT282_NEON_CAPSULE_ACTIVE || defined(BT_DISABLE_CAPSULE_CAPSULE_COLLIDER)
#error "AArch64 NEON capsule kernel unavailable"
#endif
""")
    overlay = obj_dir / "diagnostics"
    if args.collision_diagnostics:
        diagnostic_sources(source, overlay)
        common_flags.extend(["-DBT_FIXTURE_COLLISION_DIAG=1", f"-I{HERE}"])
    if args.profile in MOTION_PROFILES:
        motion_source(source, overlay)
        common_flags.extend(["-DBT_FIXTURE_MOTION=1", f"-I{HERE}"])
        if args.profile == "dst_motion":
            common_flags.append("-DBT_FIXTURE_DST_BATCH=1")
    if args.trace_lua_contacts:
        common_flags.append("-DBT_FIXTURE_LUA_CONTACTS=1")
    sources = core_sources(source, parallel=parallel)
    print(f"compiling {len(sources)} {args.profile} Bullet TUs", flush=True)

    def compile_one(src: Path) -> Path:
        obj = obj_dir / (src.stem + ".o")
        flags = common_flags
        if (overlay / src.name).is_file():
            flags = [*common_flags, "-iquote", str(src.parent)]
            src = overlay / src.name
        subprocess.run(
            [clangxx, *flags, "-c", str(src), "-o", str(obj)],
            check=True,
        )
        return obj

    objects: list[Path] = []
    hook_src = HERE.parents[2] / "sdk-android" / "hook" / "AndroidHook.cpp"
    hook_obj = obj_dir / "AndroidHook.o"
    subprocess.run(
        [clangxx, *common_flags, f"-I{hook_src.parent}", "-c", str(hook_src),
         "-o", str(hook_obj)],
        check=True,
    )
    objects.append(hook_obj)
    if parallel:
        extra_src = HERE / "bullet_parallel_for.cc"
        extra_obj = obj_dir / "bullet_parallel_for.o"
        subprocess.run(
            [clangxx, *common_flags, "-c", str(extra_src), "-o", str(extra_obj)],
            check=True,
        )
        objects.append(extra_obj)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for index, obj in enumerate(pool.map(compile_one, sources), 1):
            objects.append(obj)
            if index % 20 == 0 or index == len(sources):
                print(f"  {index}/{len(sources)}", flush=True)

    profile_name = args.profile
    core_so = output / f"libbullet282_{profile_name}_core.so"
    subprocess.run([lld, "-shared", "-Bsymbolic", "-o", str(core_so),
                    *map(str, objects)], check=True)
    symbols = dynsym_defined(core_so)
    inc = output / "bullet_symbols.inc"
    write_symbol_inc(inc, symbols)
    own_inc = output / "bullet_own_symbols.inc"
    write_own_symbols_inc(own_inc, symbols)
    wrapper_obj = output / "bullet_full_replace.o"
    common_flags.append(f'-DBT_FIXTURE_PROFILE="{profile_name}"')
    wrapper_flags = [flag for flag in common_flags if flag != "-std=c++17"]
    subprocess.run(
        [clangxx, *wrapper_flags, "-std=c++20", f"-I{output}", f"-I{contracts}",
         f"-I{hook_src.parent}", "-c", str(WRAPPER_SRC), "-o", str(wrapper_obj)],
        check=True,
    )
    final_so = output / module_name(profile_name, args.collision_diagnostics, args.trace_lua_contacts)
    for attempt in range(4):
        subprocess.run([lld, "-shared", "-Bsymbolic", "-z", "norelro", "-o", str(final_so),
                        *map(str, objects), str(wrapper_obj)], check=True)
        final_symbols = dynsym_defined(final_so)
        mismatches = [
            name for name, offset in symbols.items()
            if final_symbols.get(name) != offset
        ]
        if not mismatches:
            break
        print(f"pass {attempt + 1}: {len(mismatches)} offsets moved; relinking",
              flush=True)
        symbols = {name: final_symbols[name] for name in symbols
                   if name in final_symbols}
        write_symbol_inc(inc, symbols)
        subprocess.run(
            [clangxx, *wrapper_flags, "-std=c++20", f"-I{output}",
             f"-I{contracts}", f"-I{hook_src.parent}", "-c", str(WRAPPER_SRC),
             "-o", str(wrapper_obj)], check=True)
    else:
        raise SystemExit("symbol offsets did not stabilize")
    print(f"built {final_so} ({final_so.stat().st_size} bytes, "
          f"{len(symbols)} symbols)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
