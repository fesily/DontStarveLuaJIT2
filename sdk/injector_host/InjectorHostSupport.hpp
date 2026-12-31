#pragma once
// Typed plugin-side helpers over the generated InjectorHost extension contract.
// This header is part of the host SDK surface (not business binary knowledge):
// it maps C++ function pointer shapes to GameInjector GiType signatures and
// delegates config/log/service publication to InjectorHost::IInjectorHost.

#include "InjectorHostQuery.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>
#include <utility>

struct lua_State;
struct NetSimStats;

namespace ds::plugin {
enum class HostServiceType : std::uint8_t {
    Void = 0,
    Bool,
    I8,
    I32,
    U32,
    I64,
    F32,
    F64,
    CString,
    LightUserdata,
    OptI32,
    NetSimStats,
    LuaCFunction
};
} // namespace ds::plugin

namespace ds::native_host {
namespace detail {
template <class T>
struct TypeMap;
template <> struct TypeMap<void> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::Void; };
template <> struct TypeMap<bool> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::Bool; };
template <> struct TypeMap<char> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::I8; };
template <> struct TypeMap<signed char> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::I8; };
template <> struct TypeMap<unsigned char> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::I8; };
template <> struct TypeMap<short> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::I32; };
template <> struct TypeMap<int> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::I32; };
template <> struct TypeMap<unsigned int> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::U32; };
template <> struct TypeMap<unsigned long> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::U32; };
template <> struct TypeMap<long> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::I32; };
template <> struct TypeMap<long long> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::I64; };
template <> struct TypeMap<unsigned long long> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::I64; };
template <> struct TypeMap<float> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::F32; };
template <> struct TypeMap<double> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::F64; };
template <> struct TypeMap<const char *> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::CString; };
template <> struct TypeMap<char *> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::CString; };
template <> struct TypeMap<const int *> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::OptI32; };
template <> struct TypeMap<const NetSimStats *> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::NetSimStats; };
template <> struct TypeMap<NetSimStats *> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::NetSimStats; };
template <class T> struct TypeMap<T *> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::LightUserdata; };
template <class T> struct TypeMap<T &> { static constexpr ds::plugin::HostServiceType value = ds::plugin::HostServiceType::LightUserdata; };
template <class T> struct TypeMap<const T> : TypeMap<T> {};
template <class T> struct TypeMap<volatile T> : TypeMap<T> {};

template <class Fn>
struct FnSig;
template <> struct FnSig<int (*)(lua_State *)> {
    static constexpr auto types = std::array<std::uint8_t, 1>{
        static_cast<std::uint8_t>(ds::plugin::HostServiceType::LuaCFunction)};
};
template <class R, class... Args>
struct FnSig<R (*)(Args...)> {
    static constexpr auto types = std::array<std::uint8_t, 1 + sizeof...(Args)>{
        static_cast<std::uint8_t>(TypeMap<std::remove_cv_t<R>>::value),
        static_cast<std::uint8_t>(TypeMap<std::remove_cv_t<Args>>::value)...};
};
#if defined(__cpp_noexcept_function_type)
template <class R, class... Args>
struct FnSig<R (*)(Args...) noexcept> : FnSig<R (*)(Args...)> {};
#endif
template <class Fn>
using FnSigDecay = FnSig<typename std::conditional_t<
    std::is_function_v<std::decay_t<Fn>>, std::decay_t<Fn> *, std::decay_t<Fn>>>;

template <class Fn>
struct LuaInvoke;
template <class R, class... Args>
struct LuaInvoke<R (*)(Args...)> {
    using Fn = R (*)(Args...);
    template <class T>
    static T read(const std::uint64_t &slot) {
        static_assert(sizeof(T) <= sizeof(slot) && std::is_trivially_copyable_v<T>);
        T value{};
        std::memcpy(&value, &slot, sizeof(value));
        return value;
    }
    template <std::size_t... I>
    static void call(Fn fn, const std::uint64_t *args, std::uint64_t *result,
                     std::index_sequence<I...>) {
        if constexpr (std::is_void_v<R>) {
            fn(read<Args>(args[I])...);
        } else if constexpr (std::is_lvalue_reference_v<R>) {
            auto &value = fn(read<Args>(args[I])...);
            const void *ptr = std::addressof(value);
            std::memcpy(result, &ptr, sizeof(ptr));
        } else {
            const R value = fn(read<Args>(args[I])...);
            static_assert(sizeof(value) <= sizeof(*result) && std::is_trivially_copyable_v<R>);
            std::memcpy(result, &value, sizeof(value));
        }
    }
    static void invoke(void *fn, const std::uint64_t *args, std::uint64_t *result) {
        call(reinterpret_cast<Fn>(fn), args, result, std::index_sequence_for<Args...>{});
    }
};
template <class R, class... Args>
struct LuaInvoke<R (*)(Args...) noexcept> : LuaInvoke<R (*)(Args...)> {};
} // namespace detail

#if defined(__GNUC__) || defined(__clang__)
#  define DS_HOST_SUPPORT_HIDDEN __attribute__((visibility("hidden")))
#else
#  define DS_HOST_SUPPORT_HIDDEN
#endif

// The NativeModuleInitialize/Shutdown calls run on the startup thread. Cache
// the module's host capability there so callbacks on other threads do not
// depend on the thread-local native_sdk::LookupService session.
DS_HOST_SUPPORT_HIDDEN inline InjectorHost::IInjectorHost *&cached_host_slot() {
    static InjectorHost::IInjectorHost *slot = nullptr;
    return slot;
}

DS_HOST_SUPPORT_HIDDEN inline InjectorHost::IInjectorHost *bind_host() {
    cached_host_slot() = native_sdk::query<InjectorHost::IInjectorHost>();
    return cached_host_slot();
}

DS_HOST_SUPPORT_HIDDEN inline void clear_host() {
    cached_host_slot() = nullptr;
}

inline InjectorHost::IInjectorHost *host() {
    if (auto *cached = cached_host_slot()) return cached;
    return native_sdk::query<InjectorHost::IInjectorHost>();
}

inline bool is_client() {
    auto *h = host();
    return h && h->IsClient();
}
inline bool get_bool(const char *key, bool *out = nullptr) {
    auto *h = host();
    bool value = false;
    if (!h || !h->GetBool(key, &value)) return false;
    if (out) *out = value;
    return value;
}
inline bool get_number(const char *key, double *out) {
    auto *h = host();
    return h && out && h->GetNumber(key, out);
}
inline const char *get_string(const char *key) {
    auto *h = host();
    return h ? h->GetString(key) : nullptr;
}
inline const char *module_path() {
    auto *h = host();
    return h ? h->GetModulePath() : nullptr;
}
inline void log(int level, const char *message) {
    if (auto *h = host()) h->Log(level, message ? message : "");
}
inline void set_error(const char *detail) {
    if (auto *h = host()) h->SetError(detail ? detail : "");
}
inline void fail_partial(const char *detail) {
    if (auto *h = host()) h->FailPartial(detail ? detail : "");
}

template <class Fn>
Fn get_service(const char *name) {
    using Decayed = std::decay_t<Fn>;
    using Sig = detail::FnSigDecay<Fn>;
    auto *h = host();
    if (!h || !name) return nullptr;
    constexpr auto types = Sig::types;
    return reinterpret_cast<Decayed>(h->GetService(name, types.data(), types.size()));
}

template <class Fn>
bool provide(const char *name, Fn fn) {
    using Decayed = std::decay_t<Fn>;
    using Sig = detail::FnSigDecay<Fn>;
    auto *h = host();
    if (!h || !name || !fn) return false;
    constexpr auto types = Sig::types;
    void *invoke = nullptr;
    if constexpr (!std::is_same_v<Decayed, int (*)(lua_State *)>) {
        invoke = reinterpret_cast<void *>(&detail::LuaInvoke<Decayed>::invoke);
    }
    return h->PublishService(name, types.data(), types.size(),
                             reinterpret_cast<void *>(fn), invoke);
}
} // namespace ds::native_host
