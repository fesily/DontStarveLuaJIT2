#pragma once
// Lua-callable service plumbing shared by plugin modules: derives the
// GiType[ret, args...] signature from a C++ function pointer, and provides the
// ds_plugin_invoke_fn trampoline that maps the Lua bridge slots onto that
// pointer's real ABI (OptI32 arrives as `const int*`, nil → null).
//
// Kept apart from PluginSdkBindings.hpp because that header also defines
// ds_plugin_sdk_version, which must exist exactly once per module. TUs that only
// register a host service (e.g. GameNetwork.cpp) include this one instead.

#include "GiTypeTraits.hpp"
#include "PluginSdk.h"

#include <array>
#include <cstring>
#include <utility>

namespace ds::plugin::sdk {

template <class Fn>
struct LuaInvoke;

template <class R, class... Args>
struct LuaInvoke<R (*)(Args...)> {
    using Fn = R (*)(Args...);

    template <class T>
    static T read(const uint64_t &slot) {
        static_assert(sizeof(T) <= sizeof(slot) && std::is_trivially_copyable_v<T>);
        T value;
        std::memcpy(&value, &slot, sizeof(value));
        return value;
    }

    template <size_t... I>
    static void call(Fn fn, const uint64_t *args, uint64_t *result, std::index_sequence<I...>) {
        if constexpr (std::is_void_v<R>) {
            fn(read<Args>(args[I])...);
        } else {
            const R value = fn(read<Args>(args[I])...);
            static_assert(sizeof(value) <= sizeof(*result) && std::is_trivially_copyable_v<R>);
            std::memcpy(result, &value, sizeof(value));
        }
    }

    static void invoke(void *fn, const uint64_t *args, uint64_t *result) {
        call(reinterpret_cast<Fn>(fn), args, result, std::index_sequence_for<Args...>{});
    }
};

template <class R, class... Args>
struct LuaInvoke<R (*)(Args...) noexcept> : LuaInvoke<R (*)(Args...)> {};

template <class Fn>
constexpr auto signature() {
    using Sig = GiSignature<Fn>;
    std::array<uint8_t, Sig::ntypes> result{};
    for (size_t i = 0; i < result.size(); ++i) {
        result[i] = static_cast<uint8_t>(Sig::types[i]);
    }
    return result;
}

template <class Fn>
bool provide(const ds_plugin_registration_v1 &sdk, const char *id, Fn fn) {
    constexpr auto types = signature<Fn>();
    return sdk.provide(sdk.context, id, types.data(), types.size(), reinterpret_cast<void *>(fn),
                       &LuaInvoke<Fn>::invoke);
}

template <class Fn>
Fn get(const ds_plugin_start_context_v1 &ctx, const char *id) {
    constexpr auto types = signature<Fn>();
    return reinterpret_cast<Fn>(ctx.get_service(ctx.context, id, types.data(), types.size()));
}

} // namespace ds::plugin::sdk
