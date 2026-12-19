#ifndef DST_SDK_SERVICE_QUERY_HPP
#define DST_SDK_SERVICE_QUERY_HPP

namespace dst {
    inline namespace sdk_v1 {
        bool LookupService(const char *, const char *, const char *, unsigned, void (**)()) noexcept;
    }
}

namespace dst::sdk {
    template<class T>
    struct ServiceTraits;

    enum class ServiceMode : unsigned { Available = 0, Find = 1, Query = 2 };
    using ServiceAccessor = void (*)();

    template<class T>
    bool available() noexcept {
        using Traits = ServiceTraits<T>;
        return LookupService(Traits::Contract::id, Traits::Contract::digest, Traits::type,
                             static_cast<unsigned>(ServiceMode::Available), nullptr);
    }

    namespace detail {
        template<class T>
        T *get_service(ServiceMode mode) {
            using Traits = ServiceTraits<T>;
            ServiceAccessor accessor{};
            if (!LookupService(Traits::Contract::id, Traits::Contract::digest, Traits::type,
                               static_cast<unsigned>(mode), &accessor) || !accessor) return nullptr;
            return reinterpret_cast<T *(*)()>(accessor)();
        }
    }

    template<class T>
    T *find() {
        return detail::get_service<T>(ServiceMode::Find);
    }

    template<class T>
    T *query() {
        return detail::get_service<T>(ServiceMode::Query);
    }
}
#endif
