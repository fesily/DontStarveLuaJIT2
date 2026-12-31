#include "signature_providers.hpp"

#include "core/InjectorSignatures.hpp"

namespace ds::sig {

const std::vector<ProviderBinding> &repository_providers() {
    // Plugin engine signatures moved to the Native SDK product contracts
    // (sdk/dst/DstSdk*.bro and sdk/providers/*). The legacy fixed-provider runner
    // now only owns the Injector's own host signature entries.
    static const std::vector<ProviderBinding> providers = {
#if defined(DS_SIG_HAVE_INJECTOR)
            {"injector", &injector_provider_desc},
#endif
    };
    return providers;
}

} // namespace ds::sig
