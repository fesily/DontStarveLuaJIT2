#include "util/Unsafedata.hpp"

#include "config/path/ConfigPaths.hpp"

namespace ds::unsafedata {

std::filesystem::path client_dir(std::uint32_t account_id) {
    const auto save_dir = ds::config::path::GetClientSaveDirForAccount(account_id);
    if (save_dir.empty()) {
        return {};
    }
    return save_dir / "unsafedata";
}

} // namespace ds::unsafedata
