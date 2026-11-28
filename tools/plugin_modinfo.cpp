// tools/plugin_modinfo.cpp
//
// Command-line face of the Injector's package-manifest parser (core/PluginModinfo.cpp).
// Everything that needs a package's identity — the release asset generator, the
// built-in identity reservation header, the plugin manager — goes through the same
// parser instead of re-reading sources or a sidecar file.
//
//   inspect <modinfo.lua>
//       Print one JSON object: id, version, native, build_config, abi_version.
//       Missing/invalid manifest or an unsafe id: non-zero exit, reason on stderr.
//
//   reserve <output.hpp> <modinfo.lua>...
//       Validate every source-tree manifest (including packages this platform does
//       not compile), sort by directory stem and emit the C++ initializer list for
//       BuiltinPluginIdentity. Duplicate ids or colliding reserved stems fail.

#include "core/PluginModinfo.hpp"
#include "core/PluginModuleAbi.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <Windows.h>
#  include <shellapi.h>
#endif

namespace fs = std::filesystem;

namespace {

int fail(const std::string &message) {
    std::fprintf(stderr, "plugin_modinfo: %s\n", message.c_str());
    return 1;
}

std::string path_text(const fs::path &path) {
    const auto text = path.u8string();
    return std::string(text.begin(), text.end());
}

void write_or_fail(const fs::path &path, const std::string &text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::fprintf(stderr, "plugin_modinfo: cannot write %s\n", path_text(path).c_str());
        std::exit(1);
    }
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

// Legal C++ string literal body: `"` `\` and control bytes escaped, non-ASCII bytes
// as three octal digits so the output does not depend on the compiler's input coding.
std::string cpp_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const unsigned char c : text) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
        } else if (c >= 0x20 && c < 0x7F) {
            out.push_back(static_cast<char>(c));
        } else {
            char buffer[5];
            std::snprintf(buffer, sizeof(buffer), "\\%03o", static_cast<unsigned>(c));
            out.append(buffer);
        }
    }
    return out;
}

int inspect(const fs::path &manifest) {
    const auto info = ds::plugin::parse_plugin_modinfo(manifest);
    if (!info.ok) {
        return fail(path_text(manifest) + ": " + info.parse_error);
    }
    if (!ds::plugin::plugin_id_is_safe(info.plugin_id)) {
        return fail(path_text(manifest) + ": plugin_id: unsafe or missing");
    }
    nlohmann::json out;
    out["id"] = info.plugin_id;
    out["version"] = info.version;
    out["native"] = info.native.has_value();
    out["build_config"] = info.build_config.has_value() ? nlohmann::json(*info.build_config)
                                                        : nlohmann::json(nullptr);
    out["abi_version"] = DS_PLUGIN_ABI_VERSION;
    std::printf("%s\n", out.dump().c_str());
    return 0;
}

int reserve(const fs::path &output, const std::vector<fs::path> &manifests) {
    if (manifests.empty()) {
        return fail("reserve: no manifests given");
    }
    struct Row {
        std::string stem;
        std::string id;
    };
    std::vector<Row> rows;
    rows.reserve(manifests.size());
    std::map<std::string, std::string> id_to_stem;
    std::map<std::string, std::string> stem_to_id;
    for (const auto &manifest : manifests) {
        const auto info = ds::plugin::parse_plugin_modinfo(manifest);
        if (!info.ok) {
            return fail(path_text(manifest) + ": " + info.parse_error);
        }
        if (!ds::plugin::plugin_id_is_safe(info.plugin_id)) {
            return fail(path_text(manifest) + ": plugin_id: unsafe or missing");
        }
        if (info.version.empty()) {
            return fail(path_text(manifest) + ": version: missing");
        }
        const std::string stem = path_text(manifest.parent_path().filename());
        if (stem.empty()) {
            return fail(path_text(manifest) + ": package directory name is empty");
        }
        // The stem is what DynamicPluginLoader keys "one copy per package" on and
        // what external admission reserves, so a collision must not slip through.
        const auto stem_hit = stem_to_id.find(stem);
        if (stem_hit != stem_to_id.end()) {
            return fail(path_text(manifest) + ": duplicate package stem '" + stem + "' (also " +
                        stem_hit->second + ")");
        }
        const std::string reserved_stem = ds::plugin::external_pack_stem(info.plugin_id);
        const auto id_hit = id_to_stem.find(info.plugin_id);
        if (id_hit != id_to_stem.end()) {
            return fail(path_text(manifest) + ": duplicate plugin_id '" + info.plugin_id +
                        "' (also " + id_hit->second + ")");
        }
        const auto reserved_hit = stem_to_id.find(reserved_stem);
        if (reserved_hit != stem_to_id.end() && reserved_stem != stem) {
            return fail(path_text(manifest) + ": reserved stem '" + reserved_stem +
                        "' of plugin_id '" + info.plugin_id + "' collides with package '" +
                        reserved_stem + "'");
        }
        stem_to_id.emplace(stem, info.plugin_id);
        if (reserved_stem != stem) {
            stem_to_id.emplace(reserved_stem, info.plugin_id);
        }
        id_to_stem.emplace(info.plugin_id, path_text(manifest));
        rows.push_back(Row{stem, info.plugin_id});
    }
    // Dependency id spaces must match the faces that declare them: the top-level
    // lists name packages (any face), `native.depends`/`soft_depends`/`conflicts`
    // name packages that actually carry a native face. A name in the wrong space is
    // a silent no-op at runtime, so it fails here instead.
    {
        struct Parsed {
            std::string stem;
            fs::path manifest;
            ds::plugin::PluginModinfo info;
        };
        std::vector<Parsed> parsed;
        for (const auto &manifest : manifests) {
            parsed.push_back(Parsed{path_text(manifest.parent_path().filename()), manifest,
                                    ds::plugin::parse_plugin_modinfo(manifest)});
        }
        auto is_lua_package = [&](const std::string &id) {
            for (const auto &entry : parsed) {
                if (entry.info.plugin_id == id) {
                    return true;
                }
            }
            return false;
        };
        auto is_native_package = [&](const std::string &id) {
            for (const auto &entry : parsed) {
                if (entry.info.plugin_id == id && entry.info.native.has_value()) {
                    return true;
                }
            }
            return false;
        };
        for (auto &entry : parsed) {
            // Which face a bare phase name selects depends on what the package ships.
            // The build produces a module for every declared native face, so the
            // source tree only has to probe the Lua entry.
            const bool has_lua_entry = fs::is_regular_file(entry.manifest.parent_path() / "modmain.lua");
            if (!ds::plugin::resolve_phase_plan(&entry.info, has_lua_entry,
                                                entry.info.native.has_value())) {
                return fail(entry.stem + ": " + entry.info.plan_error);
            }
            for (const char *field : {"depends", "soft_depends"}) {
                const auto &list = std::string_view{field} == "depends" ? entry.info.depends
                                                                       : entry.info.soft_depends;
                for (const auto &id : list) {
                    if (!is_lua_package(id)) {
                        return fail(entry.stem + ": " + field + " names unknown package '" + id +
                                    "'");
                    }
                }
            }
            if (!entry.info.native.has_value()) {
                continue;
            }
            const auto &man = *entry.info.native;
            const std::pair<const char *, const std::vector<std::string> *> native_lists[] = {
                {"native.depends", &man.depends},
                {"native.soft_depends", &man.soft_depends},
                {"native.conflicts", &man.conflicts},
            };
            for (const auto &[field, list] : native_lists) {
                for (const auto &id : *list) {
                    if (!is_native_package(id)) {
                        return fail(entry.stem + ": " + field + " names '" + id +
                                    "', which has no native face");
                    }
                }
            }
        }
    }

    std::sort(rows.begin(), rows.end(),
              [](const Row &a, const Row &b) { return a.stem < b.stem; });

    std::string text;
    text += "// Generated by ds_plugin_modinfo_tool reserve — do not edit.\n";
    text += "// Every built-in package's plugin_id and directory stem, sorted by stem.\n";
    text += "// An external pack may not take an id or a stem from this list.\n";
    for (const auto &row : rows) {
        text += "    {\"" + cpp_escape(row.id) + "\", \"" + cpp_escape(row.stem) + "\"},\n";
    }
    write_or_fail(output, text);
    return 0;
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 3) {
        std::fprintf(stderr,
                     "usage: plugin_modinfo inspect <modinfo.lua>\n"
                     "       plugin_modinfo reserve <output.hpp> <modinfo.lua>...\n");
        return 2;
    }
    const std::string mode = argv[1];
#if defined(_WIN32)
    // Wide arguments: a package path may not be representable in the ANSI code page.
    const int wargc = argc;
    std::vector<std::wstring> wargv;
    {
        int count = 0;
        auto *list = CommandLineToArgvW(GetCommandLineW(), &count);
        if (list != nullptr) {
            for (int i = 0; i < count; ++i) {
                wargv.emplace_back(list[i]);
            }
            LocalFree(list);
        }
    }
    auto wide = [&](int index) -> fs::path {
        if (index < static_cast<int>(wargv.size())) {
            return fs::path(wargv[static_cast<size_t>(index)]);
        }
        return fs::path(argv[index]);
    };
    (void)wargc;
#else
    auto wide = [&](int index) -> fs::path { return fs::path(argv[index]); };
#endif
    if (mode == "inspect") {
        return inspect(wide(2));
    }
    if (mode == "reserve") {
        std::vector<fs::path> manifests;
        for (int i = 3; i < argc; ++i) {
            manifests.push_back(wide(i));
        }
        return reserve(wide(2), manifests);
    }
    return fail("unknown mode '" + mode + "'");
}
