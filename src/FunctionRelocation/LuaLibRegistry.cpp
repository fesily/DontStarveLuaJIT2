#include "LuaLibRegistry.hpp"

#include "ModuleSections.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <ranges>
#include <string_view>
#include <frida-gum.h>

namespace function_relocation {
    namespace {
        // A table of two entries is indistinguishable from two stray pointers;
        // every real luaL_Reg array in PUC 5.1 has at least four.
        constexpr size_t kMinTableEntries = 4;
        // Name strings are short; a longer run means the pointer did not land on
        // a name but on a packed string blob.
        constexpr size_t kMaxNameLen = 64;
        constexpr size_t kMinBodyBound = 0x20;
        constexpr size_t kMaxBodyBound = 0x300;

        struct Section {
            std::string name;
            uintptr_t address = 0;
            size_t size = 0;
        };

        struct ScanState {
            std::vector<Section> sections;
            std::vector<LuaLibRegEntry> entries;
            std::string module_name;
        };

        bool is_text_section(const std::string &name) {
            return name == "__text" || name == ".text";
        }

        bool is_cstring_section(const std::string &name) {
            return name == "__cstring" || name == ".rodata" || name == ".rodata.str1.1";
        }

        // Data sections that can hold a luaL_Reg array. Everything else is
        // skipped so the scan never touches code, unwind tables or the dyld/PE
        // loader metadata (which can contain pointer-shaped garbage).
        bool is_pointer_section(const std::string &name) {
            if (is_text_section(name) || is_cstring_section(name)) return false;
            static constexpr std::array<std::string_view, 10> kSkip = {
                    "__TEXT", "__LINKEDIT", "__eh_frame", ".eh_frame", ".gcc_except_table",
                    "__unwind_info", "__stubs", ".plt", ".plt.got", "__la_symbol_ptr"};
            for (auto skip: kSkip) {
                if (name == skip) return false;
            }
            return name.rfind("__", 0) == 0 || name.rfind(".data", 0) == 0 || name.rfind(".bss", 0) == 0 ||
                   name.rfind(".rodata", 0) == 0 || name.rfind(".rdata", 0) == 0 || name == ".got";
        }

        uintptr_t read_word(uintptr_t address) {
            uintptr_t value = 0;
            std::memcpy(&value, reinterpret_cast<const void *>(address), sizeof(value));
            return value;
        }

        bool in_range(const Section &s, uintptr_t address) {
            return address >= s.address && address - s.address < s.size;
        }

        // Identifier-shaped C string inside `cstring`, read at most kMaxNameLen
        // bytes. Returns the length (0 = not an identifier).
        size_t read_identifier(const Section &cstring, uintptr_t address, std::string *out) {
            if (!in_range(cstring, address)) return 0;
            const auto *p = reinterpret_cast<const char *>(address);
            const size_t avail = cstring.address + cstring.size - address;
            const size_t limit = (std::min)(avail, kMaxNameLen);
            size_t len = 0;
            while (len < limit && p[len] != '\0') {
                const unsigned char c = static_cast<unsigned char>(p[len]);
                const bool head = std::isalpha(c) || c == '_';
                const bool tail = std::isalnum(c) || c == '_';
                if (!(len == 0 ? head : tail)) return 0;
                ++len;
            }
            if (len == 0 || len >= limit) return 0;
            if (out != nullptr) out->assign(p, len);
            return len;
        }
    }// namespace

    std::vector<LuaLibRegEntry> scan_lua_lib_registry(const ModuleSections &module) {
        ScanState state;
        state.module_name = module.details.name;

        gum_process_enumerate_modules(
                +[](GumModule *m, gpointer user_data) -> gboolean {
                    auto *s = static_cast<ScanState *>(user_data);
                    const char *name = gum_module_get_name(m);
                    if (name == nullptr || s->module_name != name) return TRUE;
                    gum_module_enumerate_sections(
                            m,
                            +[](const GumSectionDetails *details, gpointer ud) -> gboolean {
                                auto *secs = static_cast<ScanState *>(ud);
                                if (details->name == nullptr || details->size < 16) return TRUE;
                                secs->sections.push_back(
                                        {details->name, static_cast<uintptr_t>(details->address),
                                         static_cast<size_t>(details->size)});
                                return TRUE;
                            },
                            s);
                    return FALSE;
                },
                &state);

        std::ranges::sort(state.sections, [](const Section &l, const Section &r) {
            return l.address < r.address;
        });
        const Section *text = nullptr;
        const Section *cstring = nullptr;
        for (const auto &s: state.sections) {
            if (text == nullptr && is_text_section(s.name)) text = &s;
            if (cstring == nullptr && is_cstring_section(s.name))
                cstring = &s;
        }
        if (text == nullptr || cstring == nullptr) return {};

        std::vector<std::pair<uintptr_t, std::string>> run; // {function, name}
        std::vector<LuaLibRegEntry> entries;
        auto flush = [&](uintptr_t table_base) {
            if (run.size() < kMinTableEntries) {
                run.clear();
                return;
            }
            // Bound each entry by the next entry *above it*: table order is link
            // order but not guaranteed monotonic, so a plain neighbour lookup can
            // hand a helper a zero or negative window.
            for (size_t i = 0; i < run.size(); ++i) {
                uintptr_t next = 0;
                for (size_t j = 0; j < run.size(); ++j) {
                    if (run[j].first > run[i].first && (next == 0 || run[j].first < next)) next = run[j].first;
                }
                const size_t bound = next > run[i].first
                                             ? (std::min)((std::max)(static_cast<size_t>(next - run[i].first),
                                                                    kMinBodyBound),
                                                          kMaxBodyBound)
                                             : kMaxBodyBound;
                entries.push_back({run[i].second, run[i].first, table_base, bound});
            }
            run.clear();
        };

        for (const auto &s: state.sections) {
            if (!is_pointer_section(s.name)) continue;
            uintptr_t a = (s.address + 7) & ~static_cast<uintptr_t>(7);
            const uintptr_t end = s.address + s.size;
            uintptr_t table_base = 0;
            while (a + 16 <= end) {
                const uintptr_t name_ptr = read_word(a);
                const uintptr_t fn_ptr = read_word(a + 8);
                std::string name;
                if (in_range(*text, fn_ptr) && read_identifier(*cstring, name_ptr, &name) != 0) {
                    if (run.empty()) table_base = a;
                    run.emplace_back(fn_ptr, std::move(name));
                    a += 16;
                    continue;
                }
                flush(table_base);
                a += 8;
            }
            flush(table_base);
        }
        return entries;
    }
}// namespace function_relocation
