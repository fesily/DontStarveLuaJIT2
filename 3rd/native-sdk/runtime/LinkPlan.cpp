#include "LinkPlan.hpp"
#include "BindingRuntime.hpp"

namespace native_sdk {
    static LinkPlan build_links(const BindingPlan &bindings, const std::string *plugin_id) {
        if (!bindings.ready()) throw std::invalid_argument("binding plan is not ready");
        if ((plugin_id != nullptr) != bindings.roots.empty())
            throw std::invalid_argument("provide a plugin id only for a single unnamed root");
        if (plugin_id && (plugin_id->empty() || *plugin_id == "native" || bindings.module_imports.contains(*plugin_id)))
            throw std::invalid_argument("invalid or conflicting plugin id: " + *plugin_id);

        LinkPlan result;
        result.roots = bindings.roots;
        std::set<std::string> available, referenced = bindings.roots, used;
        auto target_for = [&](const std::string &key, const PlannedBinding &row) -> decltype(LinkEdge::target) {
            if (!row.selected || row.selected->verdict != ProviderCheck::Verified)
                throw std::invalid_argument("missing verified provider selection: " + key);
            const auto &source = *row.selected;
            if (source.kind == ProviderKind::Host) {
                if (source.provider_id != "host") throw std::invalid_argument("invalid host target: " + key);
                return HostTarget{};
            }
            if (source.kind == ProviderKind::Native) {
                const auto offset = row.state.target();
                if (source.provider_id != "native" || row.state.status != BindingStatus::Located || !offset)
                    throw std::invalid_argument("invalid native target: " + key);
                if (row.kind == Kind::Field) {
                    if (*offset > INT32_MAX) throw std::invalid_argument("invalid field offset: " + key);
                    return FieldTarget{static_cast<unsigned int>(*offset)};
                }
                return NativeTarget{*offset};
            }
            if (!available.contains(source.provider_id))
                throw std::invalid_argument("provider not available before consumer: " + source.provider_id);
            referenced.insert(source.provider_id);
            return ExportTarget{source.provider_id};
        };
        auto append = [&](const std::string &id, const std::set<std::string> &keys) {
            ModuleLinks module{id, {}};
            for (const auto &key: keys) {
                const auto it = bindings.required.find(key);
                if (it == bindings.required.end()) throw std::invalid_argument("missing required binding: " + key);
                const auto &row = it->second;
                if (row.link_name.empty() || !module.imports.emplace(row.link_name, LinkEdge{key, target_for(key, row), row.kind}).second)
                    throw std::invalid_argument("invalid import for " + id + ": " + key);
                used.insert(key);
            }
            result.modules.push_back(std::move(module));
        };
        for (const auto &id: bindings.provider_order) {
            if (id.empty() || id == "native" || !bindings.module_imports.contains(id) || available.contains(id))
                throw std::invalid_argument("invalid provider in link order: " + id);
            append(id, bindings.module_imports.at(id));
            available.insert(id);
        }
        if (plugin_id) {
            result.roots.insert(*plugin_id);
            append(*plugin_id, bindings.direct);
        }
        if (available.size() != bindings.module_imports.size() || referenced != available || used.size() != bindings.required.size())
            throw std::invalid_argument("inconsistent binding closure");
        return result;
    }

    LinkPlan make_link_plan(const BindingPlan &bindings, std::string plugin_id) {
        return build_links(bindings, &plugin_id);
    }

    LinkPlan make_link_plan(const BindingPlan &bindings) {
        return build_links(bindings, nullptr);
    }
}// namespace native_sdk
