#include "SdkIR.hpp"
#include "CppAbi.hpp"
#include "NameGrammar.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <tuple>

namespace native_sdk {
    std::string Type::spelling() const {
        auto result = base + (base_const ? " const" : "");
        for (auto layer: layers) {
            switch (layer) {
                case TypeLayer::Pointer:
                    result += "*";
                    break;
                case TypeLayer::ConstPointer:
                    result += "* const";
                    break;
                case TypeLayer::LValueReference:
                    result += "&";
                    break;
                case TypeLayer::RValueReference:
                    result += "&&";
                    break;
            }
        }
        if (array_count) result += "[" + std::to_string(array_count) + "]";
        return result;
    }

    // Normalize Broma's type subset, leaving template arguments scoped to their
    // template. Top-level const is not part of a by-value parameter's identity.
    Type parse_type(std::string_view text, bool parameter) {
        Type type;
        auto &base = type.base;
        auto &layers = type.layers;
        int depth = 0;
        for (std::size_t i = 0; i < text.size();) {
            const auto word = [](unsigned char c) { return std::isalnum(c) || c == '_'; };
            if (std::isspace(static_cast<unsigned char>(text[i]))) {
                ++i;
                continue;
            }
            if (!word(text[i])) {
                const char c = text[i++];
                if (c == '<') ++depth;
                if (c == '>') --depth;
                if (depth == 0 && c == '*') layers.push_back(TypeLayer::Pointer);
                else if (depth == 0 && c == '&') {
                    if (i < text.size() && text[i] == '&') {
                        ++i;
                        layers.push_back(TypeLayer::RValueReference);
                    } else
                        layers.push_back(TypeLayer::LValueReference);
                } else
                    base += c;
                continue;
            }
            const auto start = i;
            while (i < text.size() && word(text[i])) ++i;
            auto token = text.substr(start, i - start);
            if (depth == 0 && token == "struct") continue;
            if (depth == 0 && token == "const") {
                if (layers.empty()) type.base_const = true;
                else if (layers.back() == TypeLayer::Pointer)
                    layers.back() = TypeLayer::ConstPointer;
                else
                    throw std::invalid_argument("invalid const qualifier: " + std::string(text));
                continue;
            }
            if (!base.empty() && (word(base.back()) || base.back() == '>')) base += ' ';
            base += token;
        }
        if (parameter && layers.empty()) type.base_const = false;
        if (parameter && !layers.empty() && layers.back() == TypeLayer::ConstPointer) layers.back() = TypeLayer::Pointer;
        return type;
    }

    namespace {
        std::string intern_type(Model &model, const std::string &text, bool parameter = false) {
            if (text.empty()) return {};
            auto type = parse_type(text, parameter);
            auto key = type.spelling();
            model.types.try_emplace(key, std::move(type));
            return key;
        }

        std::string qualified_name(const Declaration &d) {
            auto name = d.owner.empty() ? d.namespace_prefix + d.name : d.owner + "::" + d.name;
            // Operator punctuation (notably '*') is not a type declarator.
            const auto op = name.rfind("::operator");
            if (op != name.npos || name.starts_with("operator")) {
                const auto start = op == name.npos ? 0 : op + 2;
                tao::pegtl::memory_input input(name.data() + start, name.size() - start, "operator");
                if (tao::pegtl::parse<broma::operator_name>(input))
                    return parse_type(name.substr(0, start)).base + name.substr(start, input.byte()) +
                           parse_type(name.substr(start + input.byte())).base;
            }
            return name.find('<') == name.npos ? name : parse_type(name).base;
        }

        std::string symbol_key(const Declaration &d, const Signature &sig) {
            auto key = qualified_name(d);
            if (sig.address_only || d.kind == Kind::Record || d.kind == Kind::Field || d.kind == Kind::Global ||
                d.kind == Kind::Alias || d.kind == Kind::Value || d.kind == Kind::Enum) return key;
            key += '(';
            for (std::size_t i = 0; i < d.parameters.size(); ++i) {
                if (i) key += ',';
                key += sig.parameters[i];
            }
            if (d.variadic) key += d.parameters.empty() ? "..." : ",...";
            key += d.is_const ? ") const" : ")";
            return key;
        }

        Signature signature(Model &model, const Declaration &d) {
            auto type = intern_type(model, d.kind == Kind::Record || d.kind == Kind::Value ? qualified_name(d) : d.type);
            Signature sig{d.kind, type, {}, d.is_const, d.variadic, d.is_static, d.is_virtual, d.is_callback, d.array_count};
            sig.dynamic_field = d.dynamic_field;
            sig.address_only = !d.address_alias.empty();
            for (const auto &param: d.parameters) sig.parameters.push_back(intern_type(model, param, true));
            return sig;
        }

    }// namespace

    std::string symbol_key(const Declaration &decl) {
        Model scratch;
        return symbol_key(decl, signature(scratch, decl));
    }

    std::string alias_spelling(const Signature &alias) {
        if (!alias.is_callback) return alias.type;
        auto text = alias.type + " (*)(";
        for (std::size_t i = 0; i < alias.parameters.size(); ++i) {
            if (i) text += ", ";
            text += alias.parameters[i];
        }
        if (alias.variadic) text += alias.parameters.empty() ? "..." : ", ...";
        return text + ")";
    }

    ScopeIndex::ScopeIndex(const std::vector<Declaration> &declarations) {
        auto add_scope = [&](const std::string &key, Scope scope) {
            auto [it, inserted] = scopes.emplace(key, scope);
            if (!inserted && it->second != scope) throw std::runtime_error("scope collision: " + key);
        };
        // Collect names before resolving types, including declarations supplied by other files.
        for (const auto &d: declarations) {
            std::string parent;
            for (std::size_t i = 0; i < d.namespace_prefix.size();) {
                const auto end = d.namespace_prefix.find("::", i);
                if (end == i || end == std::string::npos) throw std::runtime_error("invalid namespace prefix");
                auto path = d.namespace_prefix.substr(0, end);
                add_scope(path, {ScopeKind::Namespace, parent});
                parent = path;
                i = end + 2;
            }
            if (d.kind == Kind::Record || d.kind == Kind::Value || d.kind == Kind::Alias || d.kind == Kind::Enum) {
                const auto name = qualified_name(d);
                type_names.insert(name);
                if (d.kind == Kind::Record || d.kind == Kind::Value)
                    add_scope(name, {ScopeKind::Record, d.owner.empty() ? parent : d.owner});
            }
        }
        for (const auto &name: type_names)
            if (scopes.contains(name) && scopes.at(name).kind == ScopeKind::Namespace)
                throw std::runtime_error("scope collision: " + name);
    }

    Declaration ScopeIndex::resolve(Declaration d) const {
        auto start = parse_type(d.owner).base;
        if (start.empty() && !d.namespace_prefix.empty())
            start = d.namespace_prefix.substr(0, d.namespace_prefix.size() - 2);
        auto lookup = [&](const std::string &text) {
            auto scope = start;
            if (scope.empty() || text.empty()) return text;
            auto type = parse_type(text);
            while (!scope.empty() && scopes.contains(scope)) {
                const auto candidate = scope + "::" + type.base;
                if (type_names.contains(candidate)) {
                    type.base = candidate;
                    return type.spelling();
                }
                scope = scopes.at(scope).parent;
            }
            return text;
        };
        d.type = lookup(d.type);
        for (auto &param: d.parameters) param = lookup(param);
        for (auto &base: d.bases) base.name = lookup(base.name);
        return d;
    }

    Model build_model(std::vector<Declaration> declarations, std::vector<BindingRule> rules) {
        Model model;
        std::set<std::string> conflicts;
        ScopeIndex index(declarations);
        for (auto &d: declarations) {
            if (d.complete && (d.kind != Kind::Record || d.opaque))
                throw std::runtime_error("invalid complete class: " + d.name);
            if (d.kind == Kind::Value || d.kind == Kind::Enum) {
                if ((!d.owner.empty() && d.kind != Kind::Value) || !d.bases.empty() || !d.binds.empty() ||
                    (d.kind == Kind::Value ? d.members.empty() : d.type.empty()))
                    throw std::runtime_error("invalid value or enum definition: " + d.name);
                std::set<std::string> seen;
                for (const auto &name: d.members)
                    if (!seen.insert(name).second) throw std::runtime_error("duplicate value field: " + d.name + "::" + name);
                for (const auto &[name, value]: d.enumerators)
                    if (!seen.insert(name).second) throw std::runtime_error("duplicate enumerator: " + d.name + "::" + name);
            }
            if (d.kind == Kind::Alias && (!d.owner.empty() || d.type.empty() || !d.binds.empty() ||
                (!d.is_callback && (d.variadic || !d.parameters.empty()))))
                throw std::runtime_error("invalid type alias: " + d.name);
            if (!d.address_alias.empty() && ((d.kind != Kind::Function && d.kind != Kind::Global) ||
                !d.type.empty() || !d.parameters.empty() || d.vtable || d.dynamic_field))
                throw std::runtime_error("invalid address declaration: " + qualified_name(d));
            if (d.dynamic_field && (d.kind != Kind::Field || d.owner.empty() || !d.binds.empty()))
                throw std::runtime_error("invalid dynamic field declaration: " + qualified_name(d));
            if (d.vtable) {
                for (auto &[index, slot]: d.vtable->slots) {
                    if (slot.is_destructor) continue;
                    slot.type = intern_type(model, slot.type);
                    for (auto &param: slot.parameters) param = intern_type(model, param, true);
                }
                auto key = qualified_name(d);
                auto [it, inserted] = model.vtables.try_emplace(key, *d.vtable);
                if (!inserted && it->second != *d.vtable)
                    throw std::runtime_error("conflicting vtable declarations: " + key);
            }
            auto resolved = index.resolve(d);
            d.bases = std::move(resolved.bases);
            auto sig = signature(model, resolved);
            auto key = symbol_key(d, sig);
            model.overloads[qualified_name(d)].insert(key);
            auto [it, inserted] = model.symbols.try_emplace(key, Symbol{sig, {}, {}, {}});
            if (!inserted && (it->second.sources.front().complete != d.complete ||
                              it->second.sources.front().opaque != d.opaque || it->second.sources.front().members != d.members ||
                              it->second.sources.front().enumerators != d.enumerators))
                conflicts.insert(key);
            if (!inserted && (it->second.signature != sig || it->second.sources.front().vtable != d.vtable ||
                              it->second.sources.front().address_alias != d.address_alias || it->second.sources.front().bases != d.bases))
                conflicts.insert(key);
            it->second.sources.push_back(std::move(d));
        }
        model.scopes = std::move(index.scopes);
        for (auto &[key, symbol]: model.symbols) {
            auto &sources = symbol.sources;
            std::sort(sources.begin(), sources.end(), [](const auto &a, const auto &b) {
                return std::tie(a.source, a.line, a.type, a.binds) < std::tie(b.source, b.line, b.type, b.binds);
            });
            std::string body;
            for (const auto &d: sources) {
                if (!d.body.empty()) {
                    if (!body.empty() && body != d.body) conflicts.insert(key);
                    body = d.body;
                }
                for (const auto &[platform, value]: d.binds) {
                    auto [it, inserted] = symbol.bindings.emplace(platform, value);
                    if (!inserted && it->second != value) conflicts.insert(key);
                }
            }
        }
        for (const auto &key: conflicts) {
            auto node = model.symbols.extract(key);
            model.conflicts.emplace(key, std::move(node.mapped().sources));
        }
        std::set<std::string> visiting, complete;
        auto flatten = [&](auto &self, const std::string &key) -> void {
            if (complete.contains(key)) return;
            if (!visiting.insert(key).second) throw std::runtime_error("cyclic vtable layout: " + key);
            auto &view = model.vtables.at(key);
            if (!view.parent.empty()) {
                const auto parent = view.parent + "::vtable";
                if (!model.vtables.contains(parent)) throw std::runtime_error("missing vtable layout: " + parent);
                self(self, parent);
                const auto &slots = model.vtables.at(parent).slots;
                if (slots.empty()) throw std::runtime_error("opaque vtable has no layout: " + parent);
                for (const auto &[index, slot]: slots) {
                    auto [it, inserted] = view.slots.try_emplace(index, slot);
                    if (!inserted && it->second != slot)
                        throw std::runtime_error("incompatible vtable override: " + key + "[" + std::to_string(index) + "]");
                }
            }
            std::set<std::string> names;
            for (const auto &[index, slot]: view.slots)
                if (!names.insert(slot.name).second || slot.name.starts_with("unknown_") ||
                    (!slot.is_destructor && slot.name == "sdk_destructor"))
                    throw std::runtime_error("duplicate or reserved slot name: " + slot.name);
            visiting.erase(key);
            complete.insert(key);
        };
        for (const auto &[key, view]: model.vtables) flatten(flatten, key);
        for (auto &rule: rules) {
            const auto location = rule.source + ":" + std::to_string(rule.line) + ": ";
            auto it = model.symbols.find(rule.target);
            if (it == model.symbols.end() && std::holds_alternative<StaticFieldOffset>(rule.implementation)) {
                const auto pos = rule.target.rfind("::");
                const auto owner = rule.target.substr(0, pos);
                const auto attr = rule.target.substr(pos + 2);
                if ((attr == "size" || attr == "align") && model.symbols.contains(owner) &&
                    (model.symbols.at(owner).signature.kind == Kind::Value ||
                     (model.symbols.at(owner).signature.kind == Kind::Record && !model.symbols.at(owner).sources.front().opaque))) {
                    auto value = std::get<StaticFieldOffset>(rule.implementation).value;
                    if (value <= 0 || (attr == "align" && (value & (value - 1))))
                        throw std::runtime_error(location + "invalid value constraint: " + rule.target);
                    if (!model.value_constraints[owner][rule.platform].try_emplace(attr, std::move(rule)).second)
                        throw std::runtime_error(location + "duplicate value constraint: " + rule.target);
                    continue;
                }
            }
            if (it == model.symbols.end()) {
                const auto reason = model.conflicts.contains(rule.target) ? "conflicting declarations: " :
                                    rule.target.ends_with(')') || rule.target.ends_with(") const") ? "unknown function: " : "unknown data symbol: ";
                throw std::runtime_error(location + reason + rule.target);
            }
            auto &logical = it->second;
            const auto kind = logical.signature.kind;
            if (!rule.abi_variant.empty()) {
                if (!supports_entry(cpp_abi(rule.platform), kind, rule.abi_variant))
                    throw std::runtime_error(location + "unsupported ABI entry " + rule.abi_variant + " for " +
                                             rule.target + " on " + rule.platform);
                if (!std::holds_alternative<Locator>(rule.implementation) || rule.vtable_address != VTableAddress::Automatic)
                    throw std::runtime_error(location + "ABI entry requires a plain locator: " + rule.target);
                const auto &owner = logical.sources.front().owner;
                const auto record = model.symbols.find(parse_type(owner).base);
                const bool native = rule.entry_alias.empty() && record != model.symbols.end() &&
                                    record->second.sources.front().complete;
                const auto alias = native ? std::string{} :
                                   rule.entry_alias.empty() ? owner + "_" + rule.abi_variant : rule.entry_alias;
                const auto key = rule.target + "[" + rule.abi_variant + "]";
                auto [entry, added] = model.symbols.try_emplace(key);
                if (added) {
                    Declaration physical{};
                    physical.kind = Kind::Function;
                    physical.name = key;
                    physical.address_alias = alias;
                    physical.source = rule.source;
                    physical.line = rule.line;
                    if (native) {
                        physical.owner = owner;
                        physical.type = "void";
                        physical.parameters = logical.signature.parameters;
                        physical.variadic = logical.signature.variadic;
                        entry->second.native_variant = rule.abi_variant;
                    }
                    entry->second.signature = signature(model, physical);
                    entry->second.sources.push_back(std::move(physical));
                    logical.abi_entries.emplace(rule.abi_variant, key);
                } else if (!logical.abi_entries.contains(rule.abi_variant) ||
                           entry->second.sources.front().address_alias != alias) {
                    throw std::runtime_error(location + "conflicting ABI entry alias: " + key);
                }
                it = entry;
                rule.target = key;
                rule.abi_variant.clear();
                rule.entry_alias.clear();
            } else if (kind == Kind::Constructor || kind == Kind::Destructor) {
                throw std::runtime_error(location + "missing ABI entry variant: " + rule.target);
            } else if (!rule.entry_alias.empty()) {
                if (kind != Kind::Function || logical.signature.address_only)
                    throw std::runtime_error(location + "alias requires a typed function: " + rule.target);
                if (!logical.cpp_alias.empty() && logical.cpp_alias != rule.entry_alias)
                    throw std::runtime_error(location + "conflicting function alias: " + rule.target);
                logical.cpp_alias = std::move(rule.entry_alias);
                rule.entry_alias.clear();
            }
            auto &symbol = it->second;
            if (rule.vtable_address != VTableAddress::Automatic &&
                (!model.vtables.contains(rule.target) || !std::holds_alternative<Locator>(rule.implementation)))
                throw std::runtime_error(location + "address point requires a vtable locator: " + rule.target);
            if (auto base = std::get_if<BaseOffset>(&rule.implementation)) {
                const auto &bases = symbol.sources.front().bases;
                const auto name = base->name;
                if (symbol.signature.kind != Kind::Record || std::none_of(bases.begin(), bases.end(), [&](const auto &entry) {
                        return entry.name == name && entry.applies(rule.platform);
                    }))
                    throw std::runtime_error(location + "not a direct base: " + rule.target + ": " + name);
                if (!model.base_offsets[rule.target][rule.platform].try_emplace(name, std::move(rule)).second)
                    throw std::runtime_error(location + "duplicate base offset: " + name);
                continue;
            }
            if (std::holds_alternative<StaticFieldOffset>(rule.implementation)) {
                if (symbol.signature.kind != Kind::Field || symbol.signature.dynamic_field)
                    throw std::runtime_error(location + "layout requires a static field: " + rule.target);
            } else if (symbol.signature.dynamic_field) {
                if (auto plan = std::get_if<Locator>(&rule.implementation)) {
                    if (!(plan->steps.empty() && std::holds_alternative<Resolver>(plan->origin)) &&
                        (plan->steps.empty() || !std::holds_alternative<Transform>(plan->steps.back())))
                        throw std::runtime_error(location + "field offset requires resolve() or final map(): " + rule.target);
                }
            } else if (std::holds_alternative<Offset>(rule.implementation))
                throw std::runtime_error(location + "offset() requires a dynamic field: " + rule.target);
            else if (symbol.signature.kind != Kind::Function && symbol.signature.kind != Kind::Global)
                throw std::runtime_error(location + "not a data symbol: " + rule.target);
            if (std::holds_alternative<CustomImplementation>(rule.implementation) && !symbol.signature.supports_adapter())
                throw std::runtime_error(location + "custom() requires a typed adapter: " + rule.target);
            const auto collision = location + "duplicate binding for " + rule.target + " on " + rule.platform + "; first at ";
            for (const auto &d: symbol.sources)
                if (d.binds.contains(rule.platform))
                    throw std::runtime_error(collision + d.source + ":" + std::to_string(d.line));
            auto [pos, inserted] = symbol.rules.try_emplace(rule.platform, std::move(rule));
            if (!inserted)
                throw std::runtime_error(collision + pos->second.source + ":" + std::to_string(pos->second.line));
        }
        return model;
    }

    const Symbol &Model::lookup(const std::string &key_or_name) const {
        auto names = overloads.find(key_or_name);
        if (names != overloads.end() && names->second.size() != 1)
            throw std::runtime_error("ambiguous symbol: " + key_or_name);
        const auto &key = names == overloads.end() ? key_or_name : *names->second.begin();
        if (conflicts.contains(key)) throw std::runtime_error("conflicting declarations: " + key);
        auto it = symbols.find(key);
        if (it == symbols.end()) throw std::runtime_error("unknown symbol: " + key);
        return it->second;
    }

}// namespace native_sdk
