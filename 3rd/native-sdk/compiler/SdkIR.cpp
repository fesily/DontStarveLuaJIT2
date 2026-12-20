#include "SdkIR.hpp"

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
            return d.owner.empty() ? d.name : d.owner + "::" + d.name;
        }

        std::string symbol_key(const Declaration &d, const Signature &sig) {
            auto key = qualified_name(d);
            if (d.kind == Kind::Record || d.kind == Kind::Field || d.kind == Kind::Global) return key;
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
            auto type = intern_type(model, d.kind == Kind::Record ? qualified_name(d) : d.type);
            Signature sig{d.kind, type, {}, d.is_const, d.variadic, d.is_static, d.is_virtual, d.is_callback, d.array_count};
            for (const auto &param: d.parameters) sig.parameters.push_back(intern_type(model, param, true));
            return sig;
        }

    }// namespace

    std::string symbol_key(const Declaration &decl) {
        Model scratch;
        return symbol_key(decl, signature(scratch, decl));
    }

    Model build_model(std::vector<Declaration> declarations, std::vector<BindingRule> rules) {
        Model model;
        std::set<std::string> conflicts;
        for (auto &d: declarations) {
            for (auto &[index, slot]: d.slots) {
                slot.type = intern_type(model, slot.type);
                for (auto &param: slot.parameters) param = intern_type(model, param, true);
            }
            auto sig = signature(model, d);
            auto key = symbol_key(d, sig);
            model.overloads[qualified_name(d)].insert(key);
            auto [it, inserted] = model.symbols.try_emplace(key, Symbol{sig, {}, {}, {}});
            if (!inserted && (it->second.signature != sig || it->second.sources.front().slots != d.slots))
                conflicts.insert(key);
            it->second.sources.push_back(std::move(d));
        }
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
        for (auto &rule: rules) {
            const auto location = rule.source + ":" + std::to_string(rule.line) + ": ";
            auto it = model.symbols.find(rule.target);
            if (it == model.symbols.end()) {
                const auto reason = model.conflicts.contains(rule.target) ? "conflicting declarations: " :
                                    rule.target.find('(') != std::string::npos ? "unknown function: " : "unknown data symbol: ";
                throw std::runtime_error(location + reason + rule.target);
            }
            auto &symbol = it->second;
            if (rule.target.find('(') == std::string::npos && symbol.signature.kind != Kind::Global)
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
