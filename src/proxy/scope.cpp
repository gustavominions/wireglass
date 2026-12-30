#include "proxy/scope.hpp"

#include <algorithm>
#include <cctype>

namespace wireglass::proxy {

namespace {

std::string to_lower(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

bool match_host(std::string_view pattern, std::string_view host) noexcept {
    if (pattern.empty() || pattern == "*") {
        return true;
    }
    const std::string p = to_lower(pattern);
    const std::string h = to_lower(host);
    if (p.starts_with("*.")) {
        const std::string_view suffix = std::string_view(p).substr(1);
        const std::string_view bare = std::string_view(p).substr(2);
        return h == bare || (h.size() > suffix.size() && std::string_view(h).ends_with(suffix));
    }
    return p == h;
}

bool match_path(std::string_view prefix, std::string_view path) noexcept {
    if (prefix.empty() || prefix == "/") {
        return true;
    }
    return path.starts_with(prefix);
}

}

void Scope::add_rule(ScopeRule rule) {
    rules_.push_back(std::move(rule));
}

void Scope::clear() {
    rules_.clear();
}

const std::vector<ScopeRule>& Scope::rules() const noexcept {
    return rules_;
}

bool Scope::empty() const noexcept {
    return rules_.empty();
}

bool Scope::is_in_scope(std::string_view host, std::string_view path) const noexcept {
    bool included = false;
    for (const auto& rule : rules_) {
        if (!rule.include && match_host(rule.host_pattern, host) && match_path(rule.path_prefix, path)) {
            return false;
        }
        if (rule.include && match_host(rule.host_pattern, host) && match_path(rule.path_prefix, path)) {
            included = true;
        }
    }
    return included;
}

}
