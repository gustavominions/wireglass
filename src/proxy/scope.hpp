#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace wireglass::proxy {

struct ScopeRule {
    bool include = true;
    std::string host_pattern;
    std::string path_prefix;
};

class Scope {
public:
    void add_rule(ScopeRule rule);
    void clear();
    const std::vector<ScopeRule>& rules() const noexcept;
    bool empty() const noexcept;

    bool is_in_scope(std::string_view host, std::string_view path) const noexcept;

private:
    std::vector<ScopeRule> rules_;
};

}
