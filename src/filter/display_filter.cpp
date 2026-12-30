#include "filter/display_filter.hpp"

#include <cctype>
#include <charconv>
#include <regex>
#include <vector>

namespace wireglass::filter {

namespace {

enum class TokenKind {
    eof,
    identifier,
    integer,
    string_lit,
    lparen,
    rparen,
    lbrace,
    rbrace,
    comma,
    op_and,
    op_or,
    op_not,
    op_eq,
    op_ne,
    op_lt,
    op_le,
    op_gt,
    op_ge,
    op_contains,
    op_matches,
    op_in
};

struct Token {
    TokenKind kind = TokenKind::eof;
    std::string text;
    size_t offset = 0;
};

bool tokenize(std::string_view input, std::vector<Token>& tokens, FilterError& err) {
    tokens.clear();
    size_t i = 0;
    while (i < input.size()) {
        while (i < input.size() && std::isspace(static_cast<unsigned char>(input[i]))) {
            ++i;
        }
        if (i >= input.size()) {
            break;
        }

        const size_t start = i;
        const char c = input[i];

        if (c == '(') {
            tokens.push_back({TokenKind::lparen, "(", start});
            ++i;
        } else if (c == ')') {
            tokens.push_back({TokenKind::rparen, ")", start});
            ++i;
        } else if (c == '{') {
            tokens.push_back({TokenKind::lbrace, "{", start});
            ++i;
        } else if (c == '}') {
            tokens.push_back({TokenKind::rbrace, "}", start});
            ++i;
        } else if (c == ',') {
            tokens.push_back({TokenKind::comma, ",", start});
            ++i;
        } else if (c == '~') {
            tokens.push_back({TokenKind::op_matches, "~", start});
            ++i;
        } else if (c == '&' && i + 1 < input.size() && input[i + 1] == '&') {
            tokens.push_back({TokenKind::op_and, "&&", start});
            i += 2;
        } else if (c == '|' && i + 1 < input.size() && input[i + 1] == '|') {
            tokens.push_back({TokenKind::op_or, "||", start});
            i += 2;
        } else if (c == '=' && i + 1 < input.size() && input[i + 1] == '=') {
            tokens.push_back({TokenKind::op_eq, "==", start});
            i += 2;
        } else if (c == '!' && i + 1 < input.size() && input[i + 1] == '=') {
            tokens.push_back({TokenKind::op_ne, "!=", start});
            i += 2;
        } else if (c == '!') {
            tokens.push_back({TokenKind::op_not, "!", start});
            ++i;
        } else if (c == '<' && i + 1 < input.size() && input[i + 1] == '=') {
            tokens.push_back({TokenKind::op_le, "<=", start});
            i += 2;
        } else if (c == '<') {
            tokens.push_back({TokenKind::op_lt, "<", start});
            ++i;
        } else if (c == '>' && i + 1 < input.size() && input[i + 1] == '=') {
            tokens.push_back({TokenKind::op_ge, ">=", start});
            i += 2;
        } else if (c == '>') {
            tokens.push_back({TokenKind::op_gt, ">", start});
            ++i;
        } else if (c == '"') {
            ++i;
            std::string value;
            bool closed = false;
            while (i < input.size()) {
                if (input[i] == '\\' && i + 1 < input.size()) {
                    ++i;
                    value.push_back(input[i++]);
                } else if (input[i] == '"') {
                    ++i;
                    closed = true;
                    break;
                } else {
                    value.push_back(input[i++]);
                }
            }
            if (!closed) {
                err = {start, "unterminated string literal"};
                return false;
            }
            tokens.push_back({TokenKind::string_lit, std::move(value), start});
        } else if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == ':') {
            while (i < input.size() &&
                   (std::isalnum(static_cast<unsigned char>(input[i])) ||
                    input[i] == '.' || input[i] == '_' || input[i] == ':' || input[i] == '-' || input[i] == '/')) {
                ++i;
            }
            std::string word(input.substr(start, i - start));
            if (word == "and") {
                tokens.push_back({TokenKind::op_and, std::move(word), start});
            } else if (word == "or") {
                tokens.push_back({TokenKind::op_or, std::move(word), start});
            } else if (word == "not") {
                tokens.push_back({TokenKind::op_not, std::move(word), start});
            } else if (word == "contains") {
                tokens.push_back({TokenKind::op_contains, std::move(word), start});
            } else if (word == "matches") {
                tokens.push_back({TokenKind::op_matches, std::move(word), start});
            } else if (word == "in") {
                tokens.push_back({TokenKind::op_in, std::move(word), start});
            } else {
                bool all_digits = !word.empty();
                for (char ch : word) {
                    if (!std::isdigit(static_cast<unsigned char>(ch))) {
                        all_digits = false;
                        break;
                    }
                }
                tokens.push_back({all_digits ? TokenKind::integer : TokenKind::identifier, std::move(word), start});
            }
        } else {
            err = {start, std::string("unexpected character: '") + c + "'"};
            return false;
        }
    }

    tokens.push_back({TokenKind::eof, {}, input.size()});
    return true;
}

}

struct DisplayFilter::Node {
    enum class Kind {
        logical_and,
        logical_or,
        logical_not,
        presence,
        comparison,
        membership
    };

    Kind kind = Kind::presence;
    TokenKind op = TokenKind::eof;
    std::string field;
    std::string rhs_text;
    bool rhs_is_int = false;
    uint64_t rhs_uint = 0;
    bool has_cidr = false;
    uint32_t cidr_net = 0;
    uint32_t cidr_mask = 0;
    bool has_regex = false;
    std::regex compiled_regex;
    std::vector<std::string> set_values;
    std::unique_ptr<Node> left;
    std::unique_ptr<Node> right;
};

namespace {

bool parse_ipv4_cidr(std::string_view text, uint32_t& out_net, uint32_t& out_mask) noexcept;

class Parser {
public:
    explicit Parser(const std::vector<Token>& tokens, FilterError& err)
        : tokens_(tokens), err_(err) {}

    std::unique_ptr<DisplayFilter::Node> parse() {
        auto node = parse_or(0);
        if (!node) {
            return nullptr;
        }
        if (peek().kind != TokenKind::eof) {
            err_ = {peek().offset, "unexpected token: " + peek().text};
            return nullptr;
        }
        return node;
    }

private:
    static constexpr int kMaxDepth = 64;

    const Token& peek() const noexcept {
        return tokens_[pos_];
    }

    const Token& advance() noexcept {
        if (pos_ + 1 < tokens_.size()) {
            return tokens_[pos_++];
        }
        return tokens_.back();
    }

    std::unique_ptr<DisplayFilter::Node> parse_or(int depth) {
        if (depth > kMaxDepth) {
            err_ = {peek().offset, "filter nesting depth limit exceeded"};
            return nullptr;
        }
        auto left = parse_and(depth + 1);
        if (!left) {
            return nullptr;
        }
        while (peek().kind == TokenKind::op_or) {
            advance();
            auto right = parse_and(depth + 1);
            if (!right) {
                return nullptr;
            }
            auto node = std::make_unique<DisplayFilter::Node>();
            node->kind = DisplayFilter::Node::Kind::logical_or;
            node->left = std::move(left);
            node->right = std::move(right);
            left = std::move(node);
        }
        return left;
    }

    std::unique_ptr<DisplayFilter::Node> parse_and(int depth) {
        auto left = parse_unary(depth + 1);
        if (!left) {
            return nullptr;
        }
        while (peek().kind == TokenKind::op_and) {
            advance();
            auto right = parse_unary(depth + 1);
            if (!right) {
                return nullptr;
            }
            auto node = std::make_unique<DisplayFilter::Node>();
            node->kind = DisplayFilter::Node::Kind::logical_and;
            node->left = std::move(left);
            node->right = std::move(right);
            left = std::move(node);
        }
        return left;
    }

    std::unique_ptr<DisplayFilter::Node> parse_unary(int depth) {
        if (depth > kMaxDepth) {
            err_ = {peek().offset, "filter nesting depth limit exceeded"};
            return nullptr;
        }
        if (peek().kind == TokenKind::op_not) {
            advance();
            auto inner = parse_unary(depth + 1);
            if (!inner) {
                return nullptr;
            }
            auto node = std::make_unique<DisplayFilter::Node>();
            node->kind = DisplayFilter::Node::Kind::logical_not;
            node->left = std::move(inner);
            return node;
        }
        return parse_primary(depth + 1);
    }

    std::unique_ptr<DisplayFilter::Node> parse_primary(int depth) {
        if (peek().kind == TokenKind::lparen) {
            const size_t open_off = advance().offset;
            auto inner = parse_or(depth + 1);
            if (!inner) {
                return nullptr;
            }
            if (peek().kind != TokenKind::rparen) {
                err_ = {open_off, "missing closing parenthesis"};
                return nullptr;
            }
            advance();
            return inner;
        }

        if (peek().kind != TokenKind::identifier) {
            err_ = {peek().offset, "expected field or protocol identifier"};
            return nullptr;
        }

        const Token lhs = advance();
        const TokenKind next = peek().kind;
        if (next == TokenKind::op_in) {
            advance();
            if (peek().kind != TokenKind::lbrace) {
                err_ = {peek().offset, "expected '{' after 'in'"};
                return nullptr;
            }
            advance();
            auto node = std::make_unique<DisplayFilter::Node>();
            node->kind = DisplayFilter::Node::Kind::membership;
            node->field = lhs.text;
            while (peek().kind != TokenKind::rbrace && peek().kind != TokenKind::eof) {
                const Token val = peek();
                if (val.kind != TokenKind::integer && val.kind != TokenKind::string_lit &&
                    val.kind != TokenKind::identifier) {
                    err_ = {val.offset, "expected literal inside membership set"};
                    return nullptr;
                }
                advance();
                node->set_values.push_back(val.text);
                if (peek().kind == TokenKind::comma) {
                    advance();
                } else {
                    break;
                }
            }
            if (peek().kind != TokenKind::rbrace) {
                err_ = {peek().offset, "expected '}' to close membership set"};
                return nullptr;
            }
            advance();
            return node;
        }
        if (next == TokenKind::op_eq || next == TokenKind::op_ne ||
            next == TokenKind::op_lt || next == TokenKind::op_le ||
            next == TokenKind::op_gt || next == TokenKind::op_ge ||
            next == TokenKind::op_contains || next == TokenKind::op_matches) {
            advance();
            const Token rhs = peek();
            if (rhs.kind != TokenKind::integer &&
                rhs.kind != TokenKind::string_lit &&
                rhs.kind != TokenKind::identifier) {
                err_ = {rhs.offset, "expected value after comparison operator"};
                return nullptr;
            }
            advance();

            auto node = std::make_unique<DisplayFilter::Node>();
            node->kind = DisplayFilter::Node::Kind::comparison;
            node->op = next;
            node->field = lhs.text;
            node->rhs_text = rhs.text;
            if (rhs.kind == TokenKind::integer) {
                uint64_t parsed = 0;
                const auto [ptr, ec] = std::from_chars(rhs.text.data(), rhs.text.data() + rhs.text.size(), parsed);
                if (ec == std::errc{} && ptr == rhs.text.data() + rhs.text.size()) {
                    node->rhs_is_int = true;
                    node->rhs_uint = parsed;
                }
            }
            if ((next == TokenKind::op_eq || next == TokenKind::op_ne) &&
                parse_ipv4_cidr(rhs.text, node->cidr_net, node->cidr_mask)) {
                node->has_cidr = true;
            }
            if (next == TokenKind::op_matches) {
                try {
                    node->compiled_regex = std::regex(rhs.text);
                    node->has_regex = true;
                } catch (const std::regex_error& e) {
                    err_ = {rhs.offset, std::string("invalid regex: ") + e.what()};
                    return nullptr;
                }
            }
            return node;
        }

        auto node = std::make_unique<DisplayFilter::Node>();
        node->kind = DisplayFilter::Node::Kind::presence;
        node->field = lhs.text;
        return node;
    }

    const std::vector<Token>& tokens_;
    FilterError& err_;
    size_t pos_ = 0;
};

bool parse_ipv4_addr(std::string_view text, uint32_t& out) noexcept {
    uint32_t acc = 0;
    int parts = 0;
    size_t pos = 0;
    while (pos < text.size() && parts < 4) {
        size_t dot = text.find('.', pos);
        if (dot == std::string_view::npos) dot = text.size();
        const std::string_view seg = text.substr(pos, dot - pos);
        uint32_t val = 0;
        const auto [ptr, ec] = std::from_chars(seg.data(), seg.data() + seg.size(), val);
        if (ec != std::errc{} || ptr != seg.data() + seg.size() || val > 255) {
            return false;
        }
        acc = (acc << 8) | val;
        ++parts;
        pos = dot + 1;
    }
    if (parts != 4 || pos <= text.size()) {
        return false;
    }
    out = acc;
    return true;
}

bool parse_ipv4_cidr(std::string_view text, uint32_t& out_net, uint32_t& out_mask) noexcept {
    const size_t slash = text.find('/');
    if (slash == std::string_view::npos) {
        return false;
    }
    uint32_t ip = 0;
    if (!parse_ipv4_addr(text.substr(0, slash), ip)) {
        return false;
    }
    const std::string_view pfx = text.substr(slash + 1);
    uint32_t bits = 0;
    const auto [ptr, ec] = std::from_chars(pfx.data(), pfx.data() + pfx.size(), bits);
    if (ec != std::errc{} || ptr != pfx.data() + pfx.size() || bits > 32) {
        return false;
    }
    out_mask = bits == 0 ? 0u : (0xFFFFFFFFu << (32 - bits));
    out_net = ip & out_mask;
    return true;
}

bool compare_u64(uint64_t lhs, TokenKind op, uint64_t rhs) noexcept {
    switch (op) {
    case TokenKind::op_eq: return lhs == rhs;
    case TokenKind::op_ne: return lhs != rhs;
    case TokenKind::op_lt: return lhs < rhs;
    case TokenKind::op_le: return lhs <= rhs;
    case TokenKind::op_gt: return lhs > rhs;
    case TokenKind::op_ge: return lhs >= rhs;
    default: return false;
    }
}

bool compare_str(std::string_view lhs, TokenKind op, std::string_view rhs) noexcept {
    switch (op) {
    case TokenKind::op_eq: return lhs == rhs;
    case TokenKind::op_ne: return lhs != rhs;
    case TokenKind::op_lt: return lhs < rhs;
    case TokenKind::op_le: return lhs <= rhs;
    case TokenKind::op_gt: return lhs > rhs;
    case TokenKind::op_ge: return lhs >= rhs;
    case TokenKind::op_contains: return lhs.find(rhs) != std::string_view::npos;
    default: return false;
    }
}

bool match_cidr_string(std::string_view addr_str, uint32_t net, uint32_t mask, TokenKind op) noexcept {
    uint32_t ip = 0;
    if (!parse_ipv4_addr(addr_str, ip)) {
        return false;
    }
    const bool in_net = (ip & mask) == net;
    return op == TokenKind::op_eq ? in_net : !in_net;
}

bool eval_node(
    const DisplayFilter::Node& node,
    const packet::Packet& pkt,
    const packet::PacketAnnotation* ann) noexcept {
    switch (node.kind) {
    case DisplayFilter::Node::Kind::logical_and:
        return eval_node(*node.left, pkt, ann) && eval_node(*node.right, pkt, ann);
    case DisplayFilter::Node::Kind::logical_or:
        return eval_node(*node.left, pkt, ann) || eval_node(*node.right, pkt, ann);
    case DisplayFilter::Node::Kind::logical_not:
        return !eval_node(*node.left, pkt, ann);
    case DisplayFilter::Node::Kind::presence:
        if (node.field == "frame.len" || node.field == "frame.number") {
            return true;
        }
        if (node.field == "frame.marked") {
            return ann != nullptr && ann->marked;
        }
        if (node.field == "frame.comment") {
            return ann != nullptr && !ann->comment.empty();
        }
        return pkt.has_protocol(node.field) || pkt.find_field(node.field) != nullptr;
    case DisplayFilter::Node::Kind::membership: {
        std::vector<std::string> candidates;
        if (node.field == "tcp.port") {
            if (const auto* f = pkt.find_field("tcp.srcport")) candidates.push_back(f->display_value);
            if (const auto* f = pkt.find_field("tcp.dstport")) candidates.push_back(f->display_value);
        } else if (node.field == "udp.port") {
            if (const auto* f = pkt.find_field("udp.srcport")) candidates.push_back(f->display_value);
            if (const auto* f = pkt.find_field("udp.dstport")) candidates.push_back(f->display_value);
        } else if (node.field == "ip.addr") {
            candidates.push_back(pkt.source_endpoint);
            candidates.push_back(pkt.destination_endpoint);
        } else if (const auto* f = pkt.find_field(node.field)) {
            if (std::holds_alternative<std::string>(f->value)) {
                candidates.push_back(std::get<std::string>(f->value));
            } else {
                candidates.push_back(f->display_value);
            }
        }
        for (const auto& c : candidates) {
            for (const auto& v : node.set_values) {
                if (c == v) return true;
            }
        }
        return false;
    }
    case DisplayFilter::Node::Kind::comparison: {
        if (node.field == "frame.marked") {
            const bool lhs = ann != nullptr && ann->marked;
            const bool rhs = (node.rhs_text == "true" || node.rhs_text == "1");
            return node.op == TokenKind::op_eq ? (lhs == rhs) : (lhs != rhs);
        }
        if (node.field == "frame.comment") {
            const std::string_view lhs = ann ? std::string_view(ann->comment) : std::string_view{};
            if (node.op == TokenKind::op_matches && node.has_regex) {
                return std::regex_search(lhs.begin(), lhs.end(), node.compiled_regex);
            }
            return compare_str(lhs, node.op, node.rhs_text);
        }
        if (node.field == "frame.len" && node.rhs_is_int) {
            return compare_u64(pkt.captured_length, node.op, node.rhs_uint);
        }
        if (node.field == "frame.number" && node.rhs_is_int) {
            return compare_u64(pkt.id, node.op, node.rhs_uint);
        }
        if (node.field == "ip.addr") {
            if (node.has_cidr) {
                return match_cidr_string(pkt.source_endpoint, node.cidr_net, node.cidr_mask, node.op) ||
                       match_cidr_string(pkt.destination_endpoint, node.cidr_net, node.cidr_mask, node.op);
            }
            return compare_str(pkt.source_endpoint, node.op, node.rhs_text) ||
                   compare_str(pkt.destination_endpoint, node.op, node.rhs_text);
        }
        if (node.field == "tcp.port") {
            const auto* sp = pkt.find_field("tcp.srcport");
            const auto* dp = pkt.find_field("tcp.dstport");
            bool matched = false;
            if (sp && node.rhs_is_int && std::holds_alternative<uint64_t>(sp->value)) {
                matched = matched || compare_u64(std::get<uint64_t>(sp->value), node.op, node.rhs_uint);
            }
            if (dp && node.rhs_is_int && std::holds_alternative<uint64_t>(dp->value)) {
                matched = matched || compare_u64(std::get<uint64_t>(dp->value), node.op, node.rhs_uint);
            }
            return matched;
        }
        if (node.field == "udp.port") {
            const auto* sp = pkt.find_field("udp.srcport");
            const auto* dp = pkt.find_field("udp.dstport");
            bool matched = false;
            if (sp && node.rhs_is_int && std::holds_alternative<uint64_t>(sp->value)) {
                matched = matched || compare_u64(std::get<uint64_t>(sp->value), node.op, node.rhs_uint);
            }
            if (dp && node.rhs_is_int && std::holds_alternative<uint64_t>(dp->value)) {
                matched = matched || compare_u64(std::get<uint64_t>(dp->value), node.op, node.rhs_uint);
            }
            return matched;
        }

        const auto* field = pkt.find_field(node.field);
        if (!field) {
            return false;
        }
        if (node.has_cidr && std::holds_alternative<std::string>(field->value)) {
            return match_cidr_string(std::get<std::string>(field->value), node.cidr_net, node.cidr_mask, node.op);
        }
        if (node.op == TokenKind::op_matches && node.has_regex) {
            const std::string& target = std::holds_alternative<std::string>(field->value)
                                            ? std::get<std::string>(field->value)
                                            : field->display_value;
            return std::regex_search(target, node.compiled_regex);
        }
        if (node.op == TokenKind::op_contains) {
            if (std::holds_alternative<std::string>(field->value)) {
                return compare_str(std::get<std::string>(field->value), node.op, node.rhs_text);
            }
            return compare_str(field->display_value, node.op, node.rhs_text);
        }
        if (std::holds_alternative<uint64_t>(field->value) && node.rhs_is_int) {
            return compare_u64(std::get<uint64_t>(field->value), node.op, node.rhs_uint);
        }
        if (std::holds_alternative<bool>(field->value)) {
            const bool lhs = std::get<bool>(field->value);
            const bool rhs = (node.rhs_text == "true" || node.rhs_text == "1");
            if (node.op == TokenKind::op_eq) return lhs == rhs;
            if (node.op == TokenKind::op_ne) return lhs != rhs;
            return false;
        }
        if (std::holds_alternative<std::string>(field->value)) {
            return compare_str(std::get<std::string>(field->value), node.op, node.rhs_text);
        }
        return compare_str(field->display_value, node.op, node.rhs_text);
    }
    }
    return false;
}

}

DisplayFilter::DisplayFilter() = default;
DisplayFilter::~DisplayFilter() = default;
DisplayFilter::DisplayFilter(DisplayFilter&&) noexcept = default;
DisplayFilter& DisplayFilter::operator=(DisplayFilter&&) noexcept = default;

bool DisplayFilter::empty() const noexcept {
    return root_ == nullptr;
}

bool DisplayFilter::matches(
    const packet::Packet& packet,
    const packet::PacketAnnotation* annotation) const noexcept {
    if (!root_) {
        return true;
    }
    return eval_node(*root_, packet, annotation);
}

bool DisplayFilter::compile(std::string_view expression, DisplayFilter& out_filter, FilterError& out_error) {
    out_error = {};
    out_filter.root_.reset();

    size_t non_space = 0;
    while (non_space < expression.size() && std::isspace(static_cast<unsigned char>(expression[non_space]))) {
        ++non_space;
    }
    if (non_space == expression.size()) {
        return true;
    }

    std::vector<Token> tokens;
    if (!tokenize(expression, tokens, out_error)) {
        return false;
    }

    Parser parser(tokens, out_error);
    auto root = parser.parse();
    if (!root) {
        return false;
    }

    out_filter.root_ = std::move(root);
    return true;
}

}
