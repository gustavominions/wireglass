#include "tools/intruder.hpp"

#include "tools/tools.hpp"

#include <algorithm>
#include <chrono>
#include <regex>
#include <thread>

namespace wireglass::tools {

namespace {

constexpr std::string_view kMarker = "@@";

std::string apply_substitutions(
    std::string_view tmpl,
    const std::vector<std::pair<size_t, size_t>>& positions,
    const std::vector<std::string>& values) {
    std::string out;
    size_t cursor = 0;
    for (size_t i = 0; i < positions.size(); ++i) {
        const auto [start, end] = positions[i];
        out.append(tmpl.substr(cursor, start - cursor));
        if (i < values.size()) {
            out.append(values[i]);
        } else {
            out.append(tmpl.substr(start + kMarker.size(), end - start - 2 * kMarker.size()));
        }
        cursor = end;
    }
    out.append(tmpl.substr(cursor));
    return out;
}

}

std::vector<std::pair<size_t, size_t>> find_payload_positions(std::string_view tmpl) {
    std::vector<std::pair<size_t, size_t>> positions;
    size_t pos = 0;
    while (pos < tmpl.size()) {
        const size_t open = tmpl.find(kMarker, pos);
        if (open == std::string_view::npos) break;
        const size_t close = tmpl.find(kMarker, open + kMarker.size());
        if (close == std::string_view::npos) break;
        positions.emplace_back(open, close + kMarker.size());
        pos = close + kMarker.size();
    }
    return positions;
}

std::vector<std::pair<std::vector<std::string>, std::string>> expand_intruder_requests(
    const IntruderConfig& config) {
    std::vector<std::pair<std::vector<std::string>, std::string>> expanded;
    const auto positions = find_payload_positions(config.request_template);
    if (positions.empty() || config.payload_sets.empty()) {
        return expanded;
    }

    const size_t limit = config.max_requests > 0 ? config.max_requests : 500;
    std::vector<std::string> defaults;
    for (const auto& [s, e] : positions) {
        defaults.emplace_back(config.request_template.substr(s + kMarker.size(), e - s - 2 * kMarker.size()));
    }

    if (config.strategy == IntruderStrategy::sniper) {
        for (size_t pos_idx = 0; pos_idx < positions.size() && expanded.size() < limit; ++pos_idx) {
            for (const auto& p : config.payload_sets[0]) {
                if (expanded.size() >= limit) break;
                auto vals = defaults;
                vals[pos_idx] = p;
                expanded.emplace_back(std::vector<std::string>{p}, apply_substitutions(config.request_template, positions, vals));
            }
        }
    } else if (config.strategy == IntruderStrategy::battering_ram) {
        for (const auto& p : config.payload_sets[0]) {
            if (expanded.size() >= limit) break;
            std::vector<std::string> vals(positions.size(), p);
            expanded.emplace_back(std::vector<std::string>{p}, apply_substitutions(config.request_template, positions, vals));
        }
    } else if (config.strategy == IntruderStrategy::pitchfork) {
        size_t count = config.payload_sets[0].size();
        for (size_t s = 0; s < std::min(positions.size(), config.payload_sets.size()); ++s) {
            count = std::min(count, config.payload_sets[s].size());
        }
        for (size_t i = 0; i < count && expanded.size() < limit; ++i) {
            std::vector<std::string> vals = defaults;
            std::vector<std::string> used;
            for (size_t s = 0; s < std::min(positions.size(), config.payload_sets.size()); ++s) {
                vals[s] = config.payload_sets[s][i];
                used.push_back(vals[s]);
            }
            expanded.emplace_back(std::move(used), apply_substitutions(config.request_template, positions, vals));
        }
    } else if (config.strategy == IntruderStrategy::cluster_bomb) {
        const size_t dims = std::min(positions.size(), config.payload_sets.size());
        std::vector<size_t> indices(dims, 0);
        bool empty_dim = false;
        for (size_t d = 0; d < dims; ++d) {
            if (config.payload_sets[d].empty()) empty_dim = true;
        }
        while (!empty_dim && expanded.size() < limit) {
            std::vector<std::string> vals = defaults;
            std::vector<std::string> used;
            for (size_t d = 0; d < dims; ++d) {
                vals[d] = config.payload_sets[d][indices[d]];
                used.push_back(vals[d]);
            }
            expanded.emplace_back(std::move(used), apply_substitutions(config.request_template, positions, vals));

            size_t d = dims;
            bool carry = true;
            while (d-- > 0 && carry) {
                indices[d] += 1;
                if (indices[d] < config.payload_sets[d].size()) {
                    carry = false;
                } else {
                    indices[d] = 0;
                }
            }
            if (carry) break;
        }
    }

    return expanded;
}

IntruderRunSummary run_intruder(
    const IntruderConfig& config,
    const proxy::Scope& scope,
    const std::atomic<bool>& cancel_flag) {
    IntruderRunSummary summary;
    if (!config.operator_confirmed) {
        summary.error = "intruder requires explicit operator confirmation before running";
        return summary;
    }
    if (scope.empty()) {
        summary.error = "intruder requires an explicit allowed scope";
        return summary;
    }

    const auto generated = expand_intruder_requests(config);
    if (generated.empty()) {
        summary.error = "no payload positions (@@...@@) or payloads configured";
        return summary;
    }

    std::regex grep_rx;
    bool use_grep = false;
    if (!config.grep_pattern.empty()) {
        try {
            grep_rx = std::regex(config.grep_pattern);
            use_grep = true;
        } catch (const std::regex_error& e) {
            summary.error = std::string("invalid grep regex: ") + e.what();
            return summary;
        }
    }

    for (size_t i = 0; i < generated.size(); ++i) {
        if (cancel_flag.load()) {
            summary.cancelled = true;
            break;
        }

        const auto& [payloads, raw_req] = generated[i];
        http::HttpRequest req;
        std::string parse_err;
        IntruderItemResult item;
        item.index = i;
        item.payloads = payloads;

        if (!http::parse_http_request(
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw_req.data()), raw_req.size()),
                req,
                parse_err)) {
            item.error = parse_err;
            summary.items.push_back(std::move(item));
            continue;
        }
        if (!config.host.empty()) {
            req.host = config.host;
        }
        if (config.port != 0) {
            req.port = config.port;
        }
        req.scheme = config.tls ? "https" : "http";

        if (!scope.is_in_scope(req.host, req.path)) {
            summary.error = "target " + req.host + req.path + " is outside allowed scope";
            return summary;
        }

        const auto res = send_http_request(req, config.timeout_ms, true, 0);
        if (!res.ok) {
            item.error = res.error;
        } else {
            item.status_code = res.response.status_code;
            item.response_length = res.response.body.size();
            item.duration_ms = res.response.duration_ms;
            if (use_grep) {
                const auto wire = http::serialize_http_response(res.response);
                const std::string text(reinterpret_cast<const char*>(wire.data()), wire.size());
                item.grep_matched = std::regex_search(text, grep_rx);
            }
        }
        summary.items.push_back(std::move(item));

        if (config.delay_ms > 0 && i + 1 < generated.size() && !cancel_flag.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(config.delay_ms));
        }
    }

    summary.ok = true;
    return summary;
}

}
