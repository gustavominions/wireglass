#pragma once

#include "http/http_message.hpp"
#include "proxy/scope.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace wireglass::tools {

enum class IntruderStrategy {
    sniper,
    battering_ram,
    pitchfork,
    cluster_bomb
};

struct IntruderConfig {
    std::string request_template;
    std::string host;
    uint16_t port = 80;
    bool tls = false;
    IntruderStrategy strategy = IntruderStrategy::sniper;
    std::vector<std::vector<std::string>> payload_sets;
    uint32_t delay_ms = 50;
    size_t max_requests = 500;
    uint32_t timeout_ms = 5000;
    std::string grep_pattern;
    bool operator_confirmed = false;
};

struct IntruderItemResult {
    size_t index = 0;
    std::vector<std::string> payloads;
    int status_code = 0;
    size_t response_length = 0;
    double duration_ms = 0.0;
    bool grep_matched = false;
    std::string error;
};

struct IntruderRunSummary {
    bool ok = false;
    bool cancelled = false;
    std::string error;
    std::vector<IntruderItemResult> items;
};

std::vector<std::pair<size_t, size_t>> find_payload_positions(std::string_view tmpl);
std::vector<std::pair<std::vector<std::string>, std::string>> expand_intruder_requests(
    const IntruderConfig& config);

IntruderRunSummary run_intruder(
    const IntruderConfig& config,
    const proxy::Scope& scope,
    const std::atomic<bool>& cancel_flag);

}
