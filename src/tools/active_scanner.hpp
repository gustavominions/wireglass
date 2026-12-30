#pragma once

#include "http/http_message.hpp"
#include "proxy/scope.hpp"
#include "tools/tools.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace wireglass::tools {

struct ActiveScanConfig {
    bool operator_confirmed = false;
    uint32_t delay_ms = 50;
    uint32_t timeout_ms = 5000;
    size_t max_requests = 100;
};

struct ActiveScanFinding {
    ScannerFinding finding;
    http::HttpRequest probe_request;
    http::HttpResponse probe_response;
};

struct ActiveScanResult {
    bool ok = false;
    bool cancelled = false;
    size_t requests_sent = 0;
    std::string error;
    std::vector<ActiveScanFinding> findings;
};

ActiveScanResult run_active_scan(
    const http::HttpRequest& base_request,
    const ActiveScanConfig& config,
    const proxy::Scope& scope,
    const std::atomic<bool>& cancel_flag);

}
