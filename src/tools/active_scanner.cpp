#include "tools/active_scanner.hpp"

#include <chrono>
#include <thread>

namespace wireglass::tools {

ActiveScanResult run_active_scan(
    const http::HttpRequest& base_request,
    const ActiveScanConfig& config,
    const proxy::Scope& scope,
    const std::atomic<bool>& cancel_flag) {
    ActiveScanResult result;
    if (!config.operator_confirmed) {
        result.error = "active scanner is disabled by default and requires explicit operator confirmation";
        return result;
    }
    if (scope.empty() || !scope.is_in_scope(base_request.host, base_request.path)) {
        result.error = "target is outside configured scope; active scan blocked by core engine";
        return result;
    }

    const uint32_t delay = std::max<uint32_t>(config.delay_ms, 50);

    // check 1: OPTIONS method discovery (non-destructive)
    if (!cancel_flag.load() && result.requests_sent < config.max_requests) {
        http::HttpRequest opt_req = base_request;
        opt_req.method = "OPTIONS";
        opt_req.body.clear();
        const auto res = send_http_request(opt_req, config.timeout_ms, true, 0);
        ++result.requests_sent;
        if (res.ok) {
            if (const auto allow = res.response.first_header("Allow")) {
                if (allow->find("TRACE") != std::string::npos) {
                    ActiveScanFinding f;
                    f.finding = {
                        "WG-ACTIVE-TRACE",
                        "TRACE method advertised in Allow header",
                        Severity::low,
                        "firm",
                        opt_req.host,
                        opt_req.path,
                        "OPTIONS response included Allow: " + *allow,
                        "non-destructive header check; TRACE execution was not attempted"};
                    f.probe_request = opt_req;
                    f.probe_response = res.response;
                    result.findings.push_back(std::move(f));
                }
            }
        }
        if (delay > 0 && !cancel_flag.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(delay));
        }
    }

    // check 2: CORS origin reflection with credentials (non-destructive)
    if (!cancel_flag.load() && result.requests_sent < config.max_requests) {
        http::HttpRequest cors_req = base_request;
        cors_req.method = "GET";
        cors_req.body.clear();
        const std::string probe_origin = "https://probe.wireglass.invalid";
        cors_req.headers.push_back({"Origin", probe_origin});
        const auto res = send_http_request(cors_req, config.timeout_ms, true, 0);
        ++result.requests_sent;
        if (res.ok) {
            const auto acao = res.response.first_header("Access-Control-Allow-Origin");
            const auto acac = res.response.first_header("Access-Control-Allow-Credentials");
            if (acao && *acao == probe_origin && acac && http::iequals(*acac, "true")) {
                ActiveScanFinding f;
                f.finding = {
                    "WG-ACTIVE-CORS-REFLECT",
                    "CORS reflects untrusted Origin with Allow-Credentials",
                    Severity::high,
                    "firm",
                    cors_req.host,
                    cors_req.path,
                    "Access-Control-Allow-Origin echoed " + probe_origin + " alongside Access-Control-Allow-Credentials: true",
                    "verify whether endpoint serves sensitive authenticated data"};
                f.probe_request = cors_req;
                f.probe_response = res.response;
                result.findings.push_back(std::move(f));
            }
        }
    }

    result.cancelled = cancel_flag.load();
    result.ok = true;
    return result;
}

}
