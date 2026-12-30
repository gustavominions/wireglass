#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace wireglass::http {

struct HttpHeader {
    std::string name;
    std::string value;
};

struct HttpRequest {
    std::string method;
    std::string raw_target;
    std::string scheme;
    std::string host;
    uint16_t port = 80;
    std::string path;
    std::string query;
    std::string version = "HTTP/1.1";
    std::vector<HttpHeader> headers;
    std::vector<uint8_t> body;

    std::optional<std::string> first_header(std::string_view name) const;
    std::vector<std::string> all_headers(std::string_view name) const;
};

struct HttpResponse {
    std::string version = "HTTP/1.1";
    int status_code = 0;
    std::string reason;
    std::vector<HttpHeader> headers;
    std::vector<uint8_t> body;
    double duration_ms = 0.0;

    std::optional<std::string> first_header(std::string_view name) const;
    std::vector<std::string> all_headers(std::string_view name) const;
};

struct HttpExchange {
    uint64_t id = 0;
    HttpRequest request;
    HttpResponse response;
    bool has_response = false;
    bool intercepted = false;
    bool tls = false;
    std::string origin = "proxy";
    std::string error;
};

bool iequals(std::string_view a, std::string_view b) noexcept;
bool parse_http_request(std::span<const uint8_t> raw, HttpRequest& out_req, std::string& out_error);
bool parse_http_response(std::span<const uint8_t> raw, HttpResponse& out_resp, std::string& out_error);
std::vector<uint8_t> serialize_http_request(const HttpRequest& req, bool origin_form = true);
std::vector<uint8_t> serialize_http_response(const HttpResponse& resp);
HttpExchange redact_sensitive(const HttpExchange& exchange);

}
