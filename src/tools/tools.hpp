#pragma once

#include "http/http_message.hpp"
#include "proxy/scope.hpp"

#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace wireglass::tools {

std::string url_encode(std::string_view input);
bool url_decode(std::string_view input, std::string& out, std::string& out_error);

std::string base64_encode(std::span<const uint8_t> input, bool url_safe = false);
bool base64_decode(std::string_view input, std::vector<uint8_t>& out, std::string& out_error);

std::string hex_encode(std::span<const uint8_t> input);
bool hex_decode(std::string_view input, std::vector<uint8_t>& out, std::string& out_error);

std::string html_encode(std::string_view input);
std::string html_decode(std::string_view input);

std::string json_pretty(std::string_view input);
std::string json_minify(std::string_view input);

bool gzip_compress(std::span<const uint8_t> input, std::vector<uint8_t>& out, std::string& out_error);
bool gzip_decompress(std::span<const uint8_t> input, std::vector<uint8_t>& out, std::string& out_error);
bool deflate_compress(std::span<const uint8_t> input, std::vector<uint8_t>& out, std::string& out_error);
bool deflate_decompress(std::span<const uint8_t> input, std::vector<uint8_t>& out, std::string& out_error);

struct JwtInspection {
    bool valid_structure = false;
    std::string header_json;
    std::string payload_json;
    std::string signature_b64;
    bool signature_verified = false;
    std::string error;
};

JwtInspection inspect_jwt(std::string_view token);

enum class DiffKind {
    equal,
    added,
    removed,
    changed
};

struct DiffEntry {
    DiffKind kind = DiffKind::equal;
    size_t left_index = 0;
    size_t right_index = 0;
    std::string left_text;
    std::string right_text;
};

struct DiffSummary {
    size_t left_size = 0;
    size_t right_size = 0;
    size_t additions = 0;
    size_t removals = 0;
    size_t changes = 0;
    std::vector<DiffEntry> entries;
};

DiffSummary diff_lines(std::string_view left, std::string_view right);
DiffSummary diff_bytes(std::span<const uint8_t> left, std::span<const uint8_t> right);
DiffSummary diff_http_responses(const http::HttpResponse& left, const http::HttpResponse& right);

struct RepeaterResult {
    bool ok = false;
    http::HttpResponse response;
    std::string error;
};

RepeaterResult send_http_request(
    const http::HttpRequest& request,
    uint32_t timeout_ms = 10000,
    bool verify_tls = true,
    int max_redirects = 0);

enum class Severity {
    info,
    low,
    medium,
    high
};

struct ScannerFinding {
    std::string id;
    std::string title;
    Severity severity = Severity::info;
    std::string confidence;
    std::string host;
    std::string path;
    std::string evidence;
    std::string limitation;
};

std::vector<ScannerFinding> scan_passive(const http::HttpExchange& exchange);
const char* severity_name(Severity s) noexcept;

struct SitemapEntry {
    std::string host;
    std::string path;
    std::string method;
    int last_status = 0;
    bool in_scope = false;
    bool passive_observed = true;
};

std::vector<SitemapEntry> build_sitemap(
    const std::vector<http::HttpExchange>& history,
    const proxy::Scope& scope);

}
