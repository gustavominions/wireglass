#include "http/http_message.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>

namespace wireglass::http {

namespace {

std::string_view trim_ows(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
        s.remove_suffix(1);
    }
    return s;
}

void parse_host_port(std::string_view authority, std::string& out_host, uint16_t& out_port, uint16_t default_port) {
    out_port = default_port;
    const size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos && authority.find(']') == std::string_view::npos) {
        out_host = std::string(authority.substr(0, colon));
        const std::string_view port_sv = authority.substr(colon + 1);
        uint16_t p = 0;
        const auto [ptr, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), p);
        if (ec == std::errc{} && ptr == port_sv.data() + port_sv.size() && p > 0) {
            out_port = p;
        }
    } else {
        out_host = std::string(authority);
    }
}

void split_target_components(HttpRequest& req) {
    std::string_view target = req.raw_target;
    if (req.method == "CONNECT") {
        req.scheme = "https";
        parse_host_port(target, req.host, req.port, 443);
        req.path.clear();
        req.query.clear();
        return;
    }

    if (target.starts_with("http://") || target.starts_with("https://")) {
        const size_t sep = target.find("://");
        req.scheme = std::string(target.substr(0, sep));
        const uint16_t def_port = req.scheme == "https" ? 443 : 80;
        const std::string_view rest = target.substr(sep + 3);
        const size_t slash = rest.find('/');
        const std::string_view authority = slash == std::string_view::npos ? rest : rest.substr(0, slash);
        parse_host_port(authority, req.host, req.port, def_port);
        target = slash == std::string_view::npos ? "/" : rest.substr(slash);
    } else {
        req.scheme = "http";
        if (const auto host_hdr = req.first_header("Host")) {
            parse_host_port(*host_hdr, req.host, req.port, 80);
        }
    }

    const size_t q = target.find('?');
    if (q == std::string_view::npos) {
        req.path = std::string(target);
        req.query.clear();
    } else {
        req.path = std::string(target.substr(0, q));
        req.query = std::string(target.substr(q + 1));
    }
}

}

bool iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::optional<std::string> HttpRequest::first_header(std::string_view name) const {
    for (const auto& h : headers) {
        if (iequals(h.name, name)) {
            return h.value;
        }
    }
    return std::nullopt;
}

std::vector<std::string> HttpRequest::all_headers(std::string_view name) const {
    std::vector<std::string> out;
    for (const auto& h : headers) {
        if (iequals(h.name, name)) {
            out.push_back(h.value);
        }
    }
    return out;
}

std::optional<std::string> HttpResponse::first_header(std::string_view name) const {
    for (const auto& h : headers) {
        if (iequals(h.name, name)) {
            return h.value;
        }
    }
    return std::nullopt;
}

std::vector<std::string> HttpResponse::all_headers(std::string_view name) const {
    std::vector<std::string> out;
    for (const auto& h : headers) {
        if (iequals(h.name, name)) {
            out.push_back(h.value);
        }
    }
    return out;
}

bool parse_http_request(std::span<const uint8_t> raw, HttpRequest& out_req, std::string& out_error) {
    out_req = {};
    out_error.clear();
    const std::string_view text(reinterpret_cast<const char*>(raw.data()), raw.size());
    const size_t hdr_end = text.find("\r\n\r\n");
    if (hdr_end == std::string_view::npos) {
        out_error = "incomplete http request headers";
        return false;
    }

    const std::string_view head = text.substr(0, hdr_end);
    const size_t first_crlf = head.find("\r\n");
    const std::string_view start_line = first_crlf == std::string_view::npos ? head : head.substr(0, first_crlf);

    const size_t sp1 = start_line.find(' ');
    if (sp1 == std::string_view::npos) {
        out_error = "malformed http request line";
        return false;
    }
    const size_t sp2 = start_line.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos) {
        out_error = "malformed http request line (missing version)";
        return false;
    }

    out_req.method = std::string(start_line.substr(0, sp1));
    out_req.raw_target = std::string(start_line.substr(sp1 + 1, sp2 - sp1 - 1));
    out_req.version = std::string(start_line.substr(sp2 + 1));

    if (first_crlf != std::string_view::npos) {
        size_t pos = first_crlf + 2;
        while (pos < head.size()) {
            const size_t next = head.find("\r\n", pos);
            const size_t end = next == std::string_view::npos ? head.size() : next;
            const std::string_view line = head.substr(pos, end - pos);
            const size_t colon = line.find(':');
            if (colon == std::string_view::npos) {
                out_error = "malformed http header line";
                return false;
            }
            // keep original header order and duplicate headers intact
            out_req.headers.push_back({
                std::string(line.substr(0, colon)),
                std::string(trim_ows(line.substr(colon + 1)))});
            if (next == std::string_view::npos) {
                break;
            }
            pos = next + 2;
        }
    }

    split_target_components(out_req);
    const size_t body_offset = hdr_end + 4;
    if (body_offset < raw.size()) {
        out_req.body.assign(raw.begin() + static_cast<std::ptrdiff_t>(body_offset), raw.end());
    }
    return true;
}

bool parse_http_response(std::span<const uint8_t> raw, HttpResponse& out_resp, std::string& out_error) {
    out_resp = {};
    out_error.clear();
    const std::string_view text(reinterpret_cast<const char*>(raw.data()), raw.size());
    const size_t hdr_end = text.find("\r\n\r\n");
    if (hdr_end == std::string_view::npos) {
        out_error = "incomplete http response headers";
        return false;
    }

    const std::string_view head = text.substr(0, hdr_end);
    const size_t first_crlf = head.find("\r\n");
    const std::string_view status_line = first_crlf == std::string_view::npos ? head : head.substr(0, first_crlf);

    const size_t sp1 = status_line.find(' ');
    if (sp1 == std::string_view::npos) {
        out_error = "malformed http status line";
        return false;
    }
    out_resp.version = std::string(status_line.substr(0, sp1));
    const size_t sp2 = status_line.find(' ', sp1 + 1);
    const std::string_view code_sv = sp2 == std::string_view::npos
                                         ? status_line.substr(sp1 + 1)
                                         : status_line.substr(sp1 + 1, sp2 - sp1 - 1);
    int code = 0;
    const auto [ptr, ec] = std::from_chars(code_sv.data(), code_sv.data() + code_sv.size(), code);
    if (ec != std::errc{} || ptr != code_sv.data() + code_sv.size()) {
        out_error = "invalid http status code";
        return false;
    }
    out_resp.status_code = code;
    if (sp2 != std::string_view::npos) {
        out_resp.reason = std::string(status_line.substr(sp2 + 1));
    }

    if (first_crlf != std::string_view::npos) {
        size_t pos = first_crlf + 2;
        while (pos < head.size()) {
            const size_t next = head.find("\r\n", pos);
            const size_t end = next == std::string_view::npos ? head.size() : next;
            const std::string_view line = head.substr(pos, end - pos);
            const size_t colon = line.find(':');
            if (colon == std::string_view::npos) {
                out_error = "malformed http response header";
                return false;
            }
            out_resp.headers.push_back({
                std::string(line.substr(0, colon)),
                std::string(trim_ows(line.substr(colon + 1)))});
            if (next == std::string_view::npos) {
                break;
            }
            pos = next + 2;
        }
    }

    const size_t body_offset = hdr_end + 4;
    if (body_offset < raw.size()) {
        out_resp.body.assign(raw.begin() + static_cast<std::ptrdiff_t>(body_offset), raw.end());
    }
    return true;
}

std::vector<uint8_t> serialize_http_request(const HttpRequest& req, bool origin_form) {
    std::string target = req.raw_target;
    if (origin_form && req.method != "CONNECT") {
        target = req.path.empty() ? "/" : req.path;
        if (!req.query.empty()) {
            target += "?" + req.query;
        }
    }

    std::string head = req.method + " " + target + " " + req.version + "\r\n";
    bool has_host = false;
    for (const auto& h : req.headers) {
        if (iequals(h.name, "Proxy-Connection")) {
            continue;
        }
        if (iequals(h.name, "Host")) {
            has_host = true;
        }
        head += h.name + ": " + h.value + "\r\n";
    }
    if (!has_host && !req.host.empty()) {
        head += "Host: " + req.host;
        if ((req.scheme == "http" && req.port != 80) || (req.scheme == "https" && req.port != 443)) {
            head += ":" + std::to_string(req.port);
        }
        head += "\r\n";
    }
    head += "\r\n";

    std::vector<uint8_t> out(head.begin(), head.end());
    out.insert(out.end(), req.body.begin(), req.body.end());
    return out;
}

std::vector<uint8_t> serialize_http_response(const HttpResponse& resp) {
    std::string head = resp.version + " " + std::to_string(resp.status_code) + " " + resp.reason + "\r\n";
    for (const auto& h : resp.headers) {
        head += h.name + ": " + h.value + "\r\n";
    }
    head += "\r\n";
    std::vector<uint8_t> out(head.begin(), head.end());
    out.insert(out.end(), resp.body.begin(), resp.body.end());
    return out;
}

HttpExchange redact_sensitive(const HttpExchange& exchange) {
    HttpExchange copy = exchange;
    auto scrub = [](std::vector<HttpHeader>& headers) {
        for (auto& h : headers) {
            if (iequals(h.name, "Authorization") ||
                iequals(h.name, "Proxy-Authorization") ||
                iequals(h.name, "Cookie") ||
                iequals(h.name, "Set-Cookie") ||
                iequals(h.name, "X-Api-Key")) {
                h.value = "[redacted]";
            }
        }
    };
    scrub(copy.request.headers);
    scrub(copy.response.headers);
    return copy;
}

}
