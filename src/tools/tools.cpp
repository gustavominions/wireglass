#include "tools/tools.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <sstream>

#ifdef WIREGLASS_HAS_ZLIB
#include <zlib.h>
#endif

#ifdef WIREGLASS_HAS_OPENSSL
#include <openssl/ssl.h>
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace wireglass::tools {

namespace {

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

std::vector<std::string> split_lines(std::string_view text) {
    std::vector<std::string> lines;
    size_t start = 0;
    while (start <= text.size()) {
        const size_t nl = text.find('\n', start);
        if (nl == std::string_view::npos) {
            lines.emplace_back(text.substr(start));
            break;
        }
        std::string_view line = text.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        lines.emplace_back(line);
        start = nl + 1;
    }
    return lines;
}

bool contains_ci(std::string_view haystack, std::string_view needle) noexcept {
    if (needle.empty() || haystack.size() < needle.size()) {
        return false;
    }
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        if (http::iequals(haystack.substr(i, needle.size()), needle)) {
            return true;
        }
    }
    return false;
}

}

std::string url_encode(std::string_view input) {
    std::string out;
    out.reserve(input.size() * 3 / 2);
    static constexpr char kHex[] = "0123456789ABCDEF";
    for (char ch : input) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0Fu]);
        }
    }
    return out;
}

bool url_decode(std::string_view input, std::string& out, std::string& out_error) {
    out.clear();
    out_error.clear();
    out.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%') {
            if (i + 2 >= input.size()) {
                out_error = "truncated percent-encoding sequence";
                return false;
            }
            const int hi = hex_nibble(input[i + 1]);
            const int lo = hex_nibble(input[i + 2]);
            if (hi < 0 || lo < 0) {
                out_error = "invalid hex digits in percent-encoding";
                return false;
            }
            out.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
        } else if (input[i] == '+') {
            out.push_back(' ');
        } else {
            out.push_back(input[i]);
        }
    }
    return true;
}

std::string base64_encode(std::span<const uint8_t> input, bool url_safe) {
    const char* alpha = url_safe
                            ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                            : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((input.size() + 2) / 3) * 4);
    for (size_t i = 0; i < input.size(); i += 3) {
        const uint32_t b0 = input[i];
        const uint32_t b1 = (i + 1 < input.size()) ? input[i + 1] : 0;
        const uint32_t b2 = (i + 2 < input.size()) ? input[i + 2] : 0;
        const uint32_t triple = (b0 << 16) | (b1 << 8) | b2;

        out.push_back(alpha[(triple >> 18) & 0x3Fu]);
        out.push_back(alpha[(triple >> 12) & 0x3Fu]);
        if (i + 1 < input.size()) {
            out.push_back(alpha[(triple >> 6) & 0x3Fu]);
        } else if (!url_safe) {
            out.push_back('=');
        }
        if (i + 2 < input.size()) {
            out.push_back(alpha[triple & 0x3Fu]);
        } else if (!url_safe) {
            out.push_back('=');
        }
    }
    return out;
}

bool base64_decode(std::string_view input, std::vector<uint8_t>& out, std::string& out_error) {
    out.clear();
    out_error.clear();

    auto decode_char = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
        if (c >= '0' && c <= '9') return 52 + (c - '0');
        if (c == '+' || c == '-') return 62;
        if (c == '/' || c == '_') return 63;
        return -1;
    };

    uint32_t val = 0;
    int bits = -8;
    for (char c : input) {
        if (std::isspace(static_cast<unsigned char>(c)) || c == '=') {
            continue;
        }
        const int d = decode_char(c);
        if (d < 0) {
            out_error = "invalid base64 character";
            return false;
        }
        val = (val << 6) | static_cast<uint32_t>(d);
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<uint8_t>((val >> bits) & 0xFFu));
            bits -= 8;
        }
    }
    return true;
}

std::string hex_encode(std::span<const uint8_t> input) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(input.size() * 2);
    for (uint8_t b : input) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

bool hex_decode(std::string_view input, std::vector<uint8_t>& out, std::string& out_error) {
    out.clear();
    out_error.clear();
    std::string clean;
    for (char c : input) {
        if (!std::isspace(static_cast<unsigned char>(c))) {
            clean.push_back(c);
        }
    }
    if ((clean.size() % 2) != 0) {
        out_error = "hex input must have an even number of digits";
        return false;
    }
    out.reserve(clean.size() / 2);
    for (size_t i = 0; i < clean.size(); i += 2) {
        const int hi = hex_nibble(clean[i]);
        const int lo = hex_nibble(clean[i + 1]);
        if (hi < 0 || lo < 0) {
            out_error = "invalid hex character";
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string html_encode(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (char c : input) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&#39;"; break;
        default: out.push_back(c); break;
        }
    }
    return out;
}

std::string html_decode(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input.substr(i).starts_with("&amp;")) { out.push_back('&'); i += 4; }
        else if (input.substr(i).starts_with("&lt;")) { out.push_back('<'); i += 3; }
        else if (input.substr(i).starts_with("&gt;")) { out.push_back('>'); i += 3; }
        else if (input.substr(i).starts_with("&quot;")) { out.push_back('"'); i += 5; }
        else if (input.substr(i).starts_with("&#39;")) { out.push_back('\''); i += 4; }
        else { out.push_back(input[i]); }
    }
    return out;
}

std::string json_pretty(std::string_view input) {
    std::string out;
    int indent = 0;
    bool in_string = false;
    bool escaped = false;
    for (char c : input) {
        if (in_string) {
            out.push_back(c);
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            }
            continue;
        }
        if (std::isspace(static_cast<unsigned char>(c))) {
            continue;
        }
        if (c == '"') {
            in_string = true;
            out.push_back(c);
        } else if (c == '{' || c == '[') {
            out.push_back(c);
            out.push_back('\n');
            indent += 2;
            out.append(static_cast<size_t>(indent), ' ');
        } else if (c == '}' || c == ']') {
            out.push_back('\n');
            indent = std::max(0, indent - 2);
            out.append(static_cast<size_t>(indent), ' ');
            out.push_back(c);
        } else if (c == ',') {
            out.push_back(c);
            out.push_back('\n');
            out.append(static_cast<size_t>(indent), ' ');
        } else if (c == ':') {
            out += ": ";
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string json_minify(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    bool in_string = false;
    bool escaped = false;
    for (char c : input) {
        if (in_string) {
            out.push_back(c);
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') in_string = false;
            continue;
        }
        if (std::isspace(static_cast<unsigned char>(c))) {
            continue;
        }
        if (c == '"') {
            in_string = true;
        }
        out.push_back(c);
    }
    return out;
}

namespace {

#ifdef WIREGLASS_HAS_ZLIB
bool zlib_compress_impl(std::span<const uint8_t> input, std::vector<uint8_t>& out, int window_bits, std::string& out_error) {
    out.clear();
    out_error.clear();
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, window_bits, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        out_error = "zlib deflateInit2 failed";
        return false;
    }
    zs.next_in = const_cast<Bytef*>(input.data());
    zs.avail_in = static_cast<uInt>(input.size());
    uint8_t chunk[4096];
    int rc = Z_OK;
    do {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = deflate(&zs, Z_FINISH);
        if (rc == Z_STREAM_ERROR) {
            deflateEnd(&zs);
            out_error = "zlib deflate failed";
            return false;
        }
        const size_t have = sizeof(chunk) - zs.avail_out;
        out.insert(out.end(), chunk, chunk + have);
    } while (zs.avail_out == 0);
    deflateEnd(&zs);
    return rc == Z_STREAM_END;
}

bool zlib_decompress_impl(std::span<const uint8_t> input, std::vector<uint8_t>& out, int window_bits, std::string& out_error) {
    out.clear();
    out_error.clear();
    z_stream zs{};
    if (inflateInit2(&zs, window_bits) != Z_OK) {
        out_error = "zlib inflateInit2 failed";
        return false;
    }
    zs.next_in = const_cast<Bytef*>(input.data());
    zs.avail_in = static_cast<uInt>(input.size());
    uint8_t chunk[4096];
    constexpr size_t kMaxDecompressed = 16u * 1024u * 1024u;
    int rc = Z_OK;
    do {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            out_error = "invalid compressed stream";
            return false;
        }
        const size_t have = sizeof(chunk) - zs.avail_out;
        if (out.size() + have > kMaxDecompressed) {
            inflateEnd(&zs);
            out_error = "decompressed output exceeds safety limit";
            return false;
        }
        out.insert(out.end(), chunk, chunk + have);
    } while (rc != Z_STREAM_END && zs.avail_out == 0);
    inflateEnd(&zs);
    if (rc != Z_STREAM_END) {
        out_error = "truncated compressed stream";
        return false;
    }
    return true;
}
#endif

}

bool gzip_compress(std::span<const uint8_t> input, std::vector<uint8_t>& out, std::string& out_error) {
#ifdef WIREGLASS_HAS_ZLIB
    return zlib_compress_impl(input, out, 15 + 16, out_error);
#else
    (void)input;
    (void)out;
    out_error = "wireglass was built without zlib support";
    return false;
#endif
}

bool gzip_decompress(std::span<const uint8_t> input, std::vector<uint8_t>& out, std::string& out_error) {
#ifdef WIREGLASS_HAS_ZLIB
    return zlib_decompress_impl(input, out, 15 + 16, out_error);
#else
    (void)input;
    (void)out;
    out_error = "wireglass was built without zlib support";
    return false;
#endif
}

bool deflate_compress(std::span<const uint8_t> input, std::vector<uint8_t>& out, std::string& out_error) {
#ifdef WIREGLASS_HAS_ZLIB
    return zlib_compress_impl(input, out, 15, out_error);
#else
    (void)input;
    (void)out;
    out_error = "wireglass was built without zlib support";
    return false;
#endif
}

bool deflate_decompress(std::span<const uint8_t> input, std::vector<uint8_t>& out, std::string& out_error) {
#ifdef WIREGLASS_HAS_ZLIB
    return zlib_decompress_impl(input, out, 15, out_error);
#else
    (void)input;
    (void)out;
    out_error = "wireglass was built without zlib support";
    return false;
#endif
}

JwtInspection inspect_jwt(std::string_view token) {
    JwtInspection info;
    const size_t dot1 = token.find('.');
    if (dot1 == std::string_view::npos) {
        info.error = "jwt must contain three dot-separated segments";
        return info;
    }
    const size_t dot2 = token.find('.', dot1 + 1);
    if (dot2 == std::string_view::npos || token.find('.', dot2 + 1) != std::string_view::npos) {
        info.error = "jwt must contain exactly three dot-separated segments";
        return info;
    }

    std::vector<uint8_t> hdr_bytes;
    std::vector<uint8_t> pay_bytes;
    std::string err;
    if (!base64_decode(token.substr(0, dot1), hdr_bytes, err)) {
        info.error = "invalid jwt header base64: " + err;
        return info;
    }
    if (!base64_decode(token.substr(dot1 + 1, dot2 - dot1 - 1), pay_bytes, err)) {
        info.error = "invalid jwt payload base64: " + err;
        return info;
    }

    info.valid_structure = true;
    info.header_json.assign(reinterpret_cast<const char*>(hdr_bytes.data()), hdr_bytes.size());
    info.payload_json.assign(reinterpret_cast<const char*>(pay_bytes.data()), pay_bytes.size());
    info.signature_b64 = std::string(token.substr(dot2 + 1));
    info.signature_verified = false;
    return info;
}

DiffSummary diff_lines(std::string_view left, std::string_view right) {
    DiffSummary summary;
    summary.left_size = left.size();
    summary.right_size = right.size();

    const auto a = split_lines(left);
    const auto b = split_lines(right);
    const size_t n = a.size();
    const size_t m = b.size();

    if (n <= 2000 && m <= 2000) {
        std::vector<uint32_t> dp((n + 1) * (m + 1), 0);
        auto at = [&](size_t i, size_t j) -> uint32_t& { return dp[i * (m + 1) + j]; };
        for (size_t i = n; i-- > 0;) {
            for (size_t j = m; j-- > 0;) {
                if (a[i] == b[j]) {
                    at(i, j) = at(i + 1, j + 1) + 1;
                } else {
                    at(i, j) = std::max(at(i + 1, j), at(i, j + 1));
                }
            }
        }
        size_t i = 0;
        size_t j = 0;
        while (i < n || j < m) {
            if (i < n && j < m && a[i] == b[j]) {
                summary.entries.push_back({DiffKind::equal, i, j, a[i], b[j]});
                ++i;
                ++j;
            } else if (i < n && (j == m || at(i + 1, j) >= at(i, j + 1))) {
                ++summary.removals;
                summary.entries.push_back({DiffKind::removed, i, j, a[i], {}});
                ++i;
            } else {
                ++summary.additions;
                summary.entries.push_back({DiffKind::added, i, j, {}, b[j]});
                ++j;
            }
        }
        return summary;
    }

    const size_t max_len = std::max(n, m);
    for (size_t i = 0; i < max_len; ++i) {
        if (i < n && i < m) {
            if (a[i] == b[i]) {
                summary.entries.push_back({DiffKind::equal, i, i, a[i], b[i]});
            } else {
                ++summary.changes;
                summary.entries.push_back({DiffKind::changed, i, i, a[i], b[i]});
            }
        } else if (i < n) {
            ++summary.removals;
            summary.entries.push_back({DiffKind::removed, i, m, a[i], {}});
        } else {
            ++summary.additions;
            summary.entries.push_back({DiffKind::added, n, i, {}, b[i]});
        }
    }
    return summary;
}

DiffSummary diff_http_responses(const http::HttpResponse& left, const http::HttpResponse& right) {
    const auto lwire = http::serialize_http_response(left);
    const auto rwire = http::serialize_http_response(right);
    return diff_lines(
        std::string_view(reinterpret_cast<const char*>(lwire.data()), lwire.size()),
        std::string_view(reinterpret_cast<const char*>(rwire.data()), rwire.size()));
}

DiffSummary diff_bytes(std::span<const uint8_t> left, std::span<const uint8_t> right) {
    DiffSummary summary;
    summary.left_size = left.size();
    summary.right_size = right.size();
    const size_t max_len = std::max(left.size(), right.size());
    char buf[8];
    for (size_t i = 0; i < max_len; ++i) {
        if (i < left.size() && i < right.size()) {
            if (left[i] != right[i]) {
                ++summary.changes;
                std::snprintf(buf, sizeof(buf), "%02x", left[i]);
                std::string l = buf;
                std::snprintf(buf, sizeof(buf), "%02x", right[i]);
                summary.entries.push_back({DiffKind::changed, i, i, l, buf});
            }
        } else if (i < left.size()) {
            ++summary.removals;
            std::snprintf(buf, sizeof(buf), "%02x", left[i]);
            summary.entries.push_back({DiffKind::removed, i, right.size(), buf, {}});
        } else {
            ++summary.additions;
            std::snprintf(buf, sizeof(buf), "%02x", right[i]);
            summary.entries.push_back({DiffKind::added, left.size(), i, {}, buf});
        }
    }
    return summary;
}

RepeaterResult send_http_request(
    const http::HttpRequest& request,
    uint32_t timeout_ms,
    bool verify_tls,
    int max_redirects) {
    RepeaterResult res;
    if (request.host.empty()) {
        res.error = "request host is empty";
        return res;
    }

    http::HttpRequest current = request;
    for (int hop = 0; hop <= std::max(0, max_redirects); ++hop) {
        res = {};
        const bool use_tls = http::iequals(current.scheme, "https");

#ifdef _WIN32
        static const bool wsa_ready = []() {
            WSADATA wsa{};
            return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
        }();
        (void)wsa_ready;
#endif

        struct addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        const uint16_t default_port = use_tls ? 443 : 80;
        const std::string port_str = std::to_string(current.port == 0 ? default_port : current.port);
        struct addrinfo* info = nullptr;
        if (getaddrinfo(current.host.c_str(), port_str.c_str(), &hints, &info) != 0 || !info) {
            res.error = "dns resolution failed for " + current.host;
            return res;
        }

        const auto t0 = std::chrono::steady_clock::now();
#ifdef _WIN32
        SOCKET sock = INVALID_SOCKET;
#else
        int sock = -1;
#endif
        for (auto* p = info; p != nullptr; p = p->ai_next) {
            sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
#ifdef _WIN32
            if (sock == INVALID_SOCKET) continue;
            const DWORD tv = timeout_ms;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
            if (sock < 0) continue;
            struct timeval tv{static_cast<long>(timeout_ms / 1000), static_cast<long>((timeout_ms % 1000) * 1000)};
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
            if (connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
                break;
            }
#ifdef _WIN32
            closesocket(sock);
            sock = INVALID_SOCKET;
#else
            close(sock);
            sock = -1;
#endif
        }
        freeaddrinfo(info);

#ifdef _WIN32
        if (sock == INVALID_SOCKET) {
#else
        if (sock < 0) {
#endif
            res.error = "connection failed to " + current.host + ":" + port_str;
            return res;
        }

        http::HttpRequest copy = current;
        if (!copy.first_header("Connection")) {
            copy.headers.push_back({"Connection", "close"});
        }
        const auto wire = http::serialize_http_request(copy, true);
        std::vector<uint8_t> raw_resp;
        uint8_t buf[4096];
        constexpr size_t kMaxResp = 4u * 1024u * 1024u;

        if (use_tls) {
#ifndef WIREGLASS_HAS_OPENSSL
            (void)verify_tls;
#ifdef _WIN32
            closesocket(sock);
#else
            close(sock);
#endif
            res.error = "https repeater requires OpenSSL build";
            return res;
#else
            SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
            if (!ctx) {
#ifdef _WIN32
                closesocket(sock);
#else
                close(sock);
#endif
                res.error = "failed to create OpenSSL client context";
                return res;
            }
            if (verify_tls) {
                SSL_CTX_set_default_verify_paths(ctx);
                SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
            } else {
                SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
            }
            SSL* ssl = SSL_new(ctx);
            SSL_set_tlsext_host_name(ssl, current.host.c_str());
            SSL_set_fd(ssl, static_cast<int>(sock));
            if (SSL_connect(ssl) != 1) {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
#ifdef _WIN32
                closesocket(sock);
#else
                close(sock);
#endif
                res.error = "tls handshake failed with " + current.host;
                return res;
            }
            size_t sent = 0;
            while (sent < wire.size()) {
                const int n = SSL_write(ssl, wire.data() + sent, static_cast<int>(wire.size() - sent));
                if (n <= 0) break;
                sent += static_cast<size_t>(n);
            }
            while (raw_resp.size() < kMaxResp) {
                const int n = SSL_read(ssl, buf, sizeof(buf));
                if (n <= 0) break;
                raw_resp.insert(raw_resp.end(), buf, buf + n);
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
#endif
        } else {
            size_t sent = 0;
            while (sent < wire.size()) {
                const auto n = send(sock, reinterpret_cast<const char*>(wire.data() + sent), static_cast<int>(wire.size() - sent), 0);
                if (n <= 0) {
                    res.error = "failed while sending request";
#ifdef _WIN32
                    closesocket(sock);
#else
                    close(sock);
#endif
                    return res;
                }
                sent += static_cast<size_t>(n);
            }
            while (raw_resp.size() < kMaxResp) {
                const auto n = recv(sock, reinterpret_cast<char*>(buf), sizeof(buf), 0);
                if (n <= 0) break;
                raw_resp.insert(raw_resp.end(), buf, buf + n);
            }
        }

#ifdef _WIN32
        closesocket(sock);
#else
        close(sock);
#endif

        const auto t1 = std::chrono::steady_clock::now();
        std::string parse_err;
        if (!http::parse_http_response(raw_resp, res.response, parse_err)) {
            res.error = parse_err;
            return res;
        }
        res.response.duration_ms = static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()) / 1000.0;
        res.ok = true;

        if (hop < max_redirects &&
            (res.response.status_code == 301 || res.response.status_code == 302 ||
             res.response.status_code == 303 || res.response.status_code == 307 || res.response.status_code == 308)) {
            if (const auto loc = res.response.first_header("Location")) {
                if (loc->starts_with("/")) {
                    current.path = *loc;
                    current.query.clear();
                    continue;
                }
            }
        }
        break;
    }
    return res;
}

std::vector<ScannerFinding> scan_passive(const http::HttpExchange& exchange) {
    std::vector<ScannerFinding> findings;
    if (!exchange.has_response) {
        return findings;
    }

    const std::string& host = exchange.request.host;
    const std::string& path = exchange.request.path;

    if (exchange.tls && !exchange.response.first_header("Strict-Transport-Security")) {
        findings.push_back({
            "WG-PASSIVE-HSTS",
            "Missing Strict-Transport-Security header",
            Severity::low,
            "firm",
            host,
            path,
            "HTTPS response did not include Strict-Transport-Security",
            "passive check only; does not verify preload lists or upstream proxy policy"});
    }

    if (!exchange.response.first_header("X-Content-Type-Options")) {
        findings.push_back({
            "WG-PASSIVE-XCTO",
            "Missing X-Content-Type-Options header",
            Severity::info,
            "firm",
            host,
            path,
            "Response did not include X-Content-Type-Options: nosniff",
            "impact depends on response content type and browser sniffing behavior"});
    }

    if (const auto ct = exchange.response.first_header("Content-Type");
        ct && contains_ci(*ct, "text/html")) {
        if (!exchange.response.first_header("Content-Security-Policy")) {
            findings.push_back({
                "WG-PASSIVE-CSP",
                "Missing Content-Security-Policy header",
                Severity::low,
                "tentative",
                host,
                path,
                "HTML response has no Content-Security-Policy header",
                "policy may be defined in meta tags not inspected here"});
        }
        if (!exchange.response.first_header("X-Frame-Options")) {
            findings.push_back({
                "WG-PASSIVE-XFO",
                "Missing X-Frame-Options header",
                Severity::info,
                "tentative",
                host,
                path,
                "HTML response has no X-Frame-Options header",
                "framing may still be restricted via CSP frame-ancestors"});
        }
    }

    for (const auto& cookie : exchange.response.all_headers("Set-Cookie")) {
        if (!contains_ci(cookie, "HttpOnly")) {
            findings.push_back({
                "WG-PASSIVE-COOKIE-HTTPONLY",
                "Cookie missing HttpOnly attribute",
                Severity::low,
                "firm",
                host,
                path,
                "Set-Cookie header observed without HttpOnly",
                "cookie may be intentionally readable by client scripts"});
        }
        if (exchange.tls && !contains_ci(cookie, "Secure")) {
            findings.push_back({
                "WG-PASSIVE-COOKIE-SECURE",
                "Cookie missing Secure attribute on HTTPS",
                Severity::medium,
                "firm",
                host,
                path,
                "Set-Cookie header observed on HTTPS without Secure flag",
                "passive check only"});
        }
    }

    if (const auto server = exchange.response.first_header("Server")) {
        bool has_digit = false;
        for (char c : *server) {
            if (std::isdigit(static_cast<unsigned char>(c))) {
                has_digit = true;
                break;
            }
        }
        if (has_digit) {
            findings.push_back({
                "WG-PASSIVE-SERVER-VERSION",
                "Server header exposes version string",
                Severity::info,
                "firm",
                host,
                path,
                "Server: " + *server,
                "version disclosure alone is informational"});
        }
    }

    if (const auto acao = exchange.response.first_header("Access-Control-Allow-Origin")) {
        const auto acac = exchange.response.first_header("Access-Control-Allow-Credentials");
        if (*acao == "*" && acac && http::iequals(*acac, "true")) {
            findings.push_back({
                "WG-PASSIVE-CORS-WILDCARD",
                "Wildcard Access-Control-Allow-Origin with credentials",
                Severity::medium,
                "firm",
                host,
                path,
                "Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true",
                "browsers reject this combination, indicating misconfigured CORS policy"});
        }
    }

    if (!exchange.response.body.empty()) {
        const std::string_view body_sv(
            reinterpret_cast<const char*>(exchange.response.body.data()),
            std::min<size_t>(exchange.response.body.size(), 65536));
        if (body_sv.find("Traceback (most recent call last):") != std::string_view::npos ||
            body_sv.find("at java.lang.") != std::string_view::npos ||
            body_sv.find("Fatal error:") != std::string_view::npos) {
            findings.push_back({
                "WG-PASSIVE-STACKTRACE",
                "Potential stack trace or debug error in response body",
                Severity::low,
                "tentative",
                host,
                path,
                "response body contains stack trace markers",
                "passive pattern match; verify whether this is intentional documentation or error leakage"});
        }
    }

    return findings;
}

const char* severity_name(Severity s) noexcept {
    switch (s) {
    case Severity::info: return "info";
    case Severity::low: return "low";
    case Severity::medium: return "medium";
    case Severity::high: return "high";
    }
    return "info";
}

std::vector<SitemapEntry> build_sitemap(
    const std::vector<http::HttpExchange>& history,
    const proxy::Scope& scope) {
    std::map<std::string, SitemapEntry> index;
    for (const auto& ex : history) {
        if (ex.request.host.empty()) {
            continue;
        }
        const std::string path = ex.request.path.empty() ? "/" : ex.request.path;
        const std::string key = ex.request.host + "|" + path + "|" + ex.request.method;
        auto& entry = index[key];
        entry.host = ex.request.host;
        entry.path = path;
        entry.method = ex.request.method;
        if (ex.has_response) {
            entry.last_status = ex.response.status_code;
        }
        entry.in_scope = scope.is_in_scope(entry.host, entry.path);
        entry.passive_observed = true;
    }

    std::vector<SitemapEntry> out;
    out.reserve(index.size());
    for (auto& [k, v] : index) {
        out.push_back(std::move(v));
    }
    return out;
}

}
