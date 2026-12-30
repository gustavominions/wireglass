#include "proxy/http_proxy.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace wireglass::proxy {

namespace {

#ifdef _WIN32
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;
void close_socket(NativeSocket s) {
    if (s != INVALID_SOCKET) {
        closesocket(s);
    }
}
void set_socket_timeout(NativeSocket s, uint32_t ms) {
    const DWORD tv = ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
}
struct WsaGuard {
    WsaGuard() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
    ~WsaGuard() {
        WSACleanup();
    }
};
void ensure_sockets_init() {
    static WsaGuard guard;
}
#else
using NativeSocket = int;
constexpr NativeSocket kInvalidSocket = -1;
void close_socket(NativeSocket s) {
    if (s >= 0) {
        close(s);
    }
}
void set_socket_timeout(NativeSocket s, uint32_t ms) {
    struct timeval tv;
    tv.tv_sec = static_cast<long>(ms / 1000);
    tv.tv_usec = static_cast<long>((ms % 1000) * 1000);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}
void ensure_sockets_init() {}
#endif

bool send_all(NativeSocket s, std::span<const uint8_t> data) {
    size_t sent_total = 0;
    while (sent_total < data.size()) {
        const auto n = send(
            s,
            reinterpret_cast<const char*>(data.data() + sent_total),
            static_cast<int>(data.size() - sent_total),
            0);
        if (n <= 0) {
            return false;
        }
        sent_total += static_cast<size_t>(n);
    }
    return true;
}

bool read_http_message(NativeSocket s, std::vector<uint8_t>& out, size_t max_body_bytes, bool allow_eof_body) {
    out.clear();
    uint8_t chunk[4096];
    size_t header_end = std::string::npos;

    while (header_end == std::string::npos) {
        const auto n = recv(s, reinterpret_cast<char*>(chunk), sizeof(chunk), 0);
        if (n <= 0) {
            return false;
        }
        out.insert(out.end(), chunk, chunk + n);
        if (out.size() > 64 * 1024 + max_body_bytes) {
            return false;
        }
        const std::string_view sv(reinterpret_cast<const char*>(out.data()), out.size());
        const size_t pos = sv.find("\r\n\r\n");
        if (pos != std::string_view::npos) {
            header_end = pos + 4;
        }
    }

    const std::string_view head(reinterpret_cast<const char*>(out.data()), header_end);
    size_t content_length = 0;
    bool has_content_length = false;
    bool is_chunked = false;

    size_t line_pos = head.find("\r\n");
    if (line_pos != std::string_view::npos) {
        line_pos += 2;
        while (line_pos < head.size()) {
            const size_t next = head.find("\r\n", line_pos);
            if (next == std::string_view::npos || next == line_pos) {
                break;
            }
            const std::string_view line = head.substr(line_pos, next - line_pos);
            const size_t colon = line.find(':');
            if (colon != std::string_view::npos) {
                const std::string_view name = line.substr(0, colon);
                std::string_view val = line.substr(colon + 1);
                while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                    val.remove_prefix(1);
                }
                if (http::iequals(name, "Content-Length")) {
                    size_t parsed = 0;
                    const auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), parsed);
                    if (ec == std::errc{} && ptr == val.data() + val.size()) {
                        content_length = std::min(parsed, max_body_bytes);
                        has_content_length = true;
                    }
                } else if (http::iequals(name, "Transfer-Encoding") &&
                           val.find("chunked") != std::string_view::npos) {
                    is_chunked = true;
                }
            }
            line_pos = next + 2;
        }
    }

    if (has_content_length) {
        const size_t target_size = header_end + content_length;
        while (out.size() < target_size) {
            const size_t need = std::min(sizeof(chunk), target_size - out.size());
            const auto n = recv(s, reinterpret_cast<char*>(chunk), static_cast<int>(need), 0);
            if (n <= 0) {
                break;
            }
            out.insert(out.end(), chunk, chunk + n);
        }
    } else if (is_chunked) {
        while (out.size() < header_end + max_body_bytes) {
            const std::string_view body_sv(
                reinterpret_cast<const char*>(out.data() + header_end),
                out.size() - header_end);
            if (body_sv.find("0\r\n\r\n") != std::string_view::npos) {
                break;
            }
            const auto n = recv(s, reinterpret_cast<char*>(chunk), sizeof(chunk), 0);
            if (n <= 0) {
                break;
            }
            out.insert(out.end(), chunk, chunk + n);
        }
    } else if (allow_eof_body) {
        while (out.size() < header_end + max_body_bytes) {
            const auto n = recv(s, reinterpret_cast<char*>(chunk), sizeof(chunk), 0);
            if (n <= 0) {
                break;
            }
            out.insert(out.end(), chunk, chunk + n);
        }
    }

    return true;
}

NativeSocket connect_tcp(const std::string& host, uint16_t port, uint32_t timeout_ms, std::string& out_error) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    const std::string port_str = std::to_string(port);
    struct addrinfo* res = nullptr;
    const int rc = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || !res) {
        out_error = "dns resolution failed for " + host;
        return kInvalidSocket;
    }

    NativeSocket sock = kInvalidSocket;
    for (auto* p = res; p != nullptr; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == kInvalidSocket) {
            continue;
        }
        set_socket_timeout(sock, timeout_ms);
        if (connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
            break;
        }
        close_socket(sock);
        sock = kInvalidSocket;
    }
    freeaddrinfo(res);

    if (sock == kInvalidSocket) {
        out_error = "connection failed to " + host + ":" + port_str;
    }
    return sock;
}

void relay_tunnel(NativeSocket a, NativeSocket b, std::atomic<bool>& stop_flag) {
    uint8_t buf[8192];
    while (!stop_flag.load()) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(a, &fds);
        FD_SET(b, &fds);
        struct timeval tv{0, 200000};
#ifdef _WIN32
        const int nfds = 0;
#else
        const int nfds = std::max(a, b) + 1;
#endif
        const int ready = select(nfds, &fds, nullptr, nullptr, &tv);
        if (ready < 0) {
            break;
        }
        if (ready == 0) {
            continue;
        }
        if (FD_ISSET(a, &fds)) {
            const auto n = recv(a, reinterpret_cast<char*>(buf), sizeof(buf), 0);
            if (n <= 0 || !send_all(b, std::span<const uint8_t>(buf, static_cast<size_t>(n)))) {
                break;
            }
        }
        if (FD_ISSET(b, &fds)) {
            const auto n = recv(b, reinterpret_cast<char*>(buf), sizeof(buf), 0);
            if (n <= 0 || !send_all(a, std::span<const uint8_t>(buf, static_cast<size_t>(n)))) {
                break;
            }
        }
    }
}

}

struct HttpProxy::InterceptSlot {
    uint64_t id = 0;
    http::HttpRequest request;
    bool decided = false;
    bool dropped = false;
    std::mutex mutex;
    std::condition_variable cv;
};

HttpProxy::HttpProxy() {
    ensure_sockets_init();
}

HttpProxy::~HttpProxy() {
    stop();
}

bool HttpProxy::start(const ProxyConfig& config, std::string& out_error) {
    out_error.clear();
    if (running_.load()) {
        out_error = "proxy listener is already running";
        return false;
    }

    config_ = config;
    if (config_.worker_count == 0) {
        config_.worker_count = 4;
    }

    NativeSocket s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == kInvalidSocket) {
        out_error = "failed to create proxy listening socket";
        return false;
    }

    int opt = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(config_.port);
    if (inet_pton(AF_INET, config_.bind_address.c_str(), &addr.sin_addr) != 1) {
        close_socket(s);
        out_error = "invalid bind address: " + config_.bind_address;
        return false;
    }

    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_socket(s);
        out_error = "failed to bind proxy listener on " + config_.bind_address + ":" + std::to_string(config_.port);
        return false;
    }

    if (listen(s, 64) != 0) {
        close_socket(s);
        out_error = "failed to listen on proxy socket";
        return false;
    }

    sockaddr_in actual{};
#ifdef _WIN32
    int len = sizeof(actual);
#else
    socklen_t len = sizeof(actual);
#endif
    if (getsockname(s, reinterpret_cast<sockaddr*>(&actual), &len) == 0) {
        bound_port_.store(ntohs(actual.sin_port));
    } else {
        bound_port_.store(config_.port);
    }

    listen_sock_ = static_cast<intptr_t>(s);
    stop_requested_.store(false);
    running_.store(true);

    workers_.reserve(config_.worker_count);
    for (size_t i = 0; i < config_.worker_count; ++i) {
        workers_.emplace_back(&HttpProxy::worker_loop, this);
    }
    accept_thread_ = std::thread(&HttpProxy::accept_loop, this);
    return true;
}

void HttpProxy::stop() {
    stop_requested_.store(true);
    if (listen_sock_ != -1) {
        close_socket(static_cast<NativeSocket>(listen_sock_));
        listen_sock_ = -1;
    }
    {
        std::lock_guard<std::mutex> lock(intercept_mutex_);
        for (auto& slot : pending_intercepts_) {
            std::lock_guard<std::mutex> slock(slot->mutex);
            slot->decided = true;
            slot->dropped = true;
            slot->cv.notify_all();
        }
        pending_intercepts_.clear();
    }
    conn_cv_.notify_all();
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    for (auto& w : workers_) {
        if (w.joinable()) {
            w.join();
        }
    }
    workers_.clear();
    {
        std::lock_guard<std::mutex> lock(conn_mutex_);
        while (!conn_queue_.empty()) {
            close_socket(static_cast<NativeSocket>(conn_queue_.front()));
            conn_queue_.pop_front();
        }
    }
    running_.store(false);
    bound_port_.store(0);
}

bool HttpProxy::running() const noexcept {
    return running_.load();
}

uint16_t HttpProxy::bound_port() const noexcept {
    return bound_port_.load();
}

void HttpProxy::set_intercept_enabled(bool enabled) noexcept {
    intercept_enabled_.store(enabled);
}

bool HttpProxy::intercept_enabled() const noexcept {
    return intercept_enabled_.load();
}

void HttpProxy::set_scope(Scope scope) {
    std::lock_guard<std::mutex> lock(scope_mutex_);
    scope_ = std::move(scope);
}

Scope HttpProxy::scope() const {
    std::lock_guard<std::mutex> lock(scope_mutex_);
    return scope_;
}

std::vector<PendingIntercept> HttpProxy::pending_intercepts() const {
    std::vector<PendingIntercept> out;
    std::lock_guard<std::mutex> lock(intercept_mutex_);
    out.reserve(pending_intercepts_.size());
    for (const auto& slot : pending_intercepts_) {
        std::lock_guard<std::mutex> slock(slot->mutex);
        out.push_back({slot->id, slot->request});
    }
    return out;
}

bool HttpProxy::forward_intercept(uint64_t intercept_id, const http::HttpRequest& modified_request) {
    std::lock_guard<std::mutex> lock(intercept_mutex_);
    for (auto it = pending_intercepts_.begin(); it != pending_intercepts_.end(); ++it) {
        if ((*it)->id == intercept_id) {
            auto slot = *it;
            pending_intercepts_.erase(it);
            std::lock_guard<std::mutex> slock(slot->mutex);
            slot->request = modified_request;
            slot->decided = true;
            slot->dropped = false;
            slot->cv.notify_all();
            return true;
        }
    }
    return false;
}

bool HttpProxy::drop_intercept(uint64_t intercept_id) {
    std::lock_guard<std::mutex> lock(intercept_mutex_);
    for (auto it = pending_intercepts_.begin(); it != pending_intercepts_.end(); ++it) {
        if ((*it)->id == intercept_id) {
            auto slot = *it;
            pending_intercepts_.erase(it);
            std::lock_guard<std::mutex> slock(slot->mutex);
            slot->decided = true;
            slot->dropped = true;
            slot->cv.notify_all();
            return true;
        }
    }
    return false;
}

std::vector<http::HttpExchange> HttpProxy::history() const {
    std::lock_guard<std::mutex> lock(history_mutex_);
    return {history_.begin(), history_.end()};
}

void HttpProxy::clear_history() {
    std::lock_guard<std::mutex> lock(history_mutex_);
    history_.clear();
}

void HttpProxy::accept_loop() {
    while (!stop_requested_.load()) {
        const NativeSocket ls = static_cast<NativeSocket>(listen_sock_);
        if (ls == kInvalidSocket) {
            break;
        }
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(ls, &fds);
        struct timeval tv{0, 200000};
#ifdef _WIN32
        const int nfds = 0;
#else
        const int nfds = ls + 1;
#endif
        const int ready = select(nfds, &fds, nullptr, nullptr, &tv);
        if (ready <= 0) {
            continue;
        }
        NativeSocket client = accept(ls, nullptr, nullptr);
        if (client == kInvalidSocket) {
            continue;
        }
        {
            std::lock_guard<std::mutex> lock(conn_mutex_);
            if (conn_queue_.size() >= config_.worker_count * 16) {
                close_socket(client);
                continue;
            }
            conn_queue_.push_back(static_cast<intptr_t>(client));
        }
        conn_cv_.notify_one();
    }
}

void HttpProxy::worker_loop() {
    while (!stop_requested_.load()) {
        intptr_t sock = -1;
        {
            std::unique_lock<std::mutex> lock(conn_mutex_);
            conn_cv_.wait(lock, [&]() { return stop_requested_.load() || !conn_queue_.empty(); });
            if (stop_requested_.load() && conn_queue_.empty()) {
                break;
            }
            if (!conn_queue_.empty()) {
                sock = conn_queue_.front();
                conn_queue_.pop_front();
            }
        }
        if (sock != -1) {
            handle_client(sock);
        }
    }
}

void HttpProxy::handle_client(intptr_t client_sock_raw) {
    const NativeSocket client = static_cast<NativeSocket>(client_sock_raw);
    set_socket_timeout(client, config_.io_timeout_ms);

    std::vector<uint8_t> raw_req;
    if (!read_http_message(client, raw_req, config_.max_body_bytes, false)) {
        close_socket(client);
        return;
    }

    http::HttpExchange exchange;
    exchange.id = next_exchange_id_.fetch_add(1);
    exchange.origin = "proxy";

    std::string parse_err;
    if (!http::parse_http_request(raw_req, exchange.request, parse_err)) {
        exchange.error = parse_err;
        const std::string bad_req = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        send_all(client, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(bad_req.data()), bad_req.size()));
        record_exchange(std::move(exchange));
        close_socket(client);
        return;
    }

    if (exchange.request.method == "CONNECT") {
        exchange.tls = true;
        std::string conn_err;
        const NativeSocket upstream = connect_tcp(
            exchange.request.host,
            exchange.request.port,
            config_.io_timeout_ms,
            conn_err);
        if (upstream == kInvalidSocket) {
            exchange.error = conn_err;
            const std::string err_resp = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(client, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(err_resp.data()), err_resp.size()));
            record_exchange(std::move(exchange));
            close_socket(client);
            return;
        }
        const std::string ok_resp = "HTTP/1.1 200 Connection Established\r\n\r\n";
        if (send_all(client, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(ok_resp.data()), ok_resp.size()))) {
            exchange.has_response = true;
            exchange.response.status_code = 200;
            exchange.response.reason = "Connection Established";
            record_exchange(std::move(exchange));
            relay_tunnel(client, upstream, stop_requested_);
        }
        close_socket(upstream);
        close_socket(client);
        return;
    }

    bool should_intercept = intercept_enabled_.load();
    if (should_intercept) {
        std::lock_guard<std::mutex> lock(scope_mutex_);
        if (!scope_.empty() && !scope_.is_in_scope(exchange.request.host, exchange.request.path)) {
            should_intercept = false;
        }
    }

    if (should_intercept) {
        auto slot = std::make_shared<InterceptSlot>();
        slot->id = next_intercept_id_.fetch_add(1);
        slot->request = exchange.request;
        {
            std::lock_guard<std::mutex> lock(intercept_mutex_);
            pending_intercepts_.push_back(slot);
        }

        std::unique_lock<std::mutex> slock(slot->mutex);
        const bool finished = slot->cv.wait_for(
            slock,
            std::chrono::milliseconds(config_.intercept_timeout_ms),
            [&]() { return slot->decided || stop_requested_.load(); });

        if (!finished) {
            std::lock_guard<std::mutex> lock(intercept_mutex_);
            pending_intercepts_.erase(
                std::remove(pending_intercepts_.begin(), pending_intercepts_.end(), slot),
                pending_intercepts_.end());
            exchange.error = "intercept timed out";
            const std::string timeout_resp = "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(client, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(timeout_resp.data()), timeout_resp.size()));
            record_exchange(std::move(exchange));
            close_socket(client);
            return;
        }

        if (slot->dropped) {
            exchange.intercepted = true;
            exchange.error = "dropped by operator";
            const std::string drop_resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send_all(client, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(drop_resp.data()), drop_resp.size()));
            record_exchange(std::move(exchange));
            close_socket(client);
            return;
        }

        exchange.request = slot->request;
        exchange.intercepted = true;
    }

    const auto t0 = std::chrono::steady_clock::now();
    std::string conn_err;
    const NativeSocket upstream = connect_tcp(
        exchange.request.host,
        exchange.request.port,
        config_.io_timeout_ms,
        conn_err);
    if (upstream == kInvalidSocket) {
        exchange.error = conn_err;
        const std::string err_resp = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        send_all(client, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(err_resp.data()), err_resp.size()));
        record_exchange(std::move(exchange));
        close_socket(client);
        return;
    }

    http::HttpRequest fwd = exchange.request;
    bool has_conn_close = false;
    for (auto& h : fwd.headers) {
        if (http::iequals(h.name, "Connection")) {
            h.value = "close";
            has_conn_close = true;
        }
    }
    if (!has_conn_close) {
        fwd.headers.push_back({"Connection", "close"});
    }

    const auto wire_req = http::serialize_http_request(fwd, true);
    if (!send_all(upstream, wire_req)) {
        exchange.error = "failed to send request to upstream";
        close_socket(upstream);
        record_exchange(std::move(exchange));
        close_socket(client);
        return;
    }

    std::vector<uint8_t> raw_resp;
    if (!read_http_message(upstream, raw_resp, config_.max_body_bytes, true)) {
        exchange.error = "failed to read response from upstream";
        close_socket(upstream);
        record_exchange(std::move(exchange));
        close_socket(client);
        return;
    }
    close_socket(upstream);

    const auto t1 = std::chrono::steady_clock::now();
    const double elapsed_ms =
        static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()) / 1000.0;

    std::string resp_err;
    if (http::parse_http_response(raw_resp, exchange.response, resp_err)) {
        exchange.response.duration_ms = elapsed_ms;
        exchange.has_response = true;
    } else {
        exchange.error = resp_err;
    }

    send_all(client, raw_resp);
    close_socket(client);
    record_exchange(std::move(exchange));
}

void HttpProxy::record_exchange(http::HttpExchange&& exchange) {
    std::lock_guard<std::mutex> lock(history_mutex_);
    if (history_.size() >= config_.max_history) {
        history_.pop_front();
    }
    history_.push_back(std::move(exchange));
}

}
