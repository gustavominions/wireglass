#pragma once

#include "http/http_message.hpp"
#include "http/websocket.hpp"
#include "proxy/scope.hpp"
#include "tls/tls_context.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace wireglass::proxy {

struct ProxyConfig {
    std::string bind_address = "127.0.0.1";
    uint16_t port = 8080;
    size_t worker_count = 8;
    size_t max_history = 2000;
    size_t max_body_bytes = 4u * 1024u * 1024u;
    uint32_t io_timeout_ms = 10000;
    uint32_t intercept_timeout_ms = 30000;
    bool enable_https_mitm = false;
    bool verify_upstream_certs = true;
    std::shared_ptr<tls::LocalCa> local_ca;
    std::string upstream_proxy_host;
    uint16_t upstream_proxy_port = 0;
    std::string upstream_proxy_auth;
    std::vector<std::string> bypass_hosts;
};

struct PendingIntercept {
    uint64_t id = 0;
    bool is_response = false;
    http::HttpRequest request;
    http::HttpResponse response;
};

class HttpProxy {
public:
    HttpProxy();
    ~HttpProxy();

    HttpProxy(const HttpProxy&) = delete;
    HttpProxy& operator=(const HttpProxy&) = delete;

    bool start(const ProxyConfig& config, std::string& out_error);
    void stop();
    bool running() const noexcept;
    uint16_t bound_port() const noexcept;

    void set_intercept_enabled(bool enabled) noexcept;
    bool intercept_enabled() const noexcept;
    void set_intercept_responses(bool enabled) noexcept;
    bool intercept_responses() const noexcept;

    void set_scope(Scope scope);
    Scope scope() const;

    std::vector<PendingIntercept> pending_intercepts() const;
    bool forward_intercept(uint64_t intercept_id, const http::HttpRequest& modified_request);
    bool forward_response_intercept(uint64_t intercept_id, const http::HttpResponse& modified_response);
    bool drop_intercept(uint64_t intercept_id);

    std::vector<http::HttpExchange> history() const;
    void clear_history();

    std::vector<http::WsMessageRecord> ws_history() const;
    void clear_ws_history();

private:
    struct InterceptSlot;

    void accept_loop();
    void worker_loop();
    void handle_client(intptr_t client_sock);
    void record_exchange(http::HttpExchange&& exchange);

    ProxyConfig config_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> intercept_enabled_{false};
    std::atomic<bool> intercept_responses_{false};
    std::atomic<uint16_t> bound_port_{0};
    intptr_t listen_sock_ = -1;

    std::thread accept_thread_;
    std::vector<std::thread> workers_;

    mutable std::mutex conn_mutex_;
    std::condition_variable conn_cv_;
    std::deque<intptr_t> conn_queue_;

    mutable std::mutex scope_mutex_;
    Scope scope_;

    mutable std::mutex history_mutex_;
    std::deque<http::HttpExchange> history_;
    std::atomic<uint64_t> next_exchange_id_{1};

    http::WsHistory ws_history_;
    std::atomic<uint64_t> next_ws_conn_id_{1};

    mutable std::mutex intercept_mutex_;
    std::vector<std::shared_ptr<InterceptSlot>> pending_intercepts_;
    std::atomic<uint64_t> next_intercept_id_{1};
};

}
