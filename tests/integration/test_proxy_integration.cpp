#include "test_harness.hpp"

#include "proxy/http_proxy.hpp"
#include "tools/tools.hpp"

#include <atomic>
#include <chrono>
#include <cstring>
#include <string>
#include <thread>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using namespace wireglass;

namespace {

#ifdef _WIN32
using Sock = SOCKET;
constexpr Sock kBadSock = INVALID_SOCKET;
void close_sock(Sock s) { if (s != INVALID_SOCKET) { shutdown(s, SD_BOTH); closesocket(s); } }
#else
using Sock = int;
constexpr Sock kBadSock = -1;
void close_sock(Sock s) { if (s >= 0) { shutdown(s, SHUT_RDWR); close(s); } }
#endif

struct LocalEchoServer {
    Sock ls = kBadSock;
    uint16_t port = 0;
    std::atomic<bool> stop{false};
    std::thread thread;

    bool start() {
#ifdef _WIN32
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
        ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (ls == kBadSock) return false;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (bind(ls, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
        if (listen(ls, 8) != 0) return false;
#ifdef _WIN32
        int len = sizeof(addr);
#else
        socklen_t len = sizeof(addr);
#endif
        getsockname(ls, reinterpret_cast<sockaddr*>(&addr), &len);
        port = ntohs(addr.sin_port);

        thread = std::thread([this]() {
            while (!stop.load()) {
                fd_set fds;
                FD_ZERO(&fds);
                FD_SET(ls, &fds);
                struct timeval tv{0, 100000};
#ifdef _WIN32
                const int nfds = 0;
#else
                const int nfds = ls + 1;
#endif
                if (select(nfds, &fds, nullptr, nullptr, &tv) <= 0) continue;
                Sock c = accept(ls, nullptr, nullptr);
                if (c == kBadSock) break;
                char buf[4096];
                const auto n = recv(c, buf, sizeof(buf), 0);
                if (n > 0) {
                    const std::string body(buf, static_cast<size_t>(n));
                    const std::string resp =
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: text/plain\r\n"
                        "Set-Cookie: a=1\r\n"
                        "Set-Cookie: b=2\r\n"
                        "Content-Length: " + std::to_string(body.size()) + "\r\n"
                        "Connection: close\r\n\r\n" + body;
                    send(c, resp.data(), static_cast<int>(resp.size()), 0);
                }
                close_sock(c);
            }
        });
        return true;
    }

    ~LocalEchoServer() {
        stop.store(true);
        close_sock(ls);
        if (thread.joinable()) thread.join();
    }
};

std::string send_raw_tcp(uint16_t port, const std::string& payload) {
    Sock s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == kBadSock) return {};
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_sock(s);
        return {};
    }
    send(s, payload.data(), static_cast<int>(payload.size()), 0);
    std::string resp;
    char buf[2048];
    while (true) {
        const auto n = recv(s, buf, sizeof(buf), 0);
        if (n <= 0) break;
        resp.append(buf, static_cast<size_t>(n));
    }
    close_sock(s);
    return resp;
}

}

int main() {
    LocalEchoServer upstream;
    WG_EXPECT(upstream.start());

    proxy::HttpProxy proxy;
    proxy::ProxyConfig cfg;
    cfg.bind_address = "127.0.0.1";
    cfg.port = 0;
    cfg.worker_count = 4;
    cfg.intercept_timeout_ms = 5000;
    std::string err;
    WG_EXPECT(proxy.start(cfg, err));
    const uint16_t proxy_port = proxy.bound_port();
    WG_EXPECT(proxy_port > 0);

    const std::string req1 =
        "GET http://127.0.0.1:" + std::to_string(upstream.port) + "/hello HTTP/1.1\r\n"
        "Host: 127.0.0.1:" + std::to_string(upstream.port) + "\r\n"
        "Connection: close\r\n\r\n";
    const std::string resp1 = send_raw_tcp(proxy_port, req1);
    WG_EXPECT(resp1.find("200 OK") != std::string::npos);
    WG_EXPECT(resp1.find("GET /hello HTTP/1.1") != std::string::npos);

    const auto hist = proxy.history();
    WG_EXPECT(hist.size() == 1);
    WG_EXPECT(hist[0].has_response && hist[0].response.status_code == 200);
    WG_EXPECT(hist[0].response.all_headers("Set-Cookie").size() == 2);

    proxy.set_intercept_enabled(true);
    std::string resp2;
    std::thread client_thread([&]() {
        resp2 = send_raw_tcp(proxy_port, req1);
    });

    uint64_t intercept_id = 0;
    http::HttpRequest paused;
    for (int i = 0; i < 50; ++i) {
        const auto pending = proxy.pending_intercepts();
        if (!pending.empty()) {
            intercept_id = pending[0].id;
            paused = pending[0].request;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    WG_EXPECT(intercept_id != 0);
    paused.headers.push_back({"X-Wireglass-Edited", "yes"});
    WG_EXPECT(proxy.forward_intercept(intercept_id, paused));
    client_thread.join();
    WG_EXPECT(resp2.find("X-Wireglass-Edited: yes") != std::string::npos);

    http::HttpRequest rep_req;
    rep_req.method = "GET";
    rep_req.host = "127.0.0.1";
    rep_req.port = upstream.port;
    rep_req.path = "/repeater";
    const auto rep_res = tools::send_http_request(rep_req, 5000);
    WG_EXPECT(rep_res.ok && rep_res.response.status_code == 200);

    proxy.stop();
    return wireglass::test::finish();
}
