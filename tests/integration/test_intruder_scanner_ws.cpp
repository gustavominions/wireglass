#include "test_harness.hpp"

#include "http/websocket.hpp"
#include "tools/active_scanner.hpp"
#include "tools/intruder.hpp"

#include <atomic>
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

struct LocalScannerTarget {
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
        if (listen(ls, 16) != 0) return false;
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
                    const std::string req(buf, static_cast<size_t>(n));
                    std::string resp;
                    if (req.starts_with("OPTIONS ")) {
                        resp = "HTTP/1.1 200 OK\r\nAllow: GET, POST, OPTIONS, TRACE\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    } else if (req.find("Origin: https://probe.wireglass.invalid") != std::string::npos) {
                        resp = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://probe.wireglass.invalid\r\n"
                               "Access-Control-Allow-Credentials: true\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    } else {
                        const std::string body = "item=" + req.substr(0, std::min<size_t>(req.size(), 32));
                        resp = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
                    }
                    send(c, resp.data(), static_cast<int>(resp.size()), 0);
                }
                close_sock(c);
            }
        });
        return true;
    }

    ~LocalScannerTarget() {
        stop.store(true);
        close_sock(ls);
        if (thread.joinable()) thread.join();
    }
};

}

int main() {
    http::WsFrame f;
    f.fin = true;
    f.opcode = 2;
    f.masked = true;
    f.mask_key[0] = 0x12; f.mask_key[1] = 0x34; f.mask_key[2] = 0x56; f.mask_key[3] = 0x78;
    f.payload = {0x00, 0xFF, 0x41, 0x42};
    const auto encoded = http::encode_ws_frame(f);
    http::WsFrame decoded;
    size_t consumed = 0;
    WG_EXPECT(http::parse_ws_frame(encoded, decoded, consumed));
    WG_EXPECT(consumed == encoded.size());
    WG_EXPECT(decoded.opcode == 2 && decoded.payload == f.payload);

    http::WsHistory wsh;
    wsh.record({0, 1, true, 1, {'h', 'e', 'l', 'l', 'o'}, 1000});
    wsh.record({0, 2, false, 2, {0x01, 0x02}, 1001});
    WG_EXPECT(wsh.snapshot().size() == 2);
    WG_EXPECT(wsh.filter(1, "ell").size() == 1);

    LocalScannerTarget srv;
    WG_EXPECT(srv.start());

    proxy::Scope empty_scope;
    proxy::Scope allowed;
    allowed.add_rule({true, "127.0.0.1", "/"});
    std::atomic<bool> cancel{false};

    tools::IntruderConfig icfg;
    icfg.request_template = "GET /item?id=@@1@@ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    icfg.host = "127.0.0.1";
    icfg.port = srv.port;
    icfg.payload_sets = {{"alpha", "beta"}};
    icfg.delay_ms = 0;
    icfg.grep_pattern = "beta";

    // must refuse without operator confirmation
    WG_EXPECT(!tools::run_intruder(icfg, allowed, cancel).ok);
    icfg.operator_confirmed = true;
    // must refuse without scope
    WG_EXPECT(!tools::run_intruder(icfg, empty_scope, cancel).ok);

    const auto irun = tools::run_intruder(icfg, allowed, cancel);
    WG_EXPECT(irun.ok && irun.items.size() == 2);
    WG_EXPECT(!irun.items[0].grep_matched && irun.items[1].grep_matched);

    http::HttpRequest base_req;
    base_req.method = "GET";
    base_req.host = "127.0.0.1";
    base_req.port = srv.port;
    base_req.path = "/api";

    tools::ActiveScanConfig scfg;
    scfg.operator_confirmed = false;
    WG_EXPECT(!tools::run_active_scan(base_req, scfg, allowed, cancel).ok);
    scfg.operator_confirmed = true;
    WG_EXPECT(!tools::run_active_scan(base_req, scfg, empty_scope, cancel).ok);

    const auto srun = tools::run_active_scan(base_req, scfg, allowed, cancel);
    WG_EXPECT(srun.ok);
    WG_EXPECT(srun.findings.size() == 2);

    return wireglass::test::finish();
}
