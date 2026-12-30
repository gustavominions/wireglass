#include "mcp/mcp_server.hpp"

#include <csignal>
#include <iostream>
#include <string>
#include <thread>

namespace {
wireglass::mcp::McpServer* g_server = nullptr;
void on_signal(int) {
    if (g_server) g_server->stop_http();
}
}

int main(int argc, char** argv) {
    wireglass::mcp::McpServer server;
    if (argc >= 2 && std::string(argv[1]) == "--http") {
        const std::string bind = argc >= 3 ? argv[2] : "127.0.0.1";
        uint16_t port = 9091;
        if (argc >= 4) {
            try { port = static_cast<uint16_t>(std::stoul(argv[3])); } catch (const std::exception&) {}
        }
        std::string err;
        if (!server.start_http(bind, port, err)) {
            std::cerr << "error: " << err << "\n";
            return 1;
        }
        g_server = &server;
        std::signal(SIGINT, on_signal);
        std::cerr << "wireglass mcp http listening on " << bind << ":" << server.http_port() << "\n";
        while (server.http_running()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
        return 0;
    }
    return server.run_stdio();
}
