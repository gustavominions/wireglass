#pragma once

#include "analysis/traffic_organizer.hpp"
#include "automation/automation_engine.hpp"
#include "packet/packet.hpp"
#include "proxy/http_proxy.hpp"
#include "proxy/scope.hpp"
#include "tools/tools.hpp"

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace wireglass::mcp {

class McpServer {
public:
    McpServer();
    ~McpServer();

    McpServer(const McpServer&) = delete;
    McpServer& operator=(const McpServer&) = delete;

    std::string handle_json_rpc(std::string_view request_json);
    int run_stdio();

    bool start_http(const std::string& bind_address, uint16_t port, std::string& out_error);
    void stop_http();
    bool http_running() const noexcept;
    uint16_t http_port() const noexcept;

    automation::AutomationEngine& automations() noexcept;
    static std::string client_config_snippet(const std::string& binary_path);

private:
    std::string handle_tool_call(const std::string& tool_name, const std::map<std::string, std::string>& args);
    std::string handle_resource_read(const std::string& uri, bool& out_found);
    void http_accept_loop();

    mutable std::mutex state_mutex_;
    std::vector<packet::Packet> packets_;
    std::map<uint64_t, packet::PacketAnnotation> annotations_;
    analysis::TrafficOrganizer organizer_;
    proxy::HttpProxy proxy_;
    proxy::Scope scope_;
    std::vector<tools::ScannerFinding> findings_;
    automation::AutomationEngine automations_;

    std::atomic<bool> http_running_{false};
    std::atomic<bool> http_stop_{false};
    std::atomic<uint16_t> http_port_{0};
    intptr_t http_sock_ = -1;
    std::thread http_thread_;
};

}
