#pragma once

#include "http/http_message.hpp"
#include "packet/packet.hpp"
#include "proxy/scope.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace wireglass::analysis {

struct PacketOrigin {
    std::string process_name;
    uint32_t pid = 0;
    std::string resolved_src;
    std::string resolved_dst;
    std::string service_label;
};

struct HostGroup {
    std::string ip;
    std::string hostname;
    size_t packet_count = 0;
    size_t byte_count = 0;
    std::map<std::string, size_t> services;
};

struct ProcessGroup {
    std::string process_name;
    size_t packet_count = 0;
    size_t byte_count = 0;
    std::map<std::string, HostGroup> hosts;
};

struct SiteTreeNode {
    std::string label;
    std::string full_path;
    bool is_folder = true;
    bool in_scope = false;
    int last_status = 0;
    std::map<std::string, SiteTreeNode> children;
};

class TrafficOrganizer {
public:
    void refresh_process_table();
    void clear();

    PacketOrigin classify_packet(const packet::Packet& pkt);
    std::string resolve_host(const std::string& ip) const;
    std::string format_endpoint(const std::string& ip) const;
    static std::string service_name_for_port(uint16_t port, bool is_tcp);

    const std::map<std::string, ProcessGroup>& processes() const noexcept;
    const std::map<std::string, HostGroup>& hosts() const noexcept;
    const std::map<std::string, size_t>& protocols() const noexcept;

    static std::map<std::string, SiteTreeNode> build_hierarchical_sites(
        const std::vector<http::HttpExchange>& history,
        const proxy::Scope& scope);

private:
    struct ProcInfo {
        uint32_t pid = 0;
        std::string name;
    };

    std::map<uint16_t, ProcInfo> tcp_port_to_proc_;
    std::map<uint16_t, ProcInfo> udp_port_to_proc_;
    std::map<std::string, std::string> ip_to_host_;
    std::map<std::string, ProcessGroup> processes_;
    std::map<std::string, HostGroup> hosts_;
    std::map<std::string, size_t> protocols_;
};

}
