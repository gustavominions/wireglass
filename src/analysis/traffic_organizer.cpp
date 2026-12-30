#include "analysis/traffic_organizer.hpp"

#include <algorithm>
#include <filesystem>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#endif

namespace wireglass::analysis {

namespace {

#ifdef _WIN32
std::string query_process_name(DWORD pid) {
    if (pid == 0) return "System Idle";
    if (pid == 4) return "System";
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        return "PID " + std::to_string(pid);
    }
    char path[MAX_PATH] = {};
    DWORD size = MAX_PATH;
    std::string out;
    if (QueryFullProcessImageNameA(h, 0, path, &size) && size > 0) {
        out = std::filesystem::path(path).filename().string();
    } else {
        out = "PID " + std::to_string(pid);
    }
    CloseHandle(h);
    return out;
}
#endif

bool is_private_or_local(std::string_view ip) noexcept {
    return ip.starts_with("192.168.") || ip.starts_with("10.") || ip.starts_with("127.") ||
           ip.starts_with("172.16.") || ip.starts_with("172.17.") || ip.starts_with("172.18.") ||
           ip.starts_with("172.19.") || ip.starts_with("172.2") || ip.starts_with("172.30.") ||
           ip.starts_with("172.31.") || ip.starts_with("fe80:") || ip == "::1";
}

}

void TrafficOrganizer::refresh_process_table() {
#ifdef _WIN32
    std::map<DWORD, std::string> pid_names;
    auto name_for = [&](DWORD pid) -> const std::string& {
        auto it = pid_names.find(pid);
        if (it == pid_names.end()) {
            it = pid_names.emplace(pid, query_process_name(pid)).first;
        }
        return it->second;
    };

    tcp_port_to_proc_.clear();
    DWORD tcp_size = 0;
    if (GetExtendedTcpTable(nullptr, &tcp_size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER &&
        tcp_size > 0) {
        std::vector<uint8_t> buf(tcp_size);
        if (GetExtendedTcpTable(buf.data(), &tcp_size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const uint16_t port = ntohs(static_cast<u_short>(table->table[i].dwLocalPort));
                const DWORD pid = table->table[i].dwOwningPid;
                tcp_port_to_proc_[port] = {static_cast<uint32_t>(pid), name_for(pid)};
            }
        }
    }

    udp_port_to_proc_.clear();
    DWORD udp_size = 0;
    if (GetExtendedUdpTable(nullptr, &udp_size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER &&
        udp_size > 0) {
        std::vector<uint8_t> buf(udp_size);
        if (GetExtendedUdpTable(buf.data(), &udp_size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                const uint16_t port = ntohs(static_cast<u_short>(table->table[i].dwLocalPort));
                const DWORD pid = table->table[i].dwOwningPid;
                udp_port_to_proc_[port] = {static_cast<uint32_t>(pid), name_for(pid)};
            }
        }
    }
#endif
}

void TrafficOrganizer::clear() {
    ip_to_host_.clear();
    processes_.clear();
    hosts_.clear();
    protocols_.clear();
}

std::string TrafficOrganizer::service_name_for_port(uint16_t port, bool is_tcp) {
    switch (port) {
    case 21: return "FTP (21)";
    case 22: return "SSH (22)";
    case 25: case 587: return "SMTP (" + std::to_string(port) + ")";
    case 53: return "DNS (53)";
    case 67: case 68: return "DHCP";
    case 80: case 8080: return "HTTP (" + std::to_string(port) + ")";
    case 123: return "NTP (123)";
    case 161: case 162: return "SNMP";
    case 443: return is_tcp ? "HTTPS (443)" : "QUIC (443)";
    case 445: return "SMB (445)";
    case 1900: return "SSDP (1900)";
    case 5353: return "mDNS (5353)";
    default: return (is_tcp ? "TCP :" : "UDP :") + std::to_string(port);
    }
}

PacketOrigin TrafficOrganizer::classify_packet(const packet::Packet& pkt) {
    PacketOrigin origin;

    if (const auto* sni = pkt.find_field("tls.handshake.extensions_server_name")) {
        if (std::holds_alternative<std::string>(sni->value) && !pkt.destination_endpoint.empty()) {
            ip_to_host_[pkt.destination_endpoint] = std::get<std::string>(sni->value);
        }
    }
    if (const auto* host = pkt.find_field("http.host")) {
        if (std::holds_alternative<std::string>(host->value) && !pkt.destination_endpoint.empty()) {
            ip_to_host_[pkt.destination_endpoint] = std::get<std::string>(host->value);
        }
    }
    if (const auto* qname = pkt.find_field("dns.qry.name")) {
        if (std::holds_alternative<std::string>(qname->value)) {
            const std::string& domain = std::get<std::string>(qname->value);
            if (const auto* a = pkt.find_field("dns.a"); a && std::holds_alternative<std::string>(a->value)) {
                ip_to_host_[std::get<std::string>(a->value)] = domain;
            }
            if (const auto* aaaa = pkt.find_field("dns.aaaa"); aaaa && std::holds_alternative<std::string>(aaaa->value)) {
                ip_to_host_[std::get<std::string>(aaaa->value)] = domain;
            }
        }
    }

    uint16_t sp = 0;
    uint16_t dp = 0;
    bool is_tcp = false;
    bool is_udp = false;

    if (const auto* f = pkt.find_field("tcp.srcport"); f && std::holds_alternative<uint64_t>(f->value)) {
        sp = static_cast<uint16_t>(std::get<uint64_t>(f->value));
        is_tcp = true;
    }
    if (const auto* f = pkt.find_field("tcp.dstport"); f && std::holds_alternative<uint64_t>(f->value)) {
        dp = static_cast<uint16_t>(std::get<uint64_t>(f->value));
    }
    if (!is_tcp) {
        if (const auto* f = pkt.find_field("udp.srcport"); f && std::holds_alternative<uint64_t>(f->value)) {
            sp = static_cast<uint16_t>(std::get<uint64_t>(f->value));
            is_udp = true;
        }
        if (const auto* f = pkt.find_field("udp.dstport"); f && std::holds_alternative<uint64_t>(f->value)) {
            dp = static_cast<uint16_t>(std::get<uint64_t>(f->value));
        }
    }

    if (is_tcp) {
        if (const auto it = tcp_port_to_proc_.find(sp); it != tcp_port_to_proc_.end()) {
            origin.pid = it->second.pid;
            origin.process_name = it->second.name;
        } else if (const auto it2 = tcp_port_to_proc_.find(dp); it2 != tcp_port_to_proc_.end()) {
            origin.pid = it2->second.pid;
            origin.process_name = it2->second.name;
        }
        const uint16_t svc_port = std::min(sp, dp);
        origin.service_label = service_name_for_port(svc_port, true);
    } else if (is_udp) {
        if (const auto it = udp_port_to_proc_.find(sp); it != udp_port_to_proc_.end()) {
            origin.pid = it->second.pid;
            origin.process_name = it->second.name;
        } else if (const auto it2 = udp_port_to_proc_.find(dp); it2 != udp_port_to_proc_.end()) {
            origin.pid = it2->second.pid;
            origin.process_name = it2->second.name;
        }
        const uint16_t svc_port = std::min(sp, dp);
        origin.service_label = service_name_for_port(svc_port, false);
    } else {
        origin.service_label = pkt.top_protocol;
    }

    if (origin.process_name.empty()) {
        origin.process_name = "Other / Kernel";
    }

    origin.resolved_src = format_endpoint(pkt.source_endpoint);
    origin.resolved_dst = format_endpoint(pkt.destination_endpoint);

    const std::string& remote_ip =
        (!pkt.destination_endpoint.empty() && !is_private_or_local(pkt.destination_endpoint))
            ? pkt.destination_endpoint
            : (!pkt.source_endpoint.empty() && !is_private_or_local(pkt.source_endpoint)
                   ? pkt.source_endpoint
                   : pkt.destination_endpoint);

    const std::string host_key = remote_ip.empty() ? "local" : remote_ip;
    auto& hg = hosts_[host_key];
    hg.ip = host_key;
    hg.hostname = resolve_host(host_key);
    hg.packet_count += 1;
    hg.byte_count += pkt.captured_length;
    if (!origin.service_label.empty()) hg.services[origin.service_label] += 1;

    auto& pg = processes_[origin.process_name];
    pg.process_name = origin.process_name;
    pg.packet_count += 1;
    pg.byte_count += pkt.captured_length;
    auto& phg = pg.hosts[host_key];
    phg.ip = host_key;
    phg.hostname = hg.hostname;
    phg.packet_count += 1;
    phg.byte_count += pkt.captured_length;
    if (!origin.service_label.empty()) phg.services[origin.service_label] += 1;

    if (!pkt.top_protocol.empty()) {
        protocols_[pkt.top_protocol] += 1;
    }

    return origin;
}

std::string TrafficOrganizer::resolve_host(const std::string& ip) const {
    if (const auto it = ip_to_host_.find(ip); it != ip_to_host_.end()) {
        return it->second;
    }
    return {};
}

std::string TrafficOrganizer::format_endpoint(const std::string& ip) const {
    const std::string host = resolve_host(ip);
    if (!host.empty()) {
        return host + " (" + ip + ")";
    }
    return ip;
}

const std::map<std::string, ProcessGroup>& TrafficOrganizer::processes() const noexcept {
    return processes_;
}

const std::map<std::string, HostGroup>& TrafficOrganizer::hosts() const noexcept {
    return hosts_;
}

const std::map<std::string, size_t>& TrafficOrganizer::protocols() const noexcept {
    return protocols_;
}

std::map<std::string, SiteTreeNode> TrafficOrganizer::build_hierarchical_sites(
    const std::vector<http::HttpExchange>& history,
    const proxy::Scope& scope) {
    std::map<std::string, SiteTreeNode> roots;
    for (const auto& ex : history) {
        if (ex.request.host.empty()) continue;
        const std::string scheme = ex.tls ? "https" : (ex.request.scheme.empty() ? "http" : ex.request.scheme);
        std::string origin = scheme + "://" + ex.request.host;
        if ((scheme == "http" && ex.request.port != 80) || (scheme == "https" && ex.request.port != 443)) {
            origin += ":" + std::to_string(ex.request.port);
        }

        auto& site = roots[origin];
        site.label = origin;
        site.is_folder = true;
        site.in_scope = scope.is_in_scope(ex.request.host, "/");

        const std::string path = ex.request.path.empty() ? "/" : ex.request.path;
        std::vector<std::string> segments;
        size_t pos = 0;
        while (pos < path.size()) {
            while (pos < path.size() && path[pos] == '/') ++pos;
            if (pos >= path.size()) break;
            size_t slash = path.find('/', pos);
            if (slash == std::string::npos) slash = path.size();
            segments.push_back(path.substr(pos, slash - pos));
            pos = slash;
        }

        SiteTreeNode* cur = &site;
        std::string acc_path;
        for (size_t i = 0; i + 1 < segments.size(); ++i) {
            acc_path += "/" + segments[i];
            auto& child = cur->children[segments[i]];
            child.label = segments[i];
            child.full_path = acc_path;
            child.is_folder = true;
            child.in_scope = scope.is_in_scope(ex.request.host, acc_path);
            cur = &child;
        }

        const std::string leaf_name = segments.empty() ? "/" : segments.back();
        const std::string leaf_key = ex.request.method + ":" + leaf_name;
        auto& leaf = cur->children[leaf_key];
        leaf.label = ex.request.method + ": " + leaf_name;
        leaf.full_path = path;
        leaf.is_folder = false;
        leaf.in_scope = scope.is_in_scope(ex.request.host, path);
        if (ex.has_response) leaf.last_status = ex.response.status_code;
    }
    return roots;
}

}
