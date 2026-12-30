#pragma once

#include "http/http_message.hpp"
#include "packet/packet.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace wireglass::flow {

enum class ReassemblyStatus {
    complete,
    partial,
    ambiguous,
    invalid
};

struct StreamGap {
    size_t offset = 0;
    size_t length = 0;
};

struct StreamDirection {
    std::string endpoint;
    std::vector<uint8_t> bytes;
    std::vector<StreamGap> gaps;
    size_t captured_bytes = 0;
    size_t retransmitted_segments = 0;
    size_t out_of_order_segments = 0;
    bool saw_syn = false;
    bool saw_fin = false;
    bool saw_rst = false;
};

struct TcpStream {
    uint64_t id = 0;
    StreamDirection client_to_server;
    StreamDirection server_to_client;
    ReassemblyStatus status = ReassemblyStatus::partial;
    std::vector<uint64_t> packet_ids;
};

struct UdpConversation {
    uint64_t id = 0;
    std::string endpoint_a;
    std::string endpoint_b;
    size_t datagram_count = 0;
    size_t total_bytes = 0;
    std::vector<uint64_t> packet_ids;
};

struct FlowTable {
    std::vector<TcpStream> tcp_streams;
    std::vector<UdpConversation> udp_conversations;
};

FlowTable reconstruct_flows(const std::vector<packet::Packet>& packets);
std::vector<http::HttpRequest> reconstruct_http_requests(const StreamDirection& dir);
std::vector<http::HttpResponse> reconstruct_http_responses(const StreamDirection& dir);
const char* reassembly_status_name(ReassemblyStatus status) noexcept;

}
