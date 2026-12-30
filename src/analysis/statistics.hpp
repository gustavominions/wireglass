#pragma once

#include "packet/packet.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace wireglass::analysis {

struct EndpointStat {
    std::string address;
    size_t tx_packets = 0;
    size_t rx_packets = 0;
    size_t tx_bytes = 0;
    size_t rx_bytes = 0;
};

struct ConversationStat {
    std::string endpoint_a;
    std::string endpoint_b;
    std::string protocol;
    size_t packets = 0;
    size_t bytes = 0;
    double duration_seconds = 0.0;
};

struct TimeBucket {
    int64_t second = 0;
    size_t packets = 0;
    size_t bytes = 0;
};

enum class DiagnosticKind {
    truncated_packet,
    invalid_checksum,
    tcp_zero_window,
    tcp_retransmission,
    tcp_dup_ack,
    malformed_layer
};

struct DiagnosticEvent {
    uint64_t packet_id = 0;
    DiagnosticKind kind = DiagnosticKind::truncated_packet;
    std::string detail;
};

struct CaptureStatistics {
    size_t total_packets = 0;
    size_t total_bytes = 0;
    size_t truncated_packets = 0;
    double duration_seconds = 0.0;
    std::map<std::string, size_t> protocol_counts;
    std::map<std::string, std::string> dns_resolutions;
    std::vector<EndpointStat> endpoints;
    std::vector<ConversationStat> conversations;
    std::vector<TimeBucket> rate_series;
    std::array<size_t, 7> size_buckets{};
    std::vector<DiagnosticEvent> diagnostics;
};

CaptureStatistics compute_statistics(const std::vector<packet::Packet>& packets);
std::string export_statistics_csv(const CaptureStatistics& stats);
std::string export_statistics_json(const CaptureStatistics& stats);

}
