#include "analysis/statistics.hpp"

#include <algorithm>
#include <sstream>
#include <unordered_map>

namespace wireglass::analysis {

namespace {

size_t bucket_for_length(uint32_t len) noexcept {
    if (len < 64) return 0;
    if (len < 128) return 1;
    if (len < 256) return 2;
    if (len < 512) return 3;
    if (len < 1024) return 4;
    if (len <= 1518) return 5;
    return 6;
}

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 4);
    for (char c : input) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default: out.push_back(c); break;
        }
    }
    return out;
}

}

CaptureStatistics compute_statistics(const std::vector<packet::Packet>& packets) {
    CaptureStatistics stats;
    stats.total_packets = packets.size();
    if (packets.empty()) {
        return stats;
    }

    stats.duration_seconds = packets.back().timestamp.diff_seconds(packets.front().timestamp);

    std::unordered_map<std::string, size_t> ep_index;
    struct ConvAcc {
        ConversationStat stat;
        packet::Timestamp first_ts;
        packet::Timestamp last_ts;
    };
    std::unordered_map<std::string, size_t> conv_index;
    std::vector<ConvAcc> convs;
    std::unordered_map<std::string, uint32_t> last_tcp_seq;
    std::unordered_map<std::string, std::pair<uint32_t, size_t>> dup_ack_tracker;
    std::map<int64_t, TimeBucket> buckets;

    for (const auto& pkt : packets) {
        stats.total_bytes += pkt.captured_length;
        auto& tb = buckets[pkt.timestamp.seconds];
        tb.second = pkt.timestamp.seconds;
        tb.packets += 1;
        tb.bytes += pkt.captured_length;

        if (const auto* qname = pkt.find_field("dns.qry.name")) {
            if (const auto* a = pkt.find_field("dns.a")) {
                stats.dns_resolutions[std::get<std::string>(a->value)] = std::get<std::string>(qname->value);
            }
            if (const auto* aaaa = pkt.find_field("dns.aaaa")) {
                stats.dns_resolutions[std::get<std::string>(aaaa->value)] = std::get<std::string>(qname->value);
            }
        }
        if (pkt.truncated) {
            ++stats.truncated_packets;
            stats.diagnostics.push_back({pkt.id, DiagnosticKind::truncated_packet, "captured length smaller than wire length"});
        }
        stats.size_buckets[bucket_for_length(pkt.captured_length)] += 1;

        for (const auto& layer : pkt.layers) {
            stats.protocol_counts[layer.protocol] += 1;
            if (layer.status == packet::DecodeStatus::malformed || layer.status == packet::DecodeStatus::truncated) {
                stats.diagnostics.push_back({pkt.id, DiagnosticKind::malformed_layer, layer.protocol + ": " + layer.diagnostic});
            }
        }

        if (const auto* csum = pkt.find_field("ipv4.checksum_valid")) {
            if (std::holds_alternative<bool>(csum->value) && !std::get<bool>(csum->value)) {
                stats.diagnostics.push_back({pkt.id, DiagnosticKind::invalid_checksum, "ipv4 header checksum mismatch"});
            }
        }

        if (pkt.has_protocol("tcp")) {
            const auto* win = pkt.find_field("tcp.window");
            const auto* flags = pkt.find_field("tcp.flags");
            if (win && flags && std::get<uint64_t>(win->value) == 0 && (std::get<uint64_t>(flags->value) & 0x04u) == 0) {
                stats.diagnostics.push_back({pkt.id, DiagnosticKind::tcp_zero_window, "tcp zero window advertised"});
            }
            const auto* seq = pkt.find_field("tcp.seq");
            const auto* ack = pkt.find_field("tcp.ack");
            const auto* len = pkt.find_field("tcp.len");
            const auto* sp = pkt.find_field("tcp.srcport");
            const auto* dp = pkt.find_field("tcp.dstport");
            if (seq && ack && len && sp && dp) {
                const std::string flow_dir =
                    pkt.source_endpoint + ":" + std::to_string(std::get<uint64_t>(sp->value)) + "->" +
                    pkt.destination_endpoint + ":" + std::to_string(std::get<uint64_t>(dp->value));
                const uint64_t payload_len = std::get<uint64_t>(len->value);
                if (payload_len == 0 && (std::get<uint64_t>(flags->value) & 0x10u) != 0) {
                    const uint32_t ack_num = static_cast<uint32_t>(std::get<uint64_t>(ack->value));
                    auto& st = dup_ack_tracker[flow_dir];
                    if (st.first == ack_num) {
                        st.second += 1;
                        if (st.second >= 2) {
                            stats.diagnostics.push_back({pkt.id, DiagnosticKind::tcp_dup_ack, "duplicate tcp ack"});
                        }
                    } else {
                        st = {ack_num, 1};
                    }
                } else if (payload_len > 0) {
                    const uint32_t seq_num = static_cast<uint32_t>(std::get<uint64_t>(seq->value));
                    const auto it = last_tcp_seq.find(flow_dir);
                    if (it != last_tcp_seq.end() && static_cast<int32_t>(seq_num - it->second) < 0) {
                        stats.diagnostics.push_back({pkt.id, DiagnosticKind::tcp_retransmission, "tcp segment sequence behind prior high-water mark"});
                    }
                    const uint32_t next_seq = seq_num + static_cast<uint32_t>(payload_len);
                    if (it == last_tcp_seq.end() || static_cast<int32_t>(next_seq - it->second) > 0) {
                        last_tcp_seq[flow_dir] = next_seq;
                    }
                }
            }
        }

        if (!pkt.source_endpoint.empty()) {
            auto [it, inserted] = ep_index.emplace(pkt.source_endpoint, stats.endpoints.size());
            if (inserted) {
                stats.endpoints.push_back({pkt.source_endpoint, 0, 0, 0, 0});
            }
            stats.endpoints[it->second].tx_packets += 1;
            stats.endpoints[it->second].tx_bytes += pkt.captured_length;
        }
        if (!pkt.destination_endpoint.empty()) {
            auto [it, inserted] = ep_index.emplace(pkt.destination_endpoint, stats.endpoints.size());
            if (inserted) {
                stats.endpoints.push_back({pkt.destination_endpoint, 0, 0, 0, 0});
            }
            stats.endpoints[it->second].rx_packets += 1;
            stats.endpoints[it->second].rx_bytes += pkt.captured_length;
        }

        if (!pkt.source_endpoint.empty() && !pkt.destination_endpoint.empty()) {
            const std::string& a = pkt.source_endpoint < pkt.destination_endpoint ? pkt.source_endpoint : pkt.destination_endpoint;
            const std::string& b = pkt.source_endpoint < pkt.destination_endpoint ? pkt.destination_endpoint : pkt.source_endpoint;
            const std::string key = a + "|" + b + "|" + pkt.top_protocol;
            auto [it, inserted] = conv_index.emplace(key, convs.size());
            if (inserted) {
                ConvAcc acc;
                acc.stat.endpoint_a = a;
                acc.stat.endpoint_b = b;
                acc.stat.protocol = pkt.top_protocol;
                acc.first_ts = pkt.timestamp;
                acc.last_ts = pkt.timestamp;
                convs.push_back(std::move(acc));
            }
            auto& acc = convs[it->second];
            acc.stat.packets += 1;
            acc.stat.bytes += pkt.captured_length;
            acc.last_ts = pkt.timestamp;
        }
    }

    for (auto& acc : convs) {
        acc.stat.duration_seconds = acc.last_ts.diff_seconds(acc.first_ts);
        stats.conversations.push_back(std::move(acc.stat));
    }
    for (const auto& [sec, tb] : buckets) {
        stats.rate_series.push_back(tb);
    }

    return stats;
}

std::string export_statistics_csv(const CaptureStatistics& stats) {
    std::ostringstream out;
    out << "section,key,packets,bytes,extra\n";
    for (const auto& [proto, count] : stats.protocol_counts) {
        out << "protocol," << proto << "," << count << ",0,\n";
    }
    for (const auto& ep : stats.endpoints) {
        out << "endpoint," << ep.address << "," << (ep.tx_packets + ep.rx_packets) << ","
            << (ep.tx_bytes + ep.rx_bytes) << ",tx=" << ep.tx_packets << ";rx=" << ep.rx_packets << "\n";
    }
    for (const auto& c : stats.conversations) {
        out << "conversation," << c.endpoint_a << " <-> " << c.endpoint_b << ","
            << c.packets << "," << c.bytes << "," << c.protocol << "\n";
    }
    return out.str();
}

std::string export_statistics_json(const CaptureStatistics& stats) {
    std::ostringstream out;
    out << "{\n"
        << "  \"total_packets\": " << stats.total_packets << ",\n"
        << "  \"total_bytes\": " << stats.total_bytes << ",\n"
        << "  \"truncated_packets\": " << stats.truncated_packets << ",\n"
        << "  \"duration_seconds\": " << stats.duration_seconds << ",\n"
        << "  \"protocols\": {";
    bool first = true;
    for (const auto& [proto, count] : stats.protocol_counts) {
        if (!first) out << ",";
        first = false;
        out << "\"" << json_escape(proto) << "\": " << count;
    }
    out << "},\n"
        << "  \"diagnostics_count\": " << stats.diagnostics.size() << "\n"
        << "}\n";
    return out.str();
}

}
