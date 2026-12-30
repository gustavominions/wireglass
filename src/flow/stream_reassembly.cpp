#include "flow/stream_reassembly.hpp"

#include <algorithm>
#include <map>
#include <unordered_map>

namespace wireglass::flow {

namespace {

constexpr size_t kMaxStreamBytes = 16u * 1024u * 1024u;

struct Segment {
    uint32_t seq = 0;
    std::vector<uint8_t> payload;
};

struct DirectionBuilder {
    std::string endpoint;
    bool has_base_seq = false;
    uint32_t base_seq = 0;
    uint32_t highest_seq = 0;
    bool saw_syn = false;
    bool saw_fin = false;
    bool saw_rst = false;
    size_t captured_bytes = 0;
    size_t retransmissions = 0;
    size_t out_of_order = 0;
    bool ambiguous_overlap = false;
    std::map<uint32_t, std::vector<uint8_t>> segments;

    void add_segment(uint32_t seq, uint8_t flags, std::span<const uint8_t> payload) {
        const bool is_syn = (flags & 0x02u) != 0;
        const bool is_fin = (flags & 0x01u) != 0;
        const bool is_rst = (flags & 0x04u) != 0;
        if (is_syn) saw_syn = true;
        if (is_fin) saw_fin = true;
        if (is_rst) saw_rst = true;

        const uint32_t data_seq = is_syn ? seq + 1u : seq;
        if (!has_base_seq) {
            has_base_seq = true;
            base_seq = data_seq;
            highest_seq = data_seq;
        }

        if (payload.empty()) {
            return;
        }

        captured_bytes += payload.size();

        const int32_t rel_to_high = static_cast<int32_t>(seq - highest_seq);
        if (rel_to_high < 0) {
            const auto it = segments.find(seq);
            if (it != segments.end()) {
                if (it->second.size() == payload.size() &&
                    std::equal(it->second.begin(), it->second.end(), payload.begin())) {
                    ++retransmissions;
                    return;
                }
                ambiguous_overlap = true;
                ++retransmissions;
                return;
            }
            ++out_of_order;
        } else if (rel_to_high > 0) {
            ++out_of_order;
        }

        const uint32_t seg_end = seq + static_cast<uint32_t>(payload.size());
        if (static_cast<int32_t>(seg_end - highest_seq) > 0) {
            highest_seq = seg_end;
        }

        auto& stored = segments[seq];
        if (stored.size() < payload.size()) {
            stored.assign(payload.begin(), payload.end());
        }
    }

    StreamDirection finalize() const {
        StreamDirection dir;
        dir.endpoint = endpoint;
        dir.captured_bytes = captured_bytes;
        dir.retransmitted_segments = retransmissions;
        dir.out_of_order_segments = out_of_order;
        dir.saw_syn = saw_syn;
        dir.saw_fin = saw_fin;
        dir.saw_rst = saw_rst;

        if (!has_base_seq || segments.empty()) {
            return dir;
        }

        uint32_t cursor = base_seq;
        for (const auto& [seg_seq, payload] : segments) {
            const int32_t diff = static_cast<int32_t>(seg_seq - cursor);
            if (diff > 0) {
                const size_t gap_len = std::min<size_t>(static_cast<size_t>(diff), kMaxStreamBytes - dir.bytes.size());
                if (gap_len > 0) {
                    dir.gaps.push_back({dir.bytes.size(), gap_len});
                    dir.bytes.insert(dir.bytes.end(), gap_len, 0);
                }
                cursor = seg_seq;
            }
            size_t skip = 0;
            if (diff < 0) {
                skip = static_cast<size_t>(-diff);
            }
            if (skip < payload.size() && dir.bytes.size() < kMaxStreamBytes) {
                const size_t take = std::min(payload.size() - skip, kMaxStreamBytes - dir.bytes.size());
                dir.bytes.insert(
                    dir.bytes.end(),
                    payload.begin() + static_cast<std::ptrdiff_t>(skip),
                    payload.begin() + static_cast<std::ptrdiff_t>(skip + take));
                cursor += static_cast<uint32_t>(take);
            }
        }
        return dir;
    }
};

struct TcpBuilder {
    uint64_t id = 0;
    std::string client_key;
    DirectionBuilder c2s;
    DirectionBuilder s2c;
    std::vector<uint64_t> packet_ids;
};

std::string make_endpoint(const std::string& ip, uint64_t port) {
    return ip + ":" + std::to_string(port);
}

std::string canonical_pair_key(const std::string& a, const std::string& b) {
    return a < b ? (a + "<->" + b) : (b + "<->" + a);
}

}

FlowTable reconstruct_flows(const std::vector<packet::Packet>& packets) {
    FlowTable table;
    std::unordered_map<std::string, size_t> tcp_index;
    std::vector<TcpBuilder> tcp_builders;
    std::unordered_map<std::string, size_t> udp_index;

    uint64_t next_tcp_id = 1;
    uint64_t next_udp_id = 1;

    for (const auto& pkt : packets) {
        if (const auto* tcp_layer = pkt.find_layer("tcp")) {
            if (tcp_layer->status != packet::DecodeStatus::ok) {
                continue;
            }
            const auto* sp = pkt.find_field("tcp.srcport");
            const auto* dp = pkt.find_field("tcp.dstport");
            const auto* seq_f = pkt.find_field("tcp.seq");
            const auto* flags_f = pkt.find_field("tcp.flags");
            const auto* len_f = pkt.find_field("tcp.len");
            if (!sp || !dp || !seq_f || !flags_f || !len_f) {
                continue;
            }

            const std::string src_ep = make_endpoint(pkt.source_endpoint, std::get<uint64_t>(sp->value));
            const std::string dst_ep = make_endpoint(pkt.destination_endpoint, std::get<uint64_t>(dp->value));
            const std::string key = canonical_pair_key(src_ep, dst_ep);

            auto it = tcp_index.find(key);
            if (it == tcp_index.end()) {
                TcpBuilder builder;
                builder.id = next_tcp_id++;
                builder.client_key = src_ep;
                builder.c2s.endpoint = src_ep + " -> " + dst_ep;
                builder.s2c.endpoint = dst_ep + " -> " + src_ep;
                tcp_index.emplace(key, tcp_builders.size());
                tcp_builders.push_back(std::move(builder));
                it = tcp_index.find(key);
            }

            auto& builder = tcp_builders[it->second];
            builder.packet_ids.push_back(pkt.id);

            const auto raw = pkt.bytes();
            std::span<const uint8_t> payload;
            if (len_f->range.offset + len_f->range.length <= raw.size()) {
                payload = raw.subspan(len_f->range.offset, len_f->range.length);
            }

            const uint32_t seq = static_cast<uint32_t>(std::get<uint64_t>(seq_f->value));
            const uint8_t flags = static_cast<uint8_t>(std::get<uint64_t>(flags_f->value));

            if (src_ep == builder.client_key) {
                builder.c2s.add_segment(seq, flags, payload);
            } else {
                builder.s2c.add_segment(seq, flags, payload);
            }
        } else if (const auto* udp_layer = pkt.find_layer("udp")) {
            if (udp_layer->status != packet::DecodeStatus::ok) {
                continue;
            }
            const auto* sp = pkt.find_field("udp.srcport");
            const auto* dp = pkt.find_field("udp.dstport");
            if (!sp || !dp) {
                continue;
            }
            const std::string src_ep = make_endpoint(pkt.source_endpoint, std::get<uint64_t>(sp->value));
            const std::string dst_ep = make_endpoint(pkt.destination_endpoint, std::get<uint64_t>(dp->value));
            const std::string key = canonical_pair_key(src_ep, dst_ep);

            auto it = udp_index.find(key);
            if (it == udp_index.end()) {
                UdpConversation conv;
                conv.id = next_udp_id++;
                conv.endpoint_a = src_ep;
                conv.endpoint_b = dst_ep;
                udp_index.emplace(key, table.udp_conversations.size());
                table.udp_conversations.push_back(std::move(conv));
                it = udp_index.find(key);
            }

            auto& conv = table.udp_conversations[it->second];
            conv.datagram_count += 1;
            conv.total_bytes += pkt.captured_length;
            conv.packet_ids.push_back(pkt.id);
        }
    }

    for (const auto& builder : tcp_builders) {
        TcpStream stream;
        stream.id = builder.id;
        stream.client_to_server = builder.c2s.finalize();
        stream.server_to_client = builder.s2c.finalize();
        stream.packet_ids = builder.packet_ids;

        const bool has_gaps = !stream.client_to_server.gaps.empty() || !stream.server_to_client.gaps.empty();
        if (builder.c2s.ambiguous_overlap || builder.s2c.ambiguous_overlap) {
            stream.status = ReassemblyStatus::ambiguous;
        } else if (has_gaps) {
            stream.status = ReassemblyStatus::partial;
        } else if (stream.client_to_server.saw_syn && (stream.client_to_server.saw_fin || stream.server_to_client.saw_fin || stream.client_to_server.saw_rst || stream.server_to_client.saw_rst)) {
            stream.status = ReassemblyStatus::complete;
        } else {
            stream.status = ReassemblyStatus::partial;
        }

        table.tcp_streams.push_back(std::move(stream));
    }

    return table;
}

const char* reassembly_status_name(ReassemblyStatus status) noexcept {
    switch (status) {
    case ReassemblyStatus::complete: return "complete";
    case ReassemblyStatus::partial: return "partial";
    case ReassemblyStatus::ambiguous: return "ambiguous";
    case ReassemblyStatus::invalid: return "invalid";
    }
    return "unknown";
}

std::vector<http::HttpRequest> reconstruct_http_requests(const StreamDirection& dir) {
    std::vector<http::HttpRequest> out;
    size_t pos = 0;
    const std::string_view view(reinterpret_cast<const char*>(dir.bytes.data()), dir.bytes.size());
    while (pos < view.size()) {
        const size_t hdr_end = view.find("\r\n\r\n", pos);
        if (hdr_end == std::string_view::npos) break;
        const size_t body_start = hdr_end + 4;
        http::HttpRequest req;
        std::string err;
        if (!http::parse_http_request(
                std::span<const uint8_t>(dir.bytes.data() + pos, body_start - pos),
                req,
                err)) {
            break;
        }
        size_t content_len = 0;
        if (const auto cl = req.first_header("Content-Length")) {
            try {
                content_len = std::stoull(*cl);
            } catch (const std::exception&) {
                content_len = 0;
            }
        }
        const size_t avail = std::min(content_len, dir.bytes.size() - body_start);
        req.body.assign(
            dir.bytes.begin() + static_cast<std::ptrdiff_t>(body_start),
            dir.bytes.begin() + static_cast<std::ptrdiff_t>(body_start + avail));
        out.push_back(std::move(req));
        pos = body_start + avail;
    }
    return out;
}

std::vector<http::HttpResponse> reconstruct_http_responses(const StreamDirection& dir) {
    std::vector<http::HttpResponse> out;
    size_t pos = 0;
    const std::string_view view(reinterpret_cast<const char*>(dir.bytes.data()), dir.bytes.size());
    while (pos < view.size()) {
        const size_t hdr_end = view.find("\r\n\r\n", pos);
        if (hdr_end == std::string_view::npos) break;
        const size_t body_start = hdr_end + 4;
        http::HttpResponse resp;
        std::string err;
        if (!http::parse_http_response(
                std::span<const uint8_t>(dir.bytes.data() + pos, body_start - pos),
                resp,
                err)) {
            break;
        }
        size_t content_len = 0;
        if (const auto cl = resp.first_header("Content-Length")) {
            try {
                content_len = std::stoull(*cl);
            } catch (const std::exception&) {
                content_len = 0;
            }
        } else {
            content_len = dir.bytes.size() - body_start;
        }
        const size_t avail = std::min(content_len, dir.bytes.size() - body_start);
        resp.body.assign(
            dir.bytes.begin() + static_cast<std::ptrdiff_t>(body_start),
            dir.bytes.begin() + static_cast<std::ptrdiff_t>(body_start + avail));
        out.push_back(std::move(resp));
        pos = body_start + avail;
    }
    return out;
}

}
