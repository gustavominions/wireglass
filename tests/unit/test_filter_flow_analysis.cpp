#include "test_harness.hpp"

#include "analysis/statistics.hpp"
#include "analysis/traffic_organizer.hpp"
#include "filter/display_filter.hpp"
#include "flow/stream_reassembly.hpp"
#include "packet/dissector.hpp"

#include <string>
#include <vector>

using namespace wireglass;

namespace {

packet::Packet make_tcp_pkt(
    uint64_t id,
    int64_t sec,
    uint8_t src_last,
    uint8_t dst_last,
    uint16_t sp,
    uint16_t dp,
    uint32_t seq,
    uint8_t flags,
    uint16_t win,
    std::string_view payload) {
    std::vector<uint8_t> frame = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00};
    const uint16_t ip_len = static_cast<uint16_t>(20 + 20 + payload.size());
    const size_t ip_off = frame.size();
    frame.insert(frame.end(), {
        0x45, 0x00, static_cast<uint8_t>(ip_len >> 8), static_cast<uint8_t>(ip_len & 0xFFu),
        0, 0, 0, 0, 64, 6, 0, 0,
        10, 0, 0, src_last,
        10, 0, 0, dst_last});
    uint32_t sum = 0;
    for (size_t i = 0; i < 20; i += 2) {
        sum += static_cast<uint32_t>((frame[ip_off + i] << 8) | frame[ip_off + i + 1]);
    }
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    const uint16_t csum = static_cast<uint16_t>(~sum & 0xFFFFu);
    frame[ip_off + 10] = static_cast<uint8_t>(csum >> 8);
    frame[ip_off + 11] = static_cast<uint8_t>(csum & 0xFFu);

    frame.insert(frame.end(), {
        static_cast<uint8_t>(sp >> 8), static_cast<uint8_t>(sp & 0xFFu),
        static_cast<uint8_t>(dp >> 8), static_cast<uint8_t>(dp & 0xFFu),
        static_cast<uint8_t>((seq >> 24) & 0xFFu),
        static_cast<uint8_t>((seq >> 16) & 0xFFu),
        static_cast<uint8_t>((seq >> 8) & 0xFFu),
        static_cast<uint8_t>(seq & 0xFFu),
        0, 0, 0, 0,
        0x50, flags,
        static_cast<uint8_t>(win >> 8), static_cast<uint8_t>(win & 0xFFu),
        0, 0, 0, 0});
    frame.insert(frame.end(), payload.begin(), payload.end());

    packet::Packet pkt;
    pkt.id = id;
    pkt.timestamp = {sec, 0};
    pkt.link_type = packet::LinkType::ethernet;
    pkt.captured_length = static_cast<uint32_t>(frame.size());
    pkt.original_length = pkt.captured_length;
    pkt.raw_bytes = std::make_shared<std::vector<uint8_t>>(std::move(frame));
    packet::dissect_packet(pkt);
    return pkt;
}

}

int main() {
    std::vector<packet::Packet> packets;
    packets.push_back(make_tcp_pkt(1, 100, 1, 2, 50000, 80, 1000, 0x02, 4096, ""));
    packets.push_back(make_tcp_pkt(2, 101, 1, 2, 50000, 80, 1006, 0x18, 4096, "world"));
    packets.push_back(make_tcp_pkt(3, 102, 1, 2, 50000, 80, 1001, 0x18, 4096, "hello"));
    packets.push_back(make_tcp_pkt(4, 103, 1, 2, 50000, 80, 1001, 0x18, 0, "hello"));
    packets.push_back(make_tcp_pkt(5, 104, 1, 2, 50000, 80, 1011, 0x11, 4096, ""));

    filter::DisplayFilter flt;
    filter::FilterError err;
    WG_EXPECT(filter::DisplayFilter::compile("tcp and tcp.port == 80 and not (tcp.window == 0)", flt, err));
    WG_EXPECT(flt.matches(packets[0]));
    WG_EXPECT(!flt.matches(packets[3]));

    WG_EXPECT(!filter::DisplayFilter::compile("tcp and (tcp.port ==", flt, err));
    WG_EXPECT(!err.message.empty());

    WG_EXPECT(filter::DisplayFilter::compile("ipv4.src == 10.0.0.0/24 and tcp.port in {80, 443}", flt, err));
    WG_EXPECT(flt.matches(packets[0]));

    packet::PacketAnnotation ann{true, "suspicious retransmit"};
    WG_EXPECT(filter::DisplayFilter::compile("frame.marked and frame.comment ~ \"retrans.*\"", flt, err));
    WG_EXPECT(flt.matches(packets[0], &ann));
    WG_EXPECT(!flt.matches(packets[0], nullptr));

    const auto flows = flow::reconstruct_flows(packets);
    WG_EXPECT(flows.tcp_streams.size() == 1);
    const auto& st = flows.tcp_streams[0];
    const std::string assembled(
        reinterpret_cast<const char*>(st.client_to_server.bytes.data()),
        st.client_to_server.bytes.size());
    WG_EXPECT(assembled == "helloworld");
    WG_EXPECT(st.client_to_server.retransmitted_segments == 1);
    WG_EXPECT(st.client_to_server.out_of_order_segments >= 1);
    WG_EXPECT(st.status == flow::ReassemblyStatus::complete);

    const auto stats = analysis::compute_statistics(packets);
    WG_EXPECT(stats.total_packets == 5);
    WG_EXPECT(stats.duration_seconds == 4.0);
    WG_EXPECT(!stats.diagnostics.empty());
    WG_EXPECT(analysis::export_statistics_csv(stats).find("protocol,tcp,5") != std::string::npos);
    WG_EXPECT(analysis::export_statistics_json(stats).find("\"total_packets\": 5") != std::string::npos);

    analysis::TrafficOrganizer org;
    for (const auto& p : packets) {
        const auto orig = org.classify_packet(p);
        WG_EXPECT(!orig.process_name.empty());
        WG_EXPECT(orig.service_label == "HTTP (80)");
    }
    WG_EXPECT(org.hosts().size() == 1);
    WG_EXPECT(org.protocols().at("TCP") == 5);

    http::HttpExchange ex1;
    ex1.request.method = "GET";
    ex1.request.scheme = "http";
    ex1.request.host = "localhost";
    ex1.request.port = 8080;
    ex1.request.path = "/bodgeit/about.jsp";
    ex1.has_response = true;
    ex1.response.status_code = 200;
    proxy::Scope sc;
    sc.add_rule({true, "localhost", "/"});
    const auto sites = analysis::TrafficOrganizer::build_hierarchical_sites({ex1}, sc);
    WG_EXPECT(sites.count("http://localhost:8080") == 1);
    const auto& root = sites.at("http://localhost:8080");
    WG_EXPECT(root.children.count("bodgeit") == 1);
    WG_EXPECT(root.children.at("bodgeit").children.count("GET:about.jsp") == 1);

    return wireglass::test::finish();
}
