#include "test_harness.hpp"

#include "capture/pcap_file.hpp"
#include "packet/dissector.hpp"

#include <filesystem>
#include <fstream>
#include <vector>

using namespace wireglass::capture;
using namespace wireglass::packet;

namespace {

Packet sample_arp_packet(uint64_t id, int64_t sec, uint32_t ns, uint32_t iface_id = 0) {
    std::vector<uint8_t> frame = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x08, 0x06,
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        192, 168, 1, 10,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        192, 168, 1, 1};
    Packet p;
    p.id = id;
    p.timestamp = {sec, ns};
    p.interface_id = iface_id;
    p.link_type = LinkType::ethernet;
    p.captured_length = static_cast<uint32_t>(frame.size());
    p.original_length = static_cast<uint32_t>(frame.size());
    p.raw_bytes = std::make_shared<std::vector<uint8_t>>(std::move(frame));
    dissect_packet(p);
    return p;
}

}

int main() {
    const auto tmp = std::filesystem::temp_directory_path();
    const auto pcap_path = tmp / "wireglass_test.pcap";
    const auto pcapng_path = tmp / "wireglass_test.pcapng";
    const auto bad_path = tmp / "wireglass_bad.pcap";

    std::vector<Packet> input = {
        sample_arp_packet(1, 1700000000, 123456789, 0),
        sample_arp_packet(2, 1700000001, 987654321, 1)};

    const auto w_pcap = write_pcap_file(pcap_path, input);
    WG_EXPECT(w_pcap.ok);
    WG_EXPECT(w_pcap.packets_written == 2);
    WG_EXPECT(!w_pcap.warnings.empty());
    WG_EXPECT(detect_capture_format(pcap_path) == CaptureFileFormat::pcap);

    std::vector<Packet> read_back_pcap;
    const auto r_pcap = read_capture_file(pcap_path, [&](Packet&& p) {
        read_back_pcap.push_back(std::move(p));
        return true;
    });
    WG_EXPECT(r_pcap.error.empty());
    WG_EXPECT(read_back_pcap.size() == 2);
    WG_EXPECT(read_back_pcap[0].timestamp.seconds == 1700000000);
    WG_EXPECT(read_back_pcap[0].timestamp.nanoseconds == 123456789);
    WG_EXPECT(read_back_pcap[0].has_protocol("arp"));

    const auto w_ng = write_pcapng_file(pcapng_path, input);
    WG_EXPECT(w_ng.ok);
    WG_EXPECT(w_ng.packets_written == 2);
    WG_EXPECT(detect_capture_format(pcapng_path) == CaptureFileFormat::pcapng);

    std::vector<Packet> read_back_ng;
    const auto r_ng = read_capture_file(pcapng_path, [&](Packet&& p) {
        read_back_ng.push_back(std::move(p));
        return true;
    });
    WG_EXPECT(r_ng.error.empty());
    WG_EXPECT(read_back_ng.size() == 2);
    WG_EXPECT(read_back_ng[1].timestamp.seconds == 1700000001);
    WG_EXPECT(read_back_ng[1].timestamp.nanoseconds == 987654321);
    WG_EXPECT(read_back_ng[1].has_protocol("arp"));

    IndexedCaptureFile idx;
    std::string idx_err;
    WG_EXPECT(idx.open(pcapng_path, idx_err));
    WG_EXPECT(idx.packet_count() == 2);
    Packet on_demand;
    WG_EXPECT(idx.read_packet(1, on_demand, idx_err));
    WG_EXPECT(on_demand.has_protocol("arp"));
    const uint8_t needle[4] = {192, 168, 1, 10};
    WG_EXPECT(idx.search_bytes(needle).size() == 2);

    {
        std::ofstream bad(bad_path, std::ios::binary | std::ios::trunc);
        bad << "not a capture file";
    }
    WG_EXPECT(detect_capture_format(bad_path) == CaptureFileFormat::unknown);
    const auto r_bad = read_capture_file(bad_path, {});
    WG_EXPECT(!r_bad.error.empty());

    std::error_code ec;
    std::filesystem::remove(pcap_path, ec);
    std::filesystem::remove(pcapng_path, ec);
    std::filesystem::remove(bad_path, ec);

    return wireglass::test::finish();
}
