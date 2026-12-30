#include "test_harness.hpp"

#include "capture/pcap_file.hpp"

#include <filesystem>
#include <vector>

using namespace wireglass::capture;
using namespace wireglass::packet;

int main() {
    const std::filesystem::path fixtures_dir(WIREGLASS_FIXTURES_DIR);

    std::vector<Packet> arp_pkts;
    const auto arp_summary = read_capture_file(fixtures_dir / "sample_arp.pcap", [&](Packet&& p) {
        arp_pkts.push_back(std::move(p));
        return true;
    });
    WG_EXPECT(arp_summary.error.empty());
    WG_EXPECT(arp_pkts.size() == 1);
    WG_EXPECT(arp_pkts[0].has_protocol("eth"));
    WG_EXPECT(arp_pkts[0].has_protocol("arp"));
    const auto* spa = arp_pkts[0].find_field("arp.src.proto_ipv4");
    WG_EXPECT(spa != nullptr && std::get<std::string>(spa->value) == "192.168.1.10");

    std::vector<Packet> bad_pkts;
    const auto bad_summary = read_capture_file(fixtures_dir / "malformed_truncated.pcap", [&](Packet&& p) {
        bad_pkts.push_back(std::move(p));
        return true;
    });
    WG_EXPECT(bad_summary.truncated);
    WG_EXPECT(!bad_summary.error.empty());
    WG_EXPECT(bad_pkts.empty());

    return wireglass::test::finish();
}
