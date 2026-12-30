#include "packet/dissector.hpp"
#include "packet/packet.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 65535) {
        return 0;
    }
    const wireglass::packet::LinkType types[] = {
        wireglass::packet::LinkType::ethernet,
        wireglass::packet::LinkType::raw_ip,
        wireglass::packet::LinkType::loopback,
        wireglass::packet::LinkType::linux_sll};

    auto buf = std::make_shared<std::vector<uint8_t>>(data, data + size);
    for (auto lt : types) {
        wireglass::packet::Packet pkt;
        pkt.id = 1;
        pkt.link_type = lt;
        pkt.captured_length = static_cast<uint32_t>(size);
        pkt.original_length = static_cast<uint32_t>(size);
        pkt.raw_bytes = buf;
        wireglass::packet::dissect_packet(pkt);
    }
    return 0;
}
