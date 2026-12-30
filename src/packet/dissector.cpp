#include "packet/dissector.hpp"

namespace wireglass::packet {

void dissect_packet(Packet& packet) {
    packet.layers.clear();
    packet.source_endpoint.clear();
    packet.destination_endpoint.clear();
    packet.top_protocol.clear();
    packet.info.clear();

    const auto buf = packet.bytes();
    if (buf.empty()) {
        DecodedLayer layer;
        layer.protocol = "frame";
        layer.display_name = "Frame";
        layer.status = DecodeStatus::truncated;
        layer.diagnostic = "empty packet buffer";
        packet.layers.push_back(std::move(layer));
        packet.top_protocol = "FRAME";
        packet.info = "Empty frame";
        return;
    }

    switch (packet.link_type) {
    case LinkType::ethernet:
        detail::dissect_ethernet(packet, 0);
        break;
    case LinkType::raw_ip:
        if ((buf[0] >> 4) == 4) {
            detail::dissect_ipv4(packet, 0);
        } else if ((buf[0] >> 4) == 6) {
            detail::dissect_ipv6(packet, 0);
        } else {
            DecodedLayer layer;
            layer.protocol = "raw";
            layer.display_name = "Raw IP";
            layer.range = {0, buf.size()};
            layer.status = DecodeStatus::unknown;
            layer.diagnostic = "unrecognized ip version";
            packet.layers.push_back(std::move(layer));
        }
        break;
    case LinkType::loopback:
        if (buf.size() >= 4) {
            const uint32_t family =
                static_cast<uint32_t>(buf[0]) |
                (static_cast<uint32_t>(buf[1]) << 8) |
                (static_cast<uint32_t>(buf[2]) << 16) |
                (static_cast<uint32_t>(buf[3]) << 24);
            if (family == 2) {
                detail::dissect_ipv4(packet, 4);
            } else if (family == 10 || family == 24 || family == 28 || family == 30) {
                detail::dissect_ipv6(packet, 4);
            }
        }
        break;
    case LinkType::linux_sll:
        if (buf.size() >= 16) {
            const uint16_t ethertype = detail::read_be16(buf, 14);
            if (ethertype == 0x0800) {
                detail::dissect_ipv4(packet, 16);
            } else if (ethertype == 0x86DD) {
                detail::dissect_ipv6(packet, 16);
            } else if (ethertype == 0x0806) {
                detail::dissect_arp(packet, 16);
            }
        }
        break;
    case LinkType::unknown:
        break;
    }

    if (packet.top_protocol.empty() && !packet.layers.empty()) {
        packet.top_protocol = packet.layers.back().protocol;
    }
    if (packet.info.empty() && !packet.layers.empty()) {
        packet.info = packet.layers.back().summary;
    }
}

}
