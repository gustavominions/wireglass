#include "packet/dissector.hpp"

#include <cstdio>

namespace wireglass::packet::detail {

namespace {

std::string format_hex16(uint16_t value) {
    char buf[8];
    std::snprintf(buf, sizeof(buf), "0x%04x", value);
    return std::string(buf);
}

}

void dissect_ethernet(Packet& packet, size_t offset) {
    const auto buf = packet.bytes();
    DecodedLayer eth;
    eth.protocol = "eth";
    eth.display_name = "Ethernet II";

    if (offset + 14 > buf.size()) {
        eth.range = {offset, buf.size() - offset};
        eth.status = DecodeStatus::truncated;
        eth.diagnostic = "ethernet header truncated";
        eth.summary = "Truncated Ethernet frame";
        packet.layers.push_back(std::move(eth));
        packet.top_protocol = "ETH";
        return;
    }

    const std::string dst = format_mac(buf.subspan(offset, 6));
    const std::string src = format_mac(buf.subspan(offset + 6, 6));
    uint16_t ethertype = read_be16(buf, offset + 12);

    eth.range = {offset, 14};
    eth.fields.push_back({"eth.dst", "Destination", dst, dst, {offset, 6}});
    eth.fields.push_back({"eth.src", "Source", src, src, {offset + 6, 6}});
    eth.fields.push_back({"eth.type", "Type", format_hex16(ethertype), uint64_t{ethertype}, {offset + 12, 2}});
    eth.summary = src + " -> " + dst;

    packet.source_endpoint = src;
    packet.destination_endpoint = dst;
    packet.top_protocol = "ETH";
    packet.layers.push_back(std::move(eth));

    size_t cursor = offset + 14;
    constexpr int max_vlan_tags = 4;
    int vlan_count = 0;
    while ((ethertype == 0x8100 || ethertype == 0x88A8) && vlan_count < max_vlan_tags) {
        DecodedLayer vlan;
        vlan.protocol = "vlan";
        vlan.display_name = "802.1Q Virtual LAN";
        if (cursor + 4 > buf.size()) {
            vlan.range = {cursor, buf.size() - cursor};
            vlan.status = DecodeStatus::truncated;
            vlan.diagnostic = "vlan tag truncated";
            vlan.summary = "Truncated VLAN tag";
            packet.layers.push_back(std::move(vlan));
            return;
        }
        const uint16_t tci = read_be16(buf, cursor);
        const uint16_t vid = static_cast<uint16_t>(tci & 0x0FFFu);
        const uint16_t pcp = static_cast<uint16_t>((tci >> 13) & 0x7u);
        ethertype = read_be16(buf, cursor + 2);

        vlan.range = {cursor, 4};
        vlan.fields.push_back({"vlan.id", "VLAN ID", std::to_string(vid), uint64_t{vid}, {cursor, 2}});
        vlan.fields.push_back({"vlan.priority", "Priority", std::to_string(pcp), uint64_t{pcp}, {cursor, 2}});
        vlan.fields.push_back({"vlan.etype", "Type", format_hex16(ethertype), uint64_t{ethertype}, {cursor + 2, 2}});
        vlan.summary = "VLAN " + std::to_string(vid);
        packet.layers.push_back(std::move(vlan));
        cursor += 4;
        ++vlan_count;
    }

    if (ethertype == 0x0800) {
        dissect_ipv4(packet, cursor);
    } else if (ethertype == 0x86DD) {
        dissect_ipv6(packet, cursor);
    } else if (ethertype == 0x0806) {
        dissect_arp(packet, cursor);
    } else if (ethertype == 0x88CC) {
        dissect_lldp(packet, cursor);
    }
}

void dissect_arp(Packet& packet, size_t offset) {
    const auto buf = packet.bytes();
    DecodedLayer arp;
    arp.protocol = "arp";
    arp.display_name = "Address Resolution Protocol";

    if (offset + 28 > buf.size()) {
        arp.range = {offset, buf.size() - offset};
        arp.status = DecodeStatus::truncated;
        arp.diagnostic = "arp packet truncated";
        arp.summary = "Truncated ARP";
        packet.layers.push_back(std::move(arp));
        packet.top_protocol = "ARP";
        return;
    }

    const uint16_t htype = read_be16(buf, offset);
    const uint16_t ptype = read_be16(buf, offset + 2);
    const uint8_t hlen = buf[offset + 4];
    const uint8_t plen = buf[offset + 5];
    const uint16_t opcode = read_be16(buf, offset + 6);

    arp.range = {offset, 28};
    arp.fields.push_back({"arp.hw_type", "Hardware type", std::to_string(htype), uint64_t{htype}, {offset, 2}});
    arp.fields.push_back({"arp.proto_type", "Protocol type", format_hex16(ptype), uint64_t{ptype}, {offset + 2, 2}});
    arp.fields.push_back({"arp.opcode", "Opcode", opcode == 1 ? "request (1)" : (opcode == 2 ? "reply (2)" : std::to_string(opcode)), uint64_t{opcode}, {offset + 6, 2}});

    if (hlen == 6 && plen == 4) {
        const std::string sha = format_mac(buf.subspan(offset + 8, 6));
        const std::string spa = format_ipv4(read_be32(buf, offset + 14));
        const std::string tha = format_mac(buf.subspan(offset + 18, 6));
        const std::string tpa = format_ipv4(read_be32(buf, offset + 24));

        arp.fields.push_back({"arp.src.hw_mac", "Sender MAC", sha, sha, {offset + 8, 6}});
        arp.fields.push_back({"arp.src.proto_ipv4", "Sender IP", spa, spa, {offset + 14, 4}});
        arp.fields.push_back({"arp.dst.hw_mac", "Target MAC", tha, tha, {offset + 18, 6}});
        arp.fields.push_back({"arp.dst.proto_ipv4", "Target IP", tpa, tpa, {offset + 24, 4}});

        if (opcode == 1) {
            arp.summary = "Who has " + tpa + "? Tell " + spa;
        } else if (opcode == 2) {
            arp.summary = spa + " is at " + sha;
        } else {
            arp.summary = "ARP opcode " + std::to_string(opcode);
        }
    } else {
        arp.status = DecodeStatus::malformed;
        arp.diagnostic = "unsupported arp hardware/protocol length";
        arp.summary = "ARP (non-standard lengths)";
    }

    packet.top_protocol = "ARP";
    packet.info = arp.summary;
    packet.layers.push_back(std::move(arp));
}

}
