#include "packet/dissector.hpp"

#include <algorithm>
#include <cstdio>

namespace wireglass::packet::detail {

namespace {

uint16_t compute_ipv4_checksum(std::span<const uint8_t> header) noexcept {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < header.size(); i += 2) {
        sum += static_cast<uint32_t>((header[i] << 8) | header[i + 1]);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

std::string format_hex16(uint16_t value) {
    char buf[8];
    std::snprintf(buf, sizeof(buf), "0x%04x", value);
    return std::string(buf);
}

}

void dissect_ipv4(Packet& packet, size_t offset) {
    const auto buf = packet.bytes();
    DecodedLayer ip;
    ip.protocol = "ipv4";
    ip.display_name = "Internet Protocol Version 4";

    if (offset + 20 > buf.size()) {
        ip.range = {offset, buf.size() - offset};
        ip.status = DecodeStatus::truncated;
        ip.diagnostic = "ipv4 header truncated";
        ip.summary = "Truncated IPv4";
        packet.layers.push_back(std::move(ip));
        packet.top_protocol = "IPv4";
        return;
    }

    const uint8_t ver_ihl = buf[offset];
    const uint8_t version = static_cast<uint8_t>(ver_ihl >> 4);
    const size_t ihl = static_cast<size_t>(ver_ihl & 0x0Fu) * 4;
    if (version != 4 || ihl < 20) {
        ip.range = {offset, std::min<size_t>(20, buf.size() - offset)};
        ip.status = DecodeStatus::malformed;
        ip.diagnostic = "invalid ipv4 version or header length";
        ip.summary = "Malformed IPv4";
        packet.layers.push_back(std::move(ip));
        packet.top_protocol = "IPv4";
        return;
    }
    if (offset + ihl > buf.size()) {
        ip.range = {offset, buf.size() - offset};
        ip.status = DecodeStatus::truncated;
        ip.diagnostic = "ipv4 options truncated";
        ip.summary = "Truncated IPv4 options";
        packet.layers.push_back(std::move(ip));
        packet.top_protocol = "IPv4";
        return;
    }

    const uint16_t total_len = read_be16(buf, offset + 2);
    const uint16_t id = read_be16(buf, offset + 4);
    const uint16_t flags_frag = read_be16(buf, offset + 6);
    const uint8_t ttl = buf[offset + 8];
    const uint8_t proto = buf[offset + 9];
    const uint16_t checksum = read_be16(buf, offset + 10);
    const uint32_t src_addr = read_be32(buf, offset + 12);
    const uint32_t dst_addr = read_be32(buf, offset + 16);

    const std::string src = format_ipv4(src_addr);
    const std::string dst = format_ipv4(dst_addr);
    const bool checksum_valid = compute_ipv4_checksum(buf.subspan(offset, ihl)) == 0;

    ip.range = {offset, ihl};
    ip.fields.push_back({"ipv4.version", "Version", "4", uint64_t{4}, {offset, 1}});
    ip.fields.push_back({"ipv4.hdr_len", "Header Length", std::to_string(ihl) + " bytes", uint64_t{ihl}, {offset, 1}});
    ip.fields.push_back({"ipv4.len", "Total Length", std::to_string(total_len), uint64_t{total_len}, {offset + 2, 2}});
    ip.fields.push_back({"ipv4.id", "Identification", format_hex16(id), uint64_t{id}, {offset + 4, 2}});
    ip.fields.push_back({"ipv4.flags", "Flags", format_hex16(static_cast<uint16_t>(flags_frag >> 13)), uint64_t{static_cast<uint64_t>(flags_frag >> 13)}, {offset + 6, 2}});
    ip.fields.push_back({"ipv4.frag_offset", "Fragment Offset", std::to_string(flags_frag & 0x1FFFu), uint64_t{static_cast<uint64_t>(flags_frag & 0x1FFFu)}, {offset + 6, 2}});
    ip.fields.push_back({"ipv4.ttl", "Time to Live", std::to_string(ttl), uint64_t{ttl}, {offset + 8, 1}});
    ip.fields.push_back({"ipv4.proto", "Protocol", std::to_string(proto), uint64_t{proto}, {offset + 9, 1}});
    ip.fields.push_back({"ipv4.checksum", "Header Checksum", format_hex16(checksum) + (checksum_valid ? " [valid]" : " [invalid]"), uint64_t{checksum}, {offset + 10, 2}});
    ip.fields.push_back({"ipv4.checksum_valid", "Checksum Valid", checksum_valid ? "true" : "false", checksum_valid, {offset + 10, 2}});
    ip.fields.push_back({"ipv4.src", "Source Address", src, src, {offset + 12, 4}});
    ip.fields.push_back({"ipv4.dst", "Destination Address", dst, dst, {offset + 16, 4}});
    ip.summary = src + " -> " + dst;

    if (total_len < ihl) {
        ip.status = DecodeStatus::malformed;
        ip.diagnostic = "ipv4 total length smaller than header length";
    }

    packet.source_endpoint = src;
    packet.destination_endpoint = dst;
    packet.top_protocol = "IPv4";
    packet.layers.push_back(std::move(ip));

    if (total_len < ihl) {
        return;
    }

    const size_t payload_offset = offset + ihl;
    const size_t declared_payload = static_cast<size_t>(total_len) - ihl;
    const size_t available = buf.size() > payload_offset ? buf.size() - payload_offset : 0;
    const size_t payload_limit = std::min(declared_payload, available);

    const bool is_fragment = (flags_frag & 0x1FFFu) != 0;
    if (is_fragment) {
        packet.info = "IPv4 fragment offset " + std::to_string((flags_frag & 0x1FFFu) * 8);
        return;
    }

    if (proto == 6) {
        dissect_tcp(packet, payload_offset, payload_limit);
    } else if (proto == 17) {
        dissect_udp(packet, payload_offset, payload_limit);
    } else if (proto == 1) {
        dissect_icmp(packet, payload_offset, false);
    }
}

void dissect_ipv6(Packet& packet, size_t offset) {
    const auto buf = packet.bytes();
    DecodedLayer ip;
    ip.protocol = "ipv6";
    ip.display_name = "Internet Protocol Version 6";

    if (offset + 40 > buf.size()) {
        ip.range = {offset, buf.size() - offset};
        ip.status = DecodeStatus::truncated;
        ip.diagnostic = "ipv6 header truncated";
        ip.summary = "Truncated IPv6";
        packet.layers.push_back(std::move(ip));
        packet.top_protocol = "IPv6";
        return;
    }

    const uint32_t vtf = read_be32(buf, offset);
    const uint8_t version = static_cast<uint8_t>(vtf >> 28);
    if (version != 6) {
        ip.range = {offset, 40};
        ip.status = DecodeStatus::malformed;
        ip.diagnostic = "invalid ipv6 version";
        ip.summary = "Malformed IPv6";
        packet.layers.push_back(std::move(ip));
        packet.top_protocol = "IPv6";
        return;
    }

    const uint16_t payload_len = read_be16(buf, offset + 4);
    uint8_t next_header = buf[offset + 6];
    const uint8_t hop_limit = buf[offset + 7];
    const std::string src = format_ipv6(buf.subspan(offset + 8, 16));
    const std::string dst = format_ipv6(buf.subspan(offset + 24, 16));

    ip.range = {offset, 40};
    ip.fields.push_back({"ipv6.version", "Version", "6", uint64_t{6}, {offset, 1}});
    ip.fields.push_back({"ipv6.plen", "Payload Length", std::to_string(payload_len), uint64_t{payload_len}, {offset + 4, 2}});
    ip.fields.push_back({"ipv6.nxt", "Next Header", std::to_string(next_header), uint64_t{next_header}, {offset + 6, 1}});
    ip.fields.push_back({"ipv6.hlim", "Hop Limit", std::to_string(hop_limit), uint64_t{hop_limit}, {offset + 7, 1}});
    ip.fields.push_back({"ipv6.src", "Source Address", src, src, {offset + 8, 16}});
    ip.fields.push_back({"ipv6.dst", "Destination Address", dst, dst, {offset + 24, 16}});
    ip.summary = src + " -> " + dst;

    packet.source_endpoint = src;
    packet.destination_endpoint = dst;
    packet.top_protocol = "IPv6";
    packet.layers.push_back(std::move(ip));

    size_t cursor = offset + 40;
    const size_t available_end = std::min(buf.size(), cursor + payload_len);

    constexpr int max_ext_headers = 8;
    int ext_count = 0;
    while (ext_count < max_ext_headers &&
           (next_header == 0 || next_header == 43 || next_header == 60)) {
        if (cursor + 2 > available_end) {
            return;
        }
        const uint8_t nxt = buf[cursor];
        const size_t ext_len = (static_cast<size_t>(buf[cursor + 1]) + 1) * 8;
        if (cursor + ext_len > available_end) {
            return;
        }
        cursor += ext_len;
        next_header = nxt;
        ++ext_count;
    }

    const size_t payload_limit = available_end > cursor ? available_end - cursor : 0;
    if (next_header == 6) {
        dissect_tcp(packet, cursor, payload_limit);
    } else if (next_header == 17) {
        dissect_udp(packet, cursor, payload_limit);
    } else if (next_header == 58) {
        dissect_icmp(packet, cursor, true);
    }
}

void dissect_icmp(Packet& packet, size_t offset, bool ipv6) {
    const auto buf = packet.bytes();
    DecodedLayer icmp;
    icmp.protocol = ipv6 ? "icmpv6" : "icmp";
    icmp.display_name = ipv6 ? "Internet Control Message Protocol v6" : "Internet Control Message Protocol";

    if (offset + 4 > buf.size()) {
        icmp.range = {offset, buf.size() - offset};
        icmp.status = DecodeStatus::truncated;
        icmp.diagnostic = "icmp header truncated";
        icmp.summary = ipv6 ? "Truncated ICMPv6" : "Truncated ICMP";
        packet.layers.push_back(std::move(icmp));
        packet.top_protocol = ipv6 ? "ICMPv6" : "ICMP";
        return;
    }

    const uint8_t type = buf[offset];
    const uint8_t code = buf[offset + 1];
    const uint16_t checksum = read_be16(buf, offset + 2);
    const size_t len = buf.size() - offset;

    icmp.range = {offset, len};
    icmp.fields.push_back({icmp.protocol + ".type", "Type", std::to_string(type), uint64_t{type}, {offset, 1}});
    icmp.fields.push_back({icmp.protocol + ".code", "Code", std::to_string(code), uint64_t{code}, {offset + 1, 1}});
    icmp.fields.push_back({icmp.protocol + ".checksum", "Checksum", format_hex16(checksum), uint64_t{checksum}, {offset + 2, 2}});

    if (!ipv6 && type == 8 && code == 0) {
        icmp.summary = "Echo (ping) request";
    } else if (!ipv6 && type == 0 && code == 0) {
        icmp.summary = "Echo (ping) reply";
    } else if (ipv6 && type == 128 && code == 0) {
        icmp.summary = "Echo (ping) request";
    } else if (ipv6 && type == 129 && code == 0) {
        icmp.summary = "Echo (ping) reply";
    } else {
        icmp.summary = "Type " + std::to_string(type) + " Code " + std::to_string(code);
    }

    packet.top_protocol = ipv6 ? "ICMPv6" : "ICMP";
    packet.info = icmp.summary;
    packet.layers.push_back(std::move(icmp));
}

}
