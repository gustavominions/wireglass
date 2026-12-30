#pragma once

#include "packet/packet.hpp"

namespace wireglass::packet {

void dissect_packet(Packet& packet);

namespace detail {

inline uint16_t read_be16(std::span<const uint8_t> buf, size_t offset) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(buf[offset]) << 8) | buf[offset + 1]);
}

inline uint32_t read_be32(std::span<const uint8_t> buf, size_t offset) noexcept {
    return (static_cast<uint32_t>(buf[offset]) << 24) |
           (static_cast<uint32_t>(buf[offset + 1]) << 16) |
           (static_cast<uint32_t>(buf[offset + 2]) << 8) |
           static_cast<uint32_t>(buf[offset + 3]);
}

void dissect_ethernet(Packet& packet, size_t offset);
void dissect_arp(Packet& packet, size_t offset);
void dissect_lldp(Packet& packet, size_t offset);
void dissect_ipv4(Packet& packet, size_t offset);
void dissect_ipv6(Packet& packet, size_t offset);
void dissect_icmp(Packet& packet, size_t offset, bool ipv6);
void dissect_tcp(Packet& packet, size_t offset, size_t payload_limit);
void dissect_udp(Packet& packet, size_t offset, size_t payload_limit);
void dissect_dns(Packet& packet, size_t offset, size_t length);
void dissect_dhcp(Packet& packet, size_t offset, size_t length);
void dissect_dhcpv6(Packet& packet, size_t offset, size_t length);
void dissect_tls(Packet& packet, size_t offset, size_t length);
void dissect_http(Packet& packet, size_t offset, size_t length);
void dissect_http2(Packet& packet, size_t offset, size_t length);
void dissect_websocket(Packet& packet, size_t offset, size_t length);
void dissect_quic(Packet& packet, size_t offset, size_t length);
void dissect_ntp(Packet& packet, size_t offset, size_t length);
void dissect_ssh(Packet& packet, size_t offset, size_t length);
void dissect_smb2(Packet& packet, size_t offset, size_t length);
void dissect_text_protocol(Packet& packet, size_t offset, size_t length, const char* proto, const char* display_name);
void dissect_snmp(Packet& packet, size_t offset, size_t length);

}

}
