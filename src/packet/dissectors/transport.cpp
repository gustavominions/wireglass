#include "packet/dissector.hpp"

#include <cstdio>

namespace wireglass::packet::detail {

namespace {

std::string format_tcp_flags(uint8_t flags) {
    std::string out;
    auto append = [&](const char* name) {
        if (!out.empty()) {
            out += ", ";
        }
        out += name;
    };
    if (flags & 0x02u) append("SYN");
    if (flags & 0x10u) append("ACK");
    if (flags & 0x01u) append("FIN");
    if (flags & 0x04u) append("RST");
    if (flags & 0x08u) append("PSH");
    if (flags & 0x20u) append("URG");
    if (flags & 0x40u) append("ECE");
    if (flags & 0x80u) append("CWR");
    return out.empty() ? "NONE" : out;
}

std::string format_hex16(uint16_t value) {
    char buf[8];
    std::snprintf(buf, sizeof(buf), "0x%04x", value);
    return std::string(buf);
}

bool looks_like_http(std::span<const uint8_t> payload) noexcept {
    if (payload.size() < 8) {
        return false;
    }
    const std::string_view text(reinterpret_cast<const char*>(payload.data()), std::min<size_t>(payload.size(), 16));
    return text.starts_with("GET ") || text.starts_with("POST ") || text.starts_with("PUT ") ||
           text.starts_with("DELETE ") || text.starts_with("HEAD ") || text.starts_with("OPTIONS ") ||
           text.starts_with("PATCH ") || text.starts_with("CONNECT ") || text.starts_with("HTTP/1.");
}

bool looks_like_tls(std::span<const uint8_t> payload) noexcept {
    if (payload.size() < 5) {
        return false;
    }
    const uint8_t content_type = payload[0];
    if (content_type < 20 || content_type > 23) {
        return false;
    }
    const uint8_t major = payload[1];
    const uint8_t minor = payload[2];
    return major == 3 && minor <= 4;
}

}

void dissect_tcp(Packet& packet, size_t offset, size_t payload_limit) {
    const auto buf = packet.bytes();
    DecodedLayer tcp;
    tcp.protocol = "tcp";
    tcp.display_name = "Transmission Control Protocol";

    if (offset + 20 > buf.size() || payload_limit < 20) {
        tcp.range = {offset, buf.size() > offset ? buf.size() - offset : 0};
        tcp.status = DecodeStatus::truncated;
        tcp.diagnostic = "tcp header truncated";
        tcp.summary = "Truncated TCP";
        packet.layers.push_back(std::move(tcp));
        packet.top_protocol = "TCP";
        return;
    }

    const uint16_t src_port = read_be16(buf, offset);
    const uint16_t dst_port = read_be16(buf, offset + 2);
    const uint32_t seq = read_be32(buf, offset + 4);
    const uint32_t ack = read_be32(buf, offset + 8);
    const size_t data_offset = static_cast<size_t>(buf[offset + 12] >> 4) * 4;
    const uint8_t flags = buf[offset + 13];
    const uint16_t window = read_be16(buf, offset + 14);
    const uint16_t checksum = read_be16(buf, offset + 16);

    if (data_offset < 20 || offset + data_offset > buf.size() || data_offset > payload_limit) {
        tcp.range = {offset, std::min(payload_limit, buf.size() - offset)};
        tcp.status = data_offset < 20 ? DecodeStatus::malformed : DecodeStatus::truncated;
        tcp.diagnostic = data_offset < 20 ? "invalid tcp data offset" : "tcp options truncated";
        tcp.summary = "Malformed TCP";
        packet.layers.push_back(std::move(tcp));
        packet.top_protocol = "TCP";
        return;
    }

    const size_t app_offset = offset + data_offset;
    const size_t app_len = payload_limit - data_offset;
    const std::string flag_str = format_tcp_flags(flags);

    tcp.range = {offset, data_offset};
    tcp.fields.push_back({"tcp.srcport", "Source Port", std::to_string(src_port), uint64_t{src_port}, {offset, 2}});
    tcp.fields.push_back({"tcp.dstport", "Destination Port", std::to_string(dst_port), uint64_t{dst_port}, {offset + 2, 2}});
    tcp.fields.push_back({"tcp.seq", "Sequence Number", std::to_string(seq), uint64_t{seq}, {offset + 4, 4}});
    tcp.fields.push_back({"tcp.ack", "Acknowledgment Number", std::to_string(ack), uint64_t{ack}, {offset + 8, 4}});
    tcp.fields.push_back({"tcp.hdr_len", "Header Length", std::to_string(data_offset) + " bytes", uint64_t{data_offset}, {offset + 12, 1}});
    tcp.fields.push_back({"tcp.flags", "Flags", flag_str, uint64_t{flags}, {offset + 13, 1}});
    tcp.fields.push_back({"tcp.window", "Window", std::to_string(window), uint64_t{window}, {offset + 14, 2}});
    tcp.fields.push_back({"tcp.checksum", "Checksum", format_hex16(checksum), uint64_t{checksum}, {offset + 16, 2}});
    tcp.fields.push_back({"tcp.len", "Payload Length", std::to_string(app_len), uint64_t{app_len}, {app_offset, app_len}});

    if (data_offset > 20) {
        size_t opt_pos = offset + 20;
        const size_t opt_end = offset + data_offset;
        while (opt_pos < opt_end) {
            const uint8_t kind = buf[opt_pos];
            if (kind == 0) {
                break;
            }
            if (kind == 1) {
                ++opt_pos;
                continue;
            }
            if (opt_pos + 1 >= opt_end) {
                break;
            }
            const uint8_t olen = buf[opt_pos + 1];
            if (olen < 2 || opt_pos + olen > opt_end) {
                break;
            }
            if (kind == 2 && olen == 4) {
                const uint16_t mss = read_be16(buf, opt_pos + 2);
                tcp.fields.push_back({"tcp.options.mss", "MSS", std::to_string(mss), uint64_t{mss}, {opt_pos, 4}});
            } else if (kind == 3 && olen == 3) {
                const uint8_t wscale = buf[opt_pos + 2];
                tcp.fields.push_back({"tcp.options.wscale", "Window Scale", std::to_string(wscale), uint64_t{wscale}, {opt_pos, 3}});
            } else if (kind == 4 && olen == 2) {
                tcp.fields.push_back({"tcp.options.sack_perm", "SACK Permitted", "true", true, {opt_pos, 2}});
            } else if (kind == 8 && olen == 10) {
                const uint32_t tsval = read_be32(buf, opt_pos + 2);
                tcp.fields.push_back({"tcp.options.tsval", "Timestamp Value", std::to_string(tsval), uint64_t{tsval}, {opt_pos + 2, 4}});
            }
            opt_pos += olen;
        }
    }

    tcp.summary = std::to_string(src_port) + " -> " + std::to_string(dst_port) +
                  " [" + flag_str + "] Seq=" + std::to_string(seq) +
                  " Ack=" + std::to_string(ack) + " Win=" + std::to_string(window) +
                  " Len=" + std::to_string(app_len);

    packet.top_protocol = "TCP";
    packet.info = tcp.summary;
    packet.layers.push_back(std::move(tcp));

    if (app_len == 0) {
        return;
    }

    const auto payload = buf.subspan(app_offset, app_len);
    const std::string_view psv(reinterpret_cast<const char*>(payload.data()), std::min<size_t>(payload.size(), 24));
    if (psv.starts_with("PRI * HTTP/2.0\r\n")) {
        dissect_http2(packet, app_offset, app_len);
    } else if (looks_like_http(payload)) {
        dissect_http(packet, app_offset, app_len);
    } else if (looks_like_tls(payload)) {
        dissect_tls(packet, app_offset, app_len);
    } else if (psv.starts_with("SSH-") || src_port == 22 || dst_port == 22) {
        dissect_ssh(packet, app_offset, app_len);
    } else if (app_len >= 68 && payload[4] == 0xFE && payload[5] == 'S' && payload[6] == 'M' && payload[7] == 'B') {
        dissect_smb2(packet, app_offset + 4, app_len - 4);
    } else if (app_len >= 64 && payload[0] == 0xFE && payload[1] == 'S' && payload[2] == 'M' && payload[3] == 'B') {
        dissect_smb2(packet, app_offset, app_len);
    } else if (src_port == 25 || dst_port == 25 || src_port == 587 || dst_port == 587) {
        dissect_text_protocol(packet, app_offset, app_len, "smtp", "Simple Mail Transfer Protocol");
    } else if (src_port == 110 || dst_port == 110) {
        dissect_text_protocol(packet, app_offset, app_len, "pop3", "Post Office Protocol 3");
    } else if (src_port == 143 || dst_port == 143) {
        dissect_text_protocol(packet, app_offset, app_len, "imap", "Internet Message Access Protocol");
    } else if (src_port == 21 || dst_port == 21) {
        dissect_text_protocol(packet, app_offset, app_len, "ftp", "File Transfer Protocol");
    } else if ((src_port == 53 || dst_port == 53) && app_len > 2) {
        const uint16_t dns_len = read_be16(buf, app_offset);
        if (dns_len > 0 && static_cast<size_t>(dns_len) + 2 <= app_len) {
            dissect_dns(packet, app_offset + 2, dns_len);
        }
    }
}

void dissect_udp(Packet& packet, size_t offset, size_t payload_limit) {
    const auto buf = packet.bytes();
    DecodedLayer udp;
    udp.protocol = "udp";
    udp.display_name = "User Datagram Protocol";

    if (offset + 8 > buf.size() || payload_limit < 8) {
        udp.range = {offset, buf.size() > offset ? buf.size() - offset : 0};
        udp.status = DecodeStatus::truncated;
        udp.diagnostic = "udp header truncated";
        udp.summary = "Truncated UDP";
        packet.layers.push_back(std::move(udp));
        packet.top_protocol = "UDP";
        return;
    }

    const uint16_t src_port = read_be16(buf, offset);
    const uint16_t dst_port = read_be16(buf, offset + 2);
    const uint16_t udp_len = read_be16(buf, offset + 4);
    const uint16_t checksum = read_be16(buf, offset + 6);

    if (udp_len < 8) {
        udp.range = {offset, 8};
        udp.status = DecodeStatus::malformed;
        udp.diagnostic = "udp length smaller than header";
        udp.summary = "Malformed UDP";
        packet.layers.push_back(std::move(udp));
        packet.top_protocol = "UDP";
        return;
    }

    const size_t app_offset = offset + 8;
    const size_t declared_app = static_cast<size_t>(udp_len) - 8;
    const size_t available_app = payload_limit - 8;
    const size_t app_len = std::min(declared_app, available_app);

    udp.range = {offset, 8};
    udp.fields.push_back({"udp.srcport", "Source Port", std::to_string(src_port), uint64_t{src_port}, {offset, 2}});
    udp.fields.push_back({"udp.dstport", "Destination Port", std::to_string(dst_port), uint64_t{dst_port}, {offset + 2, 2}});
    udp.fields.push_back({"udp.length", "Length", std::to_string(udp_len), uint64_t{udp_len}, {offset + 4, 2}});
    udp.fields.push_back({"udp.checksum", "Checksum", format_hex16(checksum), uint64_t{checksum}, {offset + 6, 2}});
    udp.summary = std::to_string(src_port) + " -> " + std::to_string(dst_port) + " Len=" + std::to_string(app_len);

    packet.top_protocol = "UDP";
    packet.info = udp.summary;
    packet.layers.push_back(std::move(udp));

    if (app_len == 0) {
        return;
    }

    if (src_port == 53 || dst_port == 53 || src_port == 5353 || dst_port == 5353) {
        dissect_dns(packet, app_offset, app_len);
    } else if (src_port == 67 || dst_port == 67 || src_port == 68 || dst_port == 68) {
        dissect_dhcp(packet, app_offset, app_len);
    } else if (src_port == 546 || dst_port == 546 || src_port == 547 || dst_port == 547) {
        dissect_dhcpv6(packet, app_offset, app_len);
    } else if (src_port == 123 || dst_port == 123) {
        dissect_ntp(packet, app_offset, app_len);
    } else if (src_port == 161 || dst_port == 161 || src_port == 162 || dst_port == 162) {
        dissect_snmp(packet, app_offset, app_len);
    } else if (src_port == 1900 || dst_port == 1900) {
        dissect_text_protocol(packet, app_offset, app_len, "ssdp", "Simple Service Discovery Protocol");
    } else if ((src_port == 443 || dst_port == 443) && app_len >= 7) {
        dissect_quic(packet, app_offset, app_len);
    }
}

}
