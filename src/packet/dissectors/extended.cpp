#include "packet/dissector.hpp"

#include <algorithm>
#include <cstdio>

namespace wireglass::packet::detail {

namespace {

bool is_http2_preface(std::span<const uint8_t> payload) noexcept {
    static constexpr std::string_view kPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if (payload.size() < kPreface.size()) {
        return false;
    }
    return std::string_view(reinterpret_cast<const char*>(payload.data()), kPreface.size()) == kPreface;
}

const char* http2_frame_type_name(uint8_t type) noexcept {
    switch (type) {
    case 0: return "DATA";
    case 1: return "HEADERS";
    case 2: return "PRIORITY";
    case 3: return "RST_STREAM";
    case 4: return "SETTINGS";
    case 5: return "PUSH_PROMISE";
    case 6: return "PING";
    case 7: return "GOAWAY";
    case 8: return "WINDOW_UPDATE";
    case 9: return "CONTINUATION";
    default: return "UNKNOWN";
    }
}

const char* ws_opcode_name(uint8_t op) noexcept {
    switch (op) {
    case 0: return "continuation";
    case 1: return "text";
    case 2: return "binary";
    case 8: return "close";
    case 9: return "ping";
    case 10: return "pong";
    default: return "reserved";
    }
}

const char* smb2_command_name(uint16_t cmd) noexcept {
    switch (cmd) {
    case 0: return "NEGOTIATE";
    case 1: return "SESSION_SETUP";
    case 2: return "LOGOFF";
    case 3: return "TREE_CONNECT";
    case 4: return "TREE_DISCONNECT";
    case 5: return "CREATE";
    case 6: return "CLOSE";
    case 8: return "READ";
    case 9: return "WRITE";
    default: return "OTHER";
    }
}

uint16_t read_le16(std::span<const uint8_t> b, size_t off) noexcept {
    return static_cast<uint16_t>(b[off] | (static_cast<uint16_t>(b[off + 1]) << 8));
}

uint32_t read_le32(std::span<const uint8_t> b, size_t off) noexcept {
    return static_cast<uint32_t>(b[off]) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}

uint64_t read_le64(std::span<const uint8_t> b, size_t off) noexcept {
    return static_cast<uint64_t>(read_le32(b, off)) |
           (static_cast<uint64_t>(read_le32(b, off + 4)) << 32);
}

}

void dissect_lldp(Packet& packet, size_t offset) {
    const auto buf = packet.bytes();
    DecodedLayer lldp;
    lldp.protocol = "lldp";
    lldp.display_name = "Link Layer Discovery Protocol";
    if (offset >= buf.size()) {
        lldp.status = DecodeStatus::truncated;
        packet.layers.push_back(std::move(lldp));
        return;
    }

    lldp.range = {offset, buf.size() - offset};
    size_t pos = offset;
    int tlv_count = 0;
    while (pos + 2 <= buf.size() && tlv_count < 64) {
        const uint16_t hdr = read_be16(buf, pos);
        const uint8_t type = static_cast<uint8_t>(hdr >> 9);
        const uint16_t len = static_cast<uint16_t>(hdr & 0x01FFu);
        pos += 2;
        if (type == 0) {
            break;
        }
        if (pos + len > buf.size()) {
            lldp.status = DecodeStatus::truncated;
            lldp.diagnostic = "lldp tlv truncated";
            break;
        }
        if (type == 5) {
            std::string sys_name(reinterpret_cast<const char*>(buf.data() + pos), len);
            lldp.fields.push_back({"lldp.system_name", "System Name", sys_name, sys_name, {pos, len}});
        } else if (type == 3 && len == 2) {
            const uint16_t ttl = read_be16(buf, pos);
            lldp.fields.push_back({"lldp.ttl", "Time to Live", std::to_string(ttl), uint64_t{ttl}, {pos, 2}});
        } else {
            lldp.fields.push_back({"lldp.tlv.type", "TLV Type", std::to_string(type), uint64_t{type}, {pos - 2, static_cast<size_t>(2 + len)}});
        }
        pos += len;
        ++tlv_count;
    }
    lldp.summary = "LLDP (" + std::to_string(tlv_count) + " TLVs)";
    packet.top_protocol = "LLDP";
    packet.info = lldp.summary;
    packet.layers.push_back(std::move(lldp));
}

void dissect_dhcpv6(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer dhcp;
    dhcp.protocol = "dhcpv6";
    dhcp.display_name = "DHCPv6";
    if (offset + length > buf.size() || length < 4) {
        dhcp.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        dhcp.status = DecodeStatus::truncated;
        dhcp.diagnostic = "dhcpv6 header truncated";
        packet.layers.push_back(std::move(dhcp));
        packet.top_protocol = "DHCPv6";
        return;
    }

    const auto msg = buf.subspan(offset, length);
    const uint8_t msg_type = msg[0];
    const uint32_t txid = (static_cast<uint32_t>(msg[1]) << 16) |
                          (static_cast<uint32_t>(msg[2]) << 8) | msg[3];
    const char* name = "Message";
    switch (msg_type) {
    case 1: name = "Solicit"; break;
    case 2: name = "Advertise"; break;
    case 3: name = "Request"; break;
    case 7: name = "Reply"; break;
    default: break;
    }

    dhcp.range = {offset, length};
    dhcp.fields.push_back({"dhcpv6.msgtype", "Message Type", name, uint64_t{msg_type}, {offset, 1}});
    dhcp.fields.push_back({"dhcpv6.xid", "Transaction ID", std::to_string(txid), uint64_t{txid}, {offset + 1, 3}});
    dhcp.summary = std::string("DHCPv6 ") + name;
    packet.top_protocol = "DHCPv6";
    packet.info = dhcp.summary;
    packet.layers.push_back(std::move(dhcp));
}

void dissect_http2(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer h2;
    h2.protocol = "http2";
    h2.display_name = "HyperText Transfer Protocol 2";
    if (offset + length > buf.size() || length < 9) {
        h2.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        h2.status = DecodeStatus::truncated;
        h2.diagnostic = "http2 frame truncated";
        packet.layers.push_back(std::move(h2));
        packet.top_protocol = "HTTP2";
        return;
    }

    const auto payload = buf.subspan(offset, length);
    size_t pos = 0;
    std::string summary;
    if (is_http2_preface(payload)) {
        h2.fields.push_back({"http2.magic", "Connection Preface", "PRI * HTTP/2.0", std::string("PRI * HTTP/2.0"), {offset, 24}});
        pos = 24;
        summary = "Magic";
    }

    int frames = 0;
    while (pos + 9 <= payload.size() && frames < 16) {
        const uint32_t flen = (static_cast<uint32_t>(payload[pos]) << 16) |
                              (static_cast<uint32_t>(payload[pos + 1]) << 8) |
                              payload[pos + 2];
        const uint8_t ftype = payload[pos + 3];
        const uint8_t fflags = payload[pos + 4];
        const uint32_t stream_id = read_be32(payload, pos + 5) & 0x7FFFFFFFu;

        h2.fields.push_back({"http2.type", "Frame Type", http2_frame_type_name(ftype), uint64_t{ftype}, {offset + pos + 3, 1}});
        h2.fields.push_back({"http2.length", "Frame Length", std::to_string(flen), uint64_t{flen}, {offset + pos, 3}});
        h2.fields.push_back({"http2.flags", "Flags", std::to_string(fflags), uint64_t{fflags}, {offset + pos + 4, 1}});
        h2.fields.push_back({"http2.streamid", "Stream ID", std::to_string(stream_id), uint64_t{stream_id}, {offset + pos + 5, 4}});

        if (!summary.empty()) summary += ", ";
        summary += std::string(http2_frame_type_name(ftype)) + "[" + std::to_string(stream_id) + "]";

        pos += 9;
        if (pos + flen > payload.size()) {
            h2.status = DecodeStatus::truncated;
            h2.diagnostic = "http2 frame payload truncated";
            break;
        }
        pos += flen;
        ++frames;
    }

    h2.range = {offset, length};
    h2.summary = summary.empty() ? "HTTP/2" : summary;
    packet.top_protocol = "HTTP2";
    packet.info = h2.summary;
    packet.layers.push_back(std::move(h2));
}

void dissect_websocket(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer ws;
    ws.protocol = "websocket";
    ws.display_name = "WebSocket";
    if (offset + length > buf.size() || length < 2) {
        ws.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        ws.status = DecodeStatus::truncated;
        ws.diagnostic = "websocket frame header truncated";
        packet.layers.push_back(std::move(ws));
        packet.top_protocol = "WebSocket";
        return;
    }

    const auto f = buf.subspan(offset, length);
    const bool fin = (f[0] & 0x80u) != 0;
    const uint8_t opcode = static_cast<uint8_t>(f[0] & 0x0Fu);
    const bool masked = (f[1] & 0x80u) != 0;
    uint64_t pay_len = f[1] & 0x7Fu;
    size_t pos = 2;

    if (pay_len == 126) {
        if (pos + 2 > f.size()) {
            ws.status = DecodeStatus::truncated;
            packet.layers.push_back(std::move(ws));
            return;
        }
        pay_len = read_be16(f, pos);
        pos += 2;
    } else if (pay_len == 127) {
        if (pos + 8 > f.size()) {
            ws.status = DecodeStatus::truncated;
            packet.layers.push_back(std::move(ws));
            return;
        }
        pay_len = (static_cast<uint64_t>(read_be32(f, pos)) << 32) | read_be32(f, pos + 4);
        pos += 8;
    }

    if (masked) {
        if (pos + 4 > f.size()) {
            ws.status = DecodeStatus::truncated;
            packet.layers.push_back(std::move(ws));
            return;
        }
        pos += 4;
    }

    ws.range = {offset, length};
    ws.fields.push_back({"websocket.fin", "FIN", fin ? "true" : "false", fin, {offset, 1}});
    ws.fields.push_back({"websocket.opcode", "Opcode", ws_opcode_name(opcode), uint64_t{opcode}, {offset, 1}});
    ws.fields.push_back({"websocket.mask", "Masked", masked ? "true" : "false", masked, {offset + 1, 1}});
    ws.fields.push_back({"websocket.payload_length", "Payload Length", std::to_string(pay_len), pay_len, {offset + 1, pos - 1}});
    ws.summary = std::string("WebSocket ") + ws_opcode_name(opcode) + " (len=" + std::to_string(pay_len) + ")";
    packet.top_protocol = "WebSocket";
    packet.info = ws.summary;
    packet.layers.push_back(std::move(ws));
}

void dissect_quic(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer quic;
    quic.protocol = "quic";
    quic.display_name = "QUIC IETF";
    if (offset + length > buf.size() || length < 7) {
        quic.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        quic.status = DecodeStatus::truncated;
        packet.layers.push_back(std::move(quic));
        return;
    }

    const auto p = buf.subspan(offset, length);
    const bool long_hdr = (p[0] & 0x80u) != 0;
    quic.range = {offset, length};
    quic.fields.push_back({"quic.header_form", "Header Form", long_hdr ? "Long" : "Short", long_hdr, {offset, 1}});

    if (long_hdr) {
        const uint8_t pkt_type = static_cast<uint8_t>((p[0] >> 4) & 0x03u);
        const uint32_t version = read_be32(p, 1);
        const uint8_t dcid_len = p[5];
        char ver_buf[12];
        std::snprintf(ver_buf, sizeof(ver_buf), "0x%08x", version);
        const char* type_name = "Initial";
        if (pkt_type == 1) type_name = "0-RTT";
        else if (pkt_type == 2) type_name = "Handshake";
        else if (pkt_type == 3) type_name = "Retry";

        quic.fields.push_back({"quic.long.packet_type", "Packet Type", type_name, uint64_t{pkt_type}, {offset, 1}});
        quic.fields.push_back({"quic.version", "Version", ver_buf, uint64_t{version}, {offset + 1, 4}});
        quic.fields.push_back({"quic.dcil", "DCID Length", std::to_string(dcid_len), uint64_t{dcid_len}, {offset + 5, 1}});
        quic.summary = std::string("QUIC ") + type_name + " (" + ver_buf + ")";
    } else {
        quic.summary = "QUIC Protected Payload (1-RTT)";
    }

    packet.top_protocol = "QUIC";
    packet.info = quic.summary;
    packet.layers.push_back(std::move(quic));
}

void dissect_ntp(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer ntp;
    ntp.protocol = "ntp";
    ntp.display_name = "Network Time Protocol";
    if (offset + length > buf.size() || length < 48) {
        ntp.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        ntp.status = DecodeStatus::truncated;
        ntp.diagnostic = "ntp packet shorter than 48 bytes";
        packet.layers.push_back(std::move(ntp));
        packet.top_protocol = "NTP";
        return;
    }

    const auto p = buf.subspan(offset, length);
    const uint8_t version = static_cast<uint8_t>((p[0] >> 3) & 0x07u);
    const uint8_t mode = static_cast<uint8_t>(p[0] & 0x07u);
    const uint8_t stratum = p[1];
    const char* mode_name = mode == 3 ? "client" : (mode == 4 ? "server" : "other");

    ntp.range = {offset, 48};
    ntp.fields.push_back({"ntp.version", "Version", std::to_string(version), uint64_t{version}, {offset, 1}});
    ntp.fields.push_back({"ntp.mode", "Mode", mode_name, uint64_t{mode}, {offset, 1}});
    ntp.fields.push_back({"ntp.stratum", "Stratum", std::to_string(stratum), uint64_t{stratum}, {offset + 1, 1}});
    ntp.summary = "NTPv" + std::to_string(version) + " " + mode_name;
    packet.top_protocol = "NTP";
    packet.info = ntp.summary;
    packet.layers.push_back(std::move(ntp));
}

void dissect_ssh(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer ssh;
    ssh.protocol = "ssh";
    ssh.display_name = "SSH Protocol";
    if (offset + length > buf.size() || length < 4) {
        ssh.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        ssh.status = DecodeStatus::truncated;
        packet.layers.push_back(std::move(ssh));
        return;
    }

    const auto p = buf.subspan(offset, length);
    ssh.range = {offset, length};
    const std::string_view sv(reinterpret_cast<const char*>(p.data()), p.size());
    if (sv.starts_with("SSH-")) {
        const size_t eol = sv.find_first_of("\r\n");
        const std::string banner(eol == std::string_view::npos ? sv : sv.substr(0, eol));
        ssh.fields.push_back({"ssh.protocol", "Protocol Banner", banner, banner, {offset, banner.size()}});
        ssh.summary = "Protocol (" + banner + ")";
    } else {
        const uint32_t pkt_len = read_be32(p, 0);
        ssh.fields.push_back({"ssh.packet_length", "Packet Length", std::to_string(pkt_len), uint64_t{pkt_len}, {offset, 4}});
        ssh.summary = "Encrypted/Binary SSH Packet (len=" + std::to_string(pkt_len) + ")";
    }
    packet.top_protocol = "SSH";
    packet.info = ssh.summary;
    packet.layers.push_back(std::move(ssh));
}

void dissect_smb2(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer smb;
    smb.protocol = "smb2";
    smb.display_name = "Server Message Block v2/v3";
    if (offset + length > buf.size() || length < 64) {
        smb.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        smb.status = DecodeStatus::truncated;
        smb.diagnostic = "smb2 header truncated";
        packet.layers.push_back(std::move(smb));
        packet.top_protocol = "SMB2";
        return;
    }

    const auto p = buf.subspan(offset, length);
    const uint16_t cmd = read_le16(p, 12);
    const uint32_t flags = read_le32(p, 16);
    const uint64_t msg_id = read_le64(p, 24);
    const bool is_response = (flags & 0x01u) != 0;

    smb.range = {offset, 64};
    smb.fields.push_back({"smb2.cmd", "Command", smb2_command_name(cmd), uint64_t{cmd}, {offset + 12, 2}});
    smb.fields.push_back({"smb2.flags.response", "Response", is_response ? "true" : "false", is_response, {offset + 16, 4}});
    smb.fields.push_back({"smb2.msg_id", "Message ID", std::to_string(msg_id), msg_id, {offset + 24, 8}});
    smb.summary = std::string(smb2_command_name(cmd)) + (is_response ? " Response" : " Request");
    packet.top_protocol = "SMB2";
    packet.info = smb.summary;
    packet.layers.push_back(std::move(smb));
}

void dissect_text_protocol(
    Packet& packet,
    size_t offset,
    size_t length,
    const char* proto,
    const char* display_name) {
    const auto buf = packet.bytes();
    DecodedLayer layer;
    layer.protocol = proto;
    layer.display_name = display_name;
    if (offset + length > buf.size() || length == 0) {
        layer.status = DecodeStatus::truncated;
        packet.layers.push_back(std::move(layer));
        return;
    }

    const std::string_view sv(reinterpret_cast<const char*>(buf.data() + offset), length);
    const size_t eol = sv.find_first_of("\r\n");
    const std::string first_line(eol == std::string_view::npos ? sv : sv.substr(0, eol));

    layer.range = {offset, length};
    layer.fields.push_back({std::string(proto) + ".line", "Line", first_line, first_line, {offset, first_line.size()}});
    layer.summary = first_line;
    packet.top_protocol = proto;
    for (char& c : packet.top_protocol) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    packet.info = first_line;
    packet.layers.push_back(std::move(layer));
}

void dissect_snmp(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer snmp;
    snmp.protocol = "snmp";
    snmp.display_name = "Simple Network Management Protocol";
    if (offset + length > buf.size() || length < 7 || buf[offset] != 0x30) {
        snmp.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        snmp.status = DecodeStatus::malformed;
        snmp.diagnostic = "invalid snmp asn.1 sequence";
        packet.layers.push_back(std::move(snmp));
        packet.top_protocol = "SNMP";
        return;
    }

    const auto p = buf.subspan(offset, length);
    size_t pos = 2;
    if (p[1] & 0x80u) {
        const size_t len_bytes = p[1] & 0x7Fu;
        if (2 + len_bytes >= p.size()) {
            snmp.status = DecodeStatus::truncated;
            packet.layers.push_back(std::move(snmp));
            return;
        }
        pos = 2 + len_bytes;
    }

    uint64_t version = 0;
    if (pos + 3 <= p.size() && p[pos] == 0x02 && p[pos + 1] == 0x01) {
        version = p[pos + 2];
        snmp.fields.push_back({"snmp.version", "Version", version == 0 ? "v1" : (version == 1 ? "v2c" : "v3"), version, {offset + pos + 2, 1}});
        pos += 3;
    }
    if (pos + 2 <= p.size() && p[pos] == 0x04) {
        const size_t clen = p[pos + 1];
        if (pos + 2 + clen <= p.size()) {
            std::string comm(reinterpret_cast<const char*>(p.data() + pos + 2), clen);
            snmp.fields.push_back({"snmp.community", "Community", comm, comm, {offset + pos + 2, clen}});
        }
    }

    snmp.range = {offset, length};
    snmp.summary = std::string("SNMP ") + (version == 0 ? "v1" : (version == 1 ? "v2c" : "v3"));
    packet.top_protocol = "SNMP";
    packet.info = snmp.summary;
    packet.layers.push_back(std::move(snmp));
}

}
