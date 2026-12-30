#include "packet/dissector.hpp"

#include <algorithm>
#include <cstdio>

namespace wireglass::packet::detail {

namespace {

bool decode_dns_name(
    std::span<const uint8_t> message,
    size_t& cursor,
    std::string& out_name,
    size_t& end_offset) {
    out_name.clear();
    size_t pos = cursor;
    bool jumped = false;
    int jumps = 0;
    constexpr int max_jumps = 16;

    while (pos < message.size()) {
        const uint8_t len = message[pos];
        if (len == 0) {
            if (!jumped) {
                end_offset = pos + 1;
            }
            if (out_name.empty()) {
                out_name = ".";
            }
            return true;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (pos + 1 >= message.size() || ++jumps > max_jumps) {
                return false;
            }
            const size_t ptr = (static_cast<size_t>(len & 0x3Fu) << 8) | message[pos + 1];
            if (ptr >= message.size()) {
                return false;
            }
            if (!jumped) {
                end_offset = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if ((len & 0xC0u) != 0) {
            return false;
        }
        ++pos;
        if (pos + len > message.size() || out_name.size() + len + 1 > 255) {
            return false;
        }
        if (!out_name.empty()) {
            out_name.push_back('.');
        }
        out_name.append(reinterpret_cast<const char*>(message.data() + pos), len);
        pos += len;
    }
    return false;
}

std::string tls_version_name(uint16_t version) {
    switch (version) {
    case 0x0300: return "SSL 3.0";
    case 0x0301: return "TLS 1.0";
    case 0x0302: return "TLS 1.1";
    case 0x0303: return "TLS 1.2";
    case 0x0304: return "TLS 1.3";
    default: {
        char buf[8];
        std::snprintf(buf, sizeof(buf), "0x%04x", version);
        return std::string(buf);
    }
    }
}

std::string tls_content_type_name(uint8_t ct) {
    switch (ct) {
    case 20: return "ChangeCipherSpec";
    case 21: return "Alert";
    case 22: return "Handshake";
    case 23: return "Application Data";
    default: return "Unknown";
    }
}

}

void dissect_dns(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer dns;
    dns.protocol = "dns";
    dns.display_name = "Domain Name System";

    if (offset + length > buf.size() || length < 12) {
        dns.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        dns.status = DecodeStatus::truncated;
        dns.diagnostic = "dns header truncated";
        dns.summary = "Truncated DNS";
        packet.layers.push_back(std::move(dns));
        packet.top_protocol = "DNS";
        return;
    }

    const auto msg = buf.subspan(offset, length);
    const uint16_t txid = read_be16(msg, 0);
    const uint16_t flags = read_be16(msg, 2);
    const uint16_t qdcount = read_be16(msg, 4);
    const uint16_t ancount = read_be16(msg, 6);
    const bool is_response = (flags & 0x8000u) != 0;

    char txid_buf[8];
    std::snprintf(txid_buf, sizeof(txid_buf), "0x%04x", txid);

    dns.range = {offset, length};
    dns.fields.push_back({"dns.id", "Transaction ID", txid_buf, uint64_t{txid}, {offset, 2}});
    dns.fields.push_back({"dns.flags.response", "Response", is_response ? "true" : "false", is_response, {offset + 2, 2}});
    dns.fields.push_back({"dns.count.queries", "Questions", std::to_string(qdcount), uint64_t{qdcount}, {offset + 4, 2}});
    dns.fields.push_back({"dns.count.answers", "Answer RRs", std::to_string(ancount), uint64_t{ancount}, {offset + 6, 2}});

    size_t cursor = 12;
    std::string first_qname;
    const uint16_t max_questions = std::min<uint16_t>(qdcount, 32);
    for (uint16_t i = 0; i < max_questions; ++i) {
        std::string qname;
        size_t next_pos = cursor;
        const size_t name_start = cursor;
        if (!decode_dns_name(msg, cursor, qname, next_pos) || next_pos + 4 > msg.size()) {
            dns.status = DecodeStatus::malformed;
            dns.diagnostic = "malformed dns question";
            break;
        }
        const uint16_t qtype = read_be16(msg, next_pos);
        if (first_qname.empty()) {
            first_qname = qname;
        }
        dns.fields.push_back({"dns.qry.name", "Query Name", qname, qname, {offset + name_start, next_pos - name_start}});
        dns.fields.push_back({"dns.qry.type", "Query Type", std::to_string(qtype), uint64_t{qtype}, {offset + next_pos, 2}});
        cursor = next_pos + 4;
    }

    const uint16_t max_answers = std::min<uint16_t>(ancount, 32);
    for (uint16_t i = 0; i < max_answers && dns.status == DecodeStatus::ok; ++i) {
        std::string rname;
        size_t next_pos = cursor;
        if (!decode_dns_name(msg, cursor, rname, next_pos) || next_pos + 10 > msg.size()) {
            dns.status = DecodeStatus::malformed;
            dns.diagnostic = "malformed dns answer";
            break;
        }
        const uint16_t rtype = read_be16(msg, next_pos);
        const uint32_t ttl = read_be32(msg, next_pos + 4);
        const uint16_t rdlen = read_be16(msg, next_pos + 8);
        const size_t rdata_off = next_pos + 10;
        if (rdata_off + rdlen > msg.size()) {
            dns.status = DecodeStatus::truncated;
            dns.diagnostic = "truncated dns rdata";
            break;
        }

        if (rtype == 1 && rdlen == 4) {
            const std::string addr = format_ipv4(read_be32(msg, rdata_off));
            dns.fields.push_back({"dns.a", "Answer A (" + rname + ")", addr, addr, {offset + rdata_off, 4}});
        } else if (rtype == 28 && rdlen == 16) {
            const std::string addr = format_ipv6(msg.subspan(rdata_off, 16));
            dns.fields.push_back({"dns.aaaa", "Answer AAAA (" + rname + ")", addr, addr, {offset + rdata_off, 16}});
        } else if (rtype == 5 || rtype == 2 || rtype == 12) {
            size_t cname_cursor = rdata_off;
            size_t cname_end = rdata_off;
            std::string target;
            if (decode_dns_name(msg, cname_cursor, target, cname_end)) {
                dns.fields.push_back({"dns.cname", "Answer Name (" + rname + ")", target, target, {offset + rdata_off, rdlen}});
            }
        } else if (rtype == 16 && rdlen > 1) {
            const size_t txt_len = std::min<size_t>(msg[rdata_off], rdlen - 1);
            std::string txt(reinterpret_cast<const char*>(msg.data() + rdata_off + 1), txt_len);
            dns.fields.push_back({"dns.txt", "Answer TXT (" + rname + ")", txt, txt, {offset + rdata_off + 1, txt_len}});
        }
        dns.fields.push_back({"dns.resp.ttl", "TTL", std::to_string(ttl), uint64_t{ttl}, {offset + next_pos + 4, 4}});
        cursor = rdata_off + rdlen;
    }

    dns.summary = (is_response ? "Standard query response " : "Standard query ") + std::string(txid_buf);
    if (!first_qname.empty()) {
        dns.summary += " " + first_qname;
    }

    packet.top_protocol = "DNS";
    packet.info = dns.summary;
    packet.layers.push_back(std::move(dns));
}

void dissect_dhcp(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer dhcp;
    dhcp.protocol = "dhcp";
    dhcp.display_name = "Dynamic Host Configuration Protocol";

    if (offset + length > buf.size() || length < 240) {
        dhcp.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        dhcp.status = DecodeStatus::truncated;
        dhcp.diagnostic = "dhcp header truncated";
        dhcp.summary = "Truncated DHCP";
        packet.layers.push_back(std::move(dhcp));
        packet.top_protocol = "DHCP";
        return;
    }

    const auto msg = buf.subspan(offset, length);
    const uint8_t op = msg[0];
    const uint32_t xid = read_be32(msg, 4);
    const uint32_t magic = read_be32(msg, 236);

    dhcp.range = {offset, length};
    dhcp.fields.push_back({"dhcp.op", "Message Type", op == 1 ? "Boot Request (1)" : "Boot Reply (2)", uint64_t{op}, {offset, 1}});
    dhcp.fields.push_back({"dhcp.xid", "Transaction ID", std::to_string(xid), uint64_t{xid}, {offset + 4, 4}});

    std::string msg_label = op == 1 ? "Request" : "Reply";
    if (magic == 0x63825363u) {
        size_t pos = 240;
        while (pos < msg.size()) {
            const uint8_t opt = msg[pos++];
            if (opt == 0) {
                continue;
            }
            if (opt == 255) {
                break;
            }
            if (pos >= msg.size()) {
                break;
            }
            const uint8_t opt_len = msg[pos++];
            if (pos + opt_len > msg.size()) {
                break;
            }
            if (opt == 53 && opt_len == 1) {
                const uint8_t dhcp_type = msg[pos];
                dhcp.fields.push_back({"dhcp.option.type", "DHCP Message Type", std::to_string(dhcp_type), uint64_t{dhcp_type}, {offset + pos, 1}});
                switch (dhcp_type) {
                case 1: msg_label = "Discover"; break;
                case 2: msg_label = "Offer"; break;
                case 3: msg_label = "Request"; break;
                case 5: msg_label = "ACK"; break;
                case 6: msg_label = "NAK"; break;
                default: break;
                }
            }
            pos += opt_len;
        }
    }

    dhcp.summary = "DHCP " + msg_label;
    packet.top_protocol = "DHCP";
    packet.info = dhcp.summary;
    packet.layers.push_back(std::move(dhcp));
}

void dissect_tls(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer tls;
    tls.protocol = "tls";
    tls.display_name = "Transport Layer Security";

    if (offset + length > buf.size() || length < 5) {
        tls.range = {offset, std::min(length, buf.size() > offset ? buf.size() - offset : 0)};
        tls.status = DecodeStatus::truncated;
        tls.diagnostic = "tls record header truncated";
        tls.summary = "Truncated TLS";
        packet.layers.push_back(std::move(tls));
        packet.top_protocol = "TLS";
        return;
    }

    const auto rec = buf.subspan(offset, length);
    const uint8_t ct = rec[0];
    const uint16_t rec_ver = read_be16(rec, 1);
    const uint16_t rec_len = read_be16(rec, 3);

    tls.range = {offset, std::min<size_t>(length, 5 + static_cast<size_t>(rec_len))};
    tls.fields.push_back({"tls.record.content_type", "Content Type", tls_content_type_name(ct), uint64_t{ct}, {offset, 1}});
    tls.fields.push_back({"tls.record.version", "Record Version", tls_version_name(rec_ver), uint64_t{rec_ver}, {offset + 1, 2}});
    tls.fields.push_back({"tls.record.length", "Record Length", std::to_string(rec_len), uint64_t{rec_len}, {offset + 3, 2}});

    std::string summary = tls_version_name(rec_ver) + " " + tls_content_type_name(ct);

    if (ct == 22 && length >= 9) {
        const uint8_t hs_type = rec[5];
        tls.fields.push_back({"tls.handshake.type", "Handshake Type", std::to_string(hs_type), uint64_t{hs_type}, {offset + 5, 1}});
        if (hs_type == 1) {
            summary = "Client Hello";
            if (length >= 44) {
                size_t pos = 5 + 4 + 2 + 32;
                if (pos < length) {
                    const uint8_t sid_len = rec[pos++];
                    pos += sid_len;
                    if (pos + 2 <= length) {
                        const uint16_t cs_len = read_be16(rec, pos);
                        pos += 2 + cs_len;
                        if (pos < length) {
                            const uint8_t comp_len = rec[pos++];
                            pos += comp_len;
                            if (pos + 2 <= length) {
                                const uint16_t ext_total = read_be16(rec, pos);
                                pos += 2;
                                const size_t ext_end = std::min(length, pos + ext_total);
                                while (pos + 4 <= ext_end) {
                                    const uint16_t ext_type = read_be16(rec, pos);
                                    const uint16_t ext_len = read_be16(rec, pos + 2);
                                    pos += 4;
                                    if (pos + ext_len > ext_end) {
                                        break;
                                    }
                                    if (ext_type == 0 && ext_len >= 5) {
                                        const uint16_t sni_len = read_be16(rec, pos + 3);
                                        if (5 + sni_len <= ext_len) {
                                            std::string sni(reinterpret_cast<const char*>(rec.data() + pos + 5), sni_len);
                                            tls.fields.push_back({"tls.handshake.extensions_server_name", "Server Name (SNI)", sni, sni, {offset + pos + 5, sni_len}});
                                            summary += " (SNI=" + sni + ")";
                                        }
                                    }
                                    pos += ext_len;
                                }
                            }
                        }
                    }
                }
            }
        } else if (hs_type == 2) {
            summary = "Server Hello";
        }
    } else if (ct == 21 && length >= 7) {
        tls.fields.push_back({"tls.alert.level", "Alert Level", std::to_string(rec[5]), uint64_t{rec[5]}, {offset + 5, 1}});
        tls.fields.push_back({"tls.alert.description", "Alert Description", std::to_string(rec[6]), uint64_t{rec[6]}, {offset + 6, 1}});
    } else if (ct == 23) {
        summary = "Application Data (encrypted)";
    }

    tls.summary = summary;
    packet.top_protocol = "TLS";
    packet.info = tls.summary;
    packet.layers.push_back(std::move(tls));
}

void dissect_http(Packet& packet, size_t offset, size_t length) {
    const auto buf = packet.bytes();
    DecodedLayer http;
    http.protocol = "http";
    http.display_name = "Hypertext Transfer Protocol";

    if (offset + length > buf.size() || length == 0) {
        http.range = {offset, 0};
        http.status = DecodeStatus::truncated;
        packet.layers.push_back(std::move(http));
        return;
    }

    const std::string_view text(reinterpret_cast<const char*>(buf.data() + offset), length);
    const size_t line_end = text.find("\r\n");
    const std::string_view first_line = line_end == std::string_view::npos ? text : text.substr(0, line_end);

    http.range = {offset, length};
    if (first_line.starts_with("HTTP/")) {
        const size_t sp1 = first_line.find(' ');
        if (sp1 != std::string_view::npos) {
            const size_t sp2 = first_line.find(' ', sp1 + 1);
            const std::string_view code_sv = sp2 == std::string_view::npos
                                                 ? first_line.substr(sp1 + 1)
                                                 : first_line.substr(sp1 + 1, sp2 - sp1 - 1);
            uint64_t code_num = 0;
            for (char c : code_sv) {
                if (c >= '0' && c <= '9') {
                    code_num = code_num * 10 + static_cast<uint64_t>(c - '0');
                }
            }
            http.fields.push_back({"http.response.code", "Status Code", std::string(code_sv), code_num, {offset + sp1 + 1, code_sv.size()}});
        }
    } else {
        const size_t sp1 = first_line.find(' ');
        if (sp1 != std::string_view::npos) {
            const std::string method(first_line.substr(0, sp1));
            http.fields.push_back({"http.request.method", "Request Method", method, method, {offset, sp1}});
            const size_t sp2 = first_line.find(' ', sp1 + 1);
            if (sp2 != std::string_view::npos) {
                const std::string uri(first_line.substr(sp1 + 1, sp2 - sp1 - 1));
                http.fields.push_back({"http.request.uri", "Request URI", uri, uri, {offset + sp1 + 1, uri.size()}});
            }
        }
    }

    size_t pos = line_end == std::string_view::npos ? length : line_end + 2;
    while (pos < length) {
        const size_t next = text.find("\r\n", pos);
        const size_t end = next == std::string_view::npos ? length : next;
        if (end == pos) {
            break;
        }
        const std::string_view hdr = text.substr(pos, end - pos);
        const size_t colon = hdr.find(':');
        if (colon != std::string_view::npos) {
            std::string_view name = hdr.substr(0, colon);
            std::string_view val = hdr.substr(colon + 1);
            while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                val.remove_prefix(1);
            }
            if (name == "Host" || name == "host") {
                http.fields.push_back({"http.host", "Host", std::string(val), std::string(val), {offset + pos, end - pos}});
            } else {
                http.fields.push_back({"http.header", std::string(name), std::string(val), std::string(val), {offset + pos, end - pos}});
            }
        }
        pos = next == std::string_view::npos ? length : next + 2;
    }

    http.summary = std::string(first_line);
    packet.top_protocol = "HTTP";
    packet.info = http.summary;
    packet.layers.push_back(std::move(http));
}

}
