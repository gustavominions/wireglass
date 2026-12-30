#include "capture/pcap_file.hpp"

#include "packet/dissector.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>
#include <limits>

namespace wireglass::capture {

namespace {

constexpr uint32_t kPcapMagicLeUs = 0xA1B2C3D4u;
constexpr uint32_t kPcapMagicBeUs = 0xD4C3B2A1u;
constexpr uint32_t kPcapMagicLeNs = 0xA1B23C4Du;
constexpr uint32_t kPcapMagicBeNs = 0x4D3CB2A1u;
constexpr uint32_t kPcapngShbType = 0x0A0D0D0Au;
constexpr uint32_t kPcapngIdbType = 0x00000001u;
constexpr uint32_t kPcapngSpbType = 0x00000003u;
constexpr uint32_t kPcapngNrbType = 0x00000004u;
constexpr uint32_t kPcapngIsbType = 0x00000005u;
constexpr uint32_t kPcapngEpbType = 0x00000006u;
constexpr uint32_t kPcapngDsbType = 0x0000000Au;
constexpr uint32_t kPcapngByteOrderMagic = 0x1A2B3C4Du;
constexpr uint32_t kMaxRecordSize = 16u * 1024u * 1024u;

uint16_t read_u16(const uint8_t* p, bool big_endian) noexcept {
    if (big_endian) {
        return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
    }
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t read_u32(const uint8_t* p, bool big_endian) noexcept {
    if (big_endian) {
        return (static_cast<uint32_t>(p[0]) << 24) |
               (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) |
               static_cast<uint32_t>(p[3]);
    }
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

void write_u16_le(std::ostream& os, uint16_t v) {
    const uint8_t b[2] = {static_cast<uint8_t>(v & 0xFFu), static_cast<uint8_t>((v >> 8) & 0xFFu)};
    os.write(reinterpret_cast<const char*>(b), 2);
}

void write_u32_le(std::ostream& os, uint32_t v) {
    const uint8_t b[4] = {
        static_cast<uint8_t>(v & 0xFFu),
        static_cast<uint8_t>((v >> 8) & 0xFFu),
        static_cast<uint8_t>((v >> 16) & 0xFFu),
        static_cast<uint8_t>((v >> 24) & 0xFFu)};
    os.write(reinterpret_cast<const char*>(b), 4);
}

void write_u64_le(std::ostream& os, uint64_t v) {
    write_u32_le(os, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    write_u32_le(os, static_cast<uint32_t>(v >> 32));
}

packet::LinkType to_link_type(uint32_t raw) noexcept {
    switch (raw) {
    case 0: return packet::LinkType::loopback;
    case 1: return packet::LinkType::ethernet;
    case 101: return packet::LinkType::raw_ip;
    case 113: return packet::LinkType::linux_sll;
    default: return packet::LinkType::unknown;
    }
}

size_t pad4(size_t n) noexcept {
    return (n + 3u) & ~size_t{3};
}

packet::Timestamp decode_pcapng_ts(uint64_t raw_ts, uint8_t ts_resol) noexcept {
    packet::Timestamp ts;
    if ((ts_resol & 0x80u) == 0) {
        uint64_t scale = 1;
        const uint8_t exp = std::min<uint8_t>(ts_resol, 9);
        for (uint8_t i = 0; i < exp; ++i) {
            scale *= 10;
        }
        ts.seconds = static_cast<int64_t>(raw_ts / scale);
        const uint64_t rem = raw_ts % scale;
        const uint64_t ns_mul = 1000000000ull / scale;
        ts.nanoseconds = static_cast<uint32_t>(rem * ns_mul);
    } else {
        const uint8_t shift = std::min<uint8_t>(static_cast<uint8_t>(ts_resol & 0x7Fu), 30);
        const uint64_t denom = uint64_t{1} << shift;
        ts.seconds = static_cast<int64_t>(raw_ts / denom);
        const uint64_t rem = raw_ts % denom;
        ts.nanoseconds = static_cast<uint32_t>((rem * 1000000000ull) / denom);
    }
    return ts;
}

CaptureReadSummary read_pcap(
    std::ifstream& in,
    const std::function<bool(packet::Packet&&)>& on_packet,
    size_t max_packets) {
    CaptureReadSummary summary;
    summary.format = CaptureFileFormat::pcap;

    uint8_t hdr[24];
    if (!in.read(reinterpret_cast<char*>(hdr), sizeof(hdr))) {
        summary.error = "truncated pcap global header";
        summary.truncated = true;
        return summary;
    }

    const uint32_t magic = read_u32(hdr, false);
    bool big_endian = false;
    bool nanosecond = false;
    if (magic == kPcapMagicLeUs) {
        big_endian = false;
        nanosecond = false;
    } else if (magic == kPcapMagicBeUs) {
        big_endian = true;
        nanosecond = false;
    } else if (magic == kPcapMagicLeNs) {
        big_endian = false;
        nanosecond = true;
    } else if (magic == kPcapMagicBeNs) {
        big_endian = true;
        nanosecond = true;
    } else {
        summary.error = "unrecognized pcap magic";
        return summary;
    }

    const uint32_t snaplen = read_u32(hdr + 16, big_endian);
    const uint32_t network = read_u32(hdr + 20, big_endian);

    CaptureInterfaceMetadata iface;
    iface.id = 0;
    iface.link_type = to_link_type(network);
    iface.snap_length = snaplen;
    iface.ts_resolution = nanosecond ? 9 : 6;
    summary.interfaces.push_back(iface);

    uint64_t next_id = 1;
    uint8_t rec_hdr[16];
    while (true) {
        if (max_packets > 0 && summary.packets_read >= max_packets) {
            break;
        }
        in.read(reinterpret_cast<char*>(rec_hdr), sizeof(rec_hdr));
        const std::streamsize got = in.gcount();
        if (got == 0) {
            break;
        }
        if (got < static_cast<std::streamsize>(sizeof(rec_hdr))) {
            summary.truncated = true;
            summary.error = "truncated pcap packet header";
            break;
        }

        const uint32_t ts_sec = read_u32(rec_hdr, big_endian);
        const uint32_t ts_sub = read_u32(rec_hdr + 4, big_endian);
        const uint32_t incl_len = read_u32(rec_hdr + 8, big_endian);
        const uint32_t orig_len = read_u32(rec_hdr + 12, big_endian);

        if (incl_len > kMaxRecordSize) {
            summary.error = "pcap packet length exceeds safety limit";
            break;
        }

        auto raw = std::make_shared<std::vector<uint8_t>>(incl_len);
        if (incl_len > 0) {
            in.read(reinterpret_cast<char*>(raw->data()), static_cast<std::streamsize>(incl_len));
            if (in.gcount() < static_cast<std::streamsize>(incl_len)) {
                summary.truncated = true;
                summary.error = "truncated pcap packet payload";
                break;
            }
        }

        packet::Packet pkt;
        pkt.id = next_id++;
        pkt.timestamp.seconds = ts_sec;
        pkt.timestamp.nanoseconds = nanosecond ? ts_sub : ts_sub * 1000u;
        pkt.interface_id = 0;
        pkt.link_type = iface.link_type;
        pkt.captured_length = incl_len;
        pkt.original_length = orig_len;
        pkt.truncated = incl_len < orig_len;
        pkt.raw_bytes = std::move(raw);

        packet::dissect_packet(pkt);
        ++summary.packets_read;
        if (on_packet && !on_packet(std::move(pkt))) {
            break;
        }
    }

    return summary;
}

CaptureReadSummary read_pcapng(
    std::ifstream& in,
    const std::function<bool(packet::Packet&&)>& on_packet,
    size_t max_packets) {
    CaptureReadSummary summary;
    summary.format = CaptureFileFormat::pcapng;

    bool big_endian = false;
    bool seen_shb = false;
    uint64_t next_id = 1;

    while (true) {
        if (max_packets > 0 && summary.packets_read >= max_packets) {
            break;
        }
        uint8_t prefix[8];
        in.read(reinterpret_cast<char*>(prefix), sizeof(prefix));
        const std::streamsize got = in.gcount();
        if (got == 0) {
            break;
        }
        if (got < 8) {
            summary.truncated = true;
            summary.error = "truncated pcapng block header";
            break;
        }

        uint32_t block_type = read_u32(prefix, false);
        uint32_t block_len = 0;

        if (block_type == kPcapngShbType) {
            uint8_t bom_bytes[4];
            if (!in.read(reinterpret_cast<char*>(bom_bytes), 4)) {
                summary.truncated = true;
                summary.error = "truncated pcapng section header";
                break;
            }
            const uint32_t bom_le = read_u32(bom_bytes, false);
            const uint32_t bom_be = read_u32(bom_bytes, true);
            if (bom_le == kPcapngByteOrderMagic) {
                big_endian = false;
            } else if (bom_be == kPcapngByteOrderMagic) {
                big_endian = true;
            } else {
                summary.error = "invalid pcapng byte order magic";
                break;
            }
            block_len = read_u32(prefix + 4, big_endian);
            if (block_len < 28 || block_len > kMaxRecordSize || (block_len % 4) != 0) {
                summary.error = "invalid pcapng section header length";
                break;
            }
            const size_t remaining = block_len - 12;
            std::vector<uint8_t> rest(remaining);
            if (!in.read(reinterpret_cast<char*>(rest.data()), static_cast<std::streamsize>(remaining))) {
                summary.truncated = true;
                summary.error = "truncated pcapng section header body";
                break;
            }
            const uint32_t trailer_len = read_u32(rest.data() + remaining - 4, big_endian);
            if (trailer_len != block_len) {
                summary.error = "pcapng section header length mismatch";
                break;
            }
            seen_shb = true;
            continue;
        }

        if (!seen_shb) {
            summary.error = "pcapng block encountered before section header";
            break;
        }

        block_type = read_u32(prefix, big_endian);
        block_len = read_u32(prefix + 4, big_endian);
        if (block_len < 12 || block_len > kMaxRecordSize || (block_len % 4) != 0) {
            summary.error = "invalid pcapng block length";
            break;
        }

        const size_t body_and_trailer = block_len - 8;
        std::vector<uint8_t> body(body_and_trailer);
        if (!in.read(reinterpret_cast<char*>(body.data()), static_cast<std::streamsize>(body_and_trailer))) {
            summary.truncated = true;
            summary.error = "truncated pcapng block body";
            break;
        }

        const uint32_t trailer_len = read_u32(body.data() + body_and_trailer - 4, big_endian);
        if (trailer_len != block_len) {
            summary.error = "pcapng block trailer length mismatch";
            break;
        }

        const size_t payload_size = body_and_trailer - 4;
        if (block_type == kPcapngIdbType && payload_size >= 8) {
            CaptureInterfaceMetadata iface;
            iface.id = static_cast<uint32_t>(summary.interfaces.size());
            iface.link_type = to_link_type(read_u16(body.data(), big_endian));
            iface.snap_length = read_u32(body.data() + 4, big_endian);
            size_t opt_pos = 8;
            while (opt_pos + 4 <= payload_size) {
                const uint16_t opt_code = read_u16(body.data() + opt_pos, big_endian);
                const uint16_t opt_len = read_u16(body.data() + opt_pos + 2, big_endian);
                opt_pos += 4;
                if (opt_code == 0) {
                    break;
                }
                if (opt_pos + opt_len > payload_size) {
                    break;
                }
                if (opt_code == 2 && opt_len > 0) {
                    iface.name.assign(reinterpret_cast<const char*>(body.data() + opt_pos), opt_len);
                } else if (opt_code == 9 && opt_len >= 1) {
                    iface.ts_resolution = body[opt_pos];
                }
                opt_pos += pad4(opt_len);
            }
            summary.interfaces.push_back(std::move(iface));
        } else if (block_type == kPcapngEpbType && payload_size >= 20) {
            const uint32_t iface_id = read_u32(body.data(), big_endian);
            const uint32_t ts_high = read_u32(body.data() + 4, big_endian);
            const uint32_t ts_low = read_u32(body.data() + 8, big_endian);
            const uint32_t cap_len = read_u32(body.data() + 12, big_endian);
            const uint32_t orig_len = read_u32(body.data() + 16, big_endian);
            if (20u + cap_len > payload_size) {
                summary.error = "pcapng enhanced packet exceeds block size";
                break;
            }

            packet::LinkType lt = packet::LinkType::ethernet;
            uint8_t ts_res = 6;
            if (iface_id < summary.interfaces.size()) {
                lt = summary.interfaces[iface_id].link_type;
                ts_res = summary.interfaces[iface_id].ts_resolution;
            }

            const uint64_t raw_ts = (static_cast<uint64_t>(ts_high) << 32) | ts_low;
            auto raw = std::make_shared<std::vector<uint8_t>>(body.begin() + 20, body.begin() + 20 + cap_len);

            packet::Packet pkt;
            pkt.id = next_id++;
            pkt.timestamp = decode_pcapng_ts(raw_ts, ts_res);
            pkt.interface_id = iface_id;
            pkt.link_type = lt;
            pkt.captured_length = cap_len;
            pkt.original_length = orig_len;
            pkt.truncated = cap_len < orig_len;
            pkt.raw_bytes = std::move(raw);

            packet::dissect_packet(pkt);
            ++summary.packets_read;

            size_t opt_pos = 20u + pad4(cap_len);
            while (opt_pos + 4 <= payload_size) {
                const uint16_t opt_code = read_u16(body.data() + opt_pos, big_endian);
                const uint16_t opt_len = read_u16(body.data() + opt_pos + 2, big_endian);
                opt_pos += 4;
                if (opt_code == 0 || opt_pos + opt_len > payload_size) {
                    break;
                }
                if (opt_code == 1 && opt_len > 0) {
                    summary.packet_comments.emplace_back(
                        pkt.id,
                        std::string(reinterpret_cast<const char*>(body.data() + opt_pos), opt_len));
                }
                opt_pos += pad4(opt_len);
            }

            if (on_packet && !on_packet(std::move(pkt))) {
                break;
            }
        } else if (block_type == kPcapngNrbType) {
            size_t pos = 0;
            while (pos + 4 <= payload_size) {
                const uint16_t rec_type = read_u16(body.data() + pos, big_endian);
                const uint16_t rec_len = read_u16(body.data() + pos + 2, big_endian);
                pos += 4;
                if (rec_type == 0 || pos + rec_len > payload_size) {
                    break;
                }
                if (rec_type == 1 && rec_len > 4) {
                    const uint32_t ip4 = read_u32(body.data() + pos, true);
                    const char* name_ptr = reinterpret_cast<const char*>(body.data() + pos + 4);
                    const size_t max_name = rec_len - 4;
                    size_t nlen = 0;
                    while (nlen < max_name && name_ptr[nlen] != '\0') ++nlen;
                    if (nlen > 0) {
                        summary.name_records.push_back({packet::format_ipv4(ip4), std::string(name_ptr, nlen)});
                    }
                } else if (rec_type == 2 && rec_len > 16) {
                    const std::string ip6 = packet::format_ipv6(std::span<const uint8_t>(body.data() + pos, 16));
                    const char* name_ptr = reinterpret_cast<const char*>(body.data() + pos + 16);
                    const size_t max_name = rec_len - 16;
                    size_t nlen = 0;
                    while (nlen < max_name && name_ptr[nlen] != '\0') ++nlen;
                    if (nlen > 0) {
                        summary.name_records.push_back({ip6, std::string(name_ptr, nlen)});
                    }
                }
                pos += pad4(rec_len);
            }
        } else if (block_type == kPcapngIsbType && payload_size >= 12) {
            CaptureInterfaceStats st;
            st.interface_id = read_u32(body.data(), big_endian);
            size_t opt_pos = 12;
            while (opt_pos + 4 <= payload_size) {
                const uint16_t opt_code = read_u16(body.data() + opt_pos, big_endian);
                const uint16_t opt_len = read_u16(body.data() + opt_pos + 2, big_endian);
                opt_pos += 4;
                if (opt_code == 0 || opt_pos + opt_len > payload_size) {
                    break;
                }
                if (opt_len == 8 && (opt_code == 4 || opt_code == 5)) {
                    const uint64_t lo = read_u32(body.data() + opt_pos, big_endian);
                    const uint64_t hi = read_u32(body.data() + opt_pos + 4, big_endian);
                    const uint64_t val = big_endian ? ((lo << 32) | hi) : (lo | (hi << 32));
                    if (opt_code == 4) st.received = val;
                    else st.dropped = val;
                }
                opt_pos += pad4(opt_len);
            }
            summary.interface_stats.push_back(st);
        } else if (block_type == kPcapngDsbType && payload_size >= 8) {
            DecryptionSecretsBlock dsb;
            dsb.secrets_type = read_u32(body.data(), big_endian);
            const uint32_t slen = read_u32(body.data() + 4, big_endian);
            if (8u + slen <= payload_size) {
                dsb.data.assign(body.begin() + 8, body.begin() + 8 + slen);
                summary.secret_blocks.push_back(std::move(dsb));
            }
        } else if (block_type == kPcapngSpbType && payload_size >= 4) {
            const uint32_t orig_len = read_u32(body.data(), big_endian);
            const uint32_t cap_len = static_cast<uint32_t>(std::min<size_t>(orig_len, payload_size - 4));
            packet::LinkType lt = summary.interfaces.empty() ? packet::LinkType::ethernet : summary.interfaces[0].link_type;
            auto raw = std::make_shared<std::vector<uint8_t>>(body.begin() + 4, body.begin() + 4 + cap_len);

            packet::Packet pkt;
            pkt.id = next_id++;
            pkt.interface_id = 0;
            pkt.link_type = lt;
            pkt.captured_length = cap_len;
            pkt.original_length = orig_len;
            pkt.truncated = cap_len < orig_len;
            pkt.raw_bytes = std::move(raw);

            packet::dissect_packet(pkt);
            ++summary.packets_read;
            if (on_packet && !on_packet(std::move(pkt))) {
                break;
            }
        }
    }

    return summary;
}

}

CaptureFileFormat detect_capture_format(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return CaptureFileFormat::unknown;
    }
    uint8_t magic_bytes[4];
    if (!in.read(reinterpret_cast<char*>(magic_bytes), 4)) {
        return CaptureFileFormat::unknown;
    }
    const uint32_t magic = read_u32(magic_bytes, false);
    if (magic == kPcapngShbType) {
        return CaptureFileFormat::pcapng;
    }
    if (magic == kPcapMagicLeUs || magic == kPcapMagicBeUs ||
        magic == kPcapMagicLeNs || magic == kPcapMagicBeNs) {
        return CaptureFileFormat::pcap;
    }
    return CaptureFileFormat::unknown;
}

CaptureReadSummary read_capture_file(
    const std::filesystem::path& path,
    const std::function<bool(packet::Packet&&)>& on_packet,
    size_t max_packets) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        CaptureReadSummary summary;
        summary.error = "unable to open capture file: " + path.string();
        return summary;
    }

    uint8_t magic_bytes[4];
    if (!in.read(reinterpret_cast<char*>(magic_bytes), 4)) {
        CaptureReadSummary summary;
        summary.error = "empty or unreadable capture file";
        summary.truncated = true;
        return summary;
    }
    in.seekg(0, std::ios::beg);

    const uint32_t magic = read_u32(magic_bytes, false);
    if (magic == kPcapngShbType) {
        return read_pcapng(in, on_packet, max_packets);
    }
    if (magic == kPcapMagicLeUs || magic == kPcapMagicBeUs ||
        magic == kPcapMagicLeNs || magic == kPcapMagicBeNs) {
        return read_pcap(in, on_packet, max_packets);
    }

    CaptureReadSummary summary;
    summary.error = "unsupported capture file format";
    return summary;
}

CaptureWriteResult write_pcap_file(
    const std::filesystem::path& path,
    const std::vector<packet::Packet>& packets) {
    CaptureWriteResult res;
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        res.error = "unable to create pcap file: " + path.string();
        return res;
    }

    const packet::LinkType link_type =
        packets.empty() ? packet::LinkType::ethernet : packets.front().link_type;
    bool mixed_link_types = false;
    bool multiple_interfaces = false;
    for (const auto& pkt : packets) {
        if (pkt.link_type != link_type) {
            mixed_link_types = true;
        }
        if (pkt.interface_id != 0) {
            multiple_interfaces = true;
        }
    }
    if (multiple_interfaces) {
        res.warnings.push_back("classic pcap does not preserve interface ids");
    }
    if (mixed_link_types) {
        res.warnings.push_back("classic pcap supports only one link type; mismatched packets skipped");
    }

    write_u32_le(out, kPcapMagicLeNs);
    write_u16_le(out, 2);
    write_u16_le(out, 4);
    write_u32_le(out, 0);
    write_u32_le(out, 0);
    write_u32_le(out, 65535);
    write_u32_le(out, static_cast<uint32_t>(link_type));

    for (const auto& pkt : packets) {
        if (pkt.link_type != link_type) {
            continue;
        }
        const auto raw = pkt.bytes();
        write_u32_le(out, static_cast<uint32_t>(pkt.timestamp.seconds));
        write_u32_le(out, pkt.timestamp.nanoseconds);
        write_u32_le(out, static_cast<uint32_t>(raw.size()));
        write_u32_le(out, pkt.original_length > 0 ? pkt.original_length : static_cast<uint32_t>(raw.size()));
        if (!raw.empty()) {
            out.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
        }
        ++res.packets_written;
    }

    if (!out.good()) {
        res.error = "write error while saving pcap file";
        return res;
    }
    res.ok = true;
    return res;
}

CaptureWriteResult write_pcapng_file(
    const std::filesystem::path& path,
    const std::vector<packet::Packet>& packets,
    const std::vector<CaptureInterfaceMetadata>& interfaces) {
    CaptureWriteResult res;
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        res.error = "unable to create pcapng file: " + path.string();
        return res;
    }

    write_u32_le(out, kPcapngShbType);
    write_u32_le(out, 28);
    write_u32_le(out, kPcapngByteOrderMagic);
    write_u16_le(out, 1);
    write_u16_le(out, 0);
    write_u64_le(out, std::numeric_limits<uint64_t>::max());
    write_u32_le(out, 28);

    std::vector<CaptureInterfaceMetadata> ifaces = interfaces;
    if (ifaces.empty()) {
        CaptureInterfaceMetadata def;
        def.id = 0;
        def.link_type = packets.empty() ? packet::LinkType::ethernet : packets.front().link_type;
        def.snap_length = 65535;
        def.ts_resolution = 9;
        ifaces.push_back(def);
    }

    for (const auto& iface : ifaces) {
        // option 9 (if_tsresol) = 1 byte + 3 padding + end-of-options (4 bytes) = 12 bytes
        const uint32_t idb_len = 20 + 12;
        write_u32_le(out, kPcapngIdbType);
        write_u32_le(out, idb_len);
        write_u16_le(out, static_cast<uint16_t>(iface.link_type));
        write_u16_le(out, 0);
        write_u32_le(out, iface.snap_length);
        write_u16_le(out, 9);
        write_u16_le(out, 1);
        const uint8_t ts_opt[4] = {9, 0, 0, 0};
        out.write(reinterpret_cast<const char*>(ts_opt), 4);
        write_u16_le(out, 0);
        write_u16_le(out, 0);
        write_u32_le(out, idb_len);
    }

    for (const auto& pkt : packets) {
        const auto raw = pkt.bytes();
        const size_t padded_len = pad4(raw.size());
        const uint32_t block_len = static_cast<uint32_t>(32 + padded_len);
        const uint64_t ns_ts =
            static_cast<uint64_t>(pkt.timestamp.seconds) * 1000000000ull + pkt.timestamp.nanoseconds;

        write_u32_le(out, kPcapngEpbType);
        write_u32_le(out, block_len);
        write_u32_le(out, pkt.interface_id < ifaces.size() ? pkt.interface_id : 0);
        write_u32_le(out, static_cast<uint32_t>(ns_ts >> 32));
        write_u32_le(out, static_cast<uint32_t>(ns_ts & 0xFFFFFFFFu));
        write_u32_le(out, static_cast<uint32_t>(raw.size()));
        write_u32_le(out, pkt.original_length > 0 ? pkt.original_length : static_cast<uint32_t>(raw.size()));
        if (!raw.empty()) {
            out.write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
        }
        const size_t pad = padded_len - raw.size();
        if (pad > 0) {
            const uint8_t zeros[3] = {0, 0, 0};
            out.write(reinterpret_cast<const char*>(zeros), static_cast<std::streamsize>(pad));
        }
        write_u32_le(out, block_len);
        ++res.packets_written;
    }

    if (!out.good()) {
        res.error = "write error while saving pcapng file";
        return res;
    }
    res.ok = true;
    return res;
}

bool IndexedCaptureFile::open(const std::filesystem::path& path, std::string& out_error) {
    out_error.clear();
    path_ = path;
    index_.clear();
    summary_ = {};

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        out_error = "unable to open capture file: " + path.string();
        return false;
    }

    uint8_t magic_bytes[4];
    if (!in.read(reinterpret_cast<char*>(magic_bytes), 4)) {
        out_error = "empty capture file";
        return false;
    }
    in.seekg(0, std::ios::beg);
    const uint32_t magic = read_u32(magic_bytes, false);

    if (magic == kPcapMagicLeUs || magic == kPcapMagicBeUs ||
        magic == kPcapMagicLeNs || magic == kPcapMagicBeNs) {
        summary_.format = CaptureFileFormat::pcap;
        uint8_t hdr[24];
        if (!in.read(reinterpret_cast<char*>(hdr), 24)) {
            out_error = "truncated pcap header";
            return false;
        }
        const bool be = (magic == kPcapMagicBeUs || magic == kPcapMagicBeNs);
        const bool ns = (magic == kPcapMagicLeNs || magic == kPcapMagicBeNs);
        const packet::LinkType lt = to_link_type(read_u32(hdr + 20, be));

        uint64_t next_id = 1;
        uint8_t rh[16];
        while (in.read(reinterpret_cast<char*>(rh), 16)) {
            const uint32_t ts_s = read_u32(rh, be);
            const uint32_t ts_sub = read_u32(rh + 4, be);
            const uint32_t cap = read_u32(rh + 8, be);
            const uint32_t orig = read_u32(rh + 12, be);
            if (cap > kMaxRecordSize) {
                out_error = "pcap record exceeds limit";
                return false;
            }
            const auto data_pos = static_cast<uint64_t>(in.tellg());
            in.seekg(static_cast<std::streamoff>(cap), std::ios::cur);
            if (!in) {
                summary_.truncated = true;
                break;
            }
            index_.push_back({
                next_id++,
                data_pos,
                cap,
                orig,
                0,
                lt,
                {ts_s, ns ? ts_sub : ts_sub * 1000u}});
        }
        summary_.packets_read = index_.size();
        return true;
    }

    if (magic == kPcapngShbType) {
        summary_.format = CaptureFileFormat::pcapng;
        bool be = false;
        bool seen_shb = false;
        uint64_t next_id = 1;
        uint8_t prefix[8];
        while (in.read(reinterpret_cast<char*>(prefix), 8)) {
            const auto block_start = static_cast<uint64_t>(in.tellg()) - 8;
            uint32_t btype = read_u32(prefix, false);
            if (btype == kPcapngShbType) {
                uint8_t bom[4];
                if (!in.read(reinterpret_cast<char*>(bom), 4)) break;
                be = (read_u32(bom, true) == kPcapngByteOrderMagic);
                const uint32_t blen = read_u32(prefix + 4, be);
                if (blen < 28 || blen > kMaxRecordSize) break;
                in.seekg(static_cast<std::streamoff>(block_start + blen), std::ios::beg);
                seen_shb = true;
                continue;
            }
            if (!seen_shb) break;
            btype = read_u32(prefix, be);
            const uint32_t blen = read_u32(prefix + 4, be);
            if (blen < 12 || blen > kMaxRecordSize) break;

            if (btype == kPcapngIdbType && blen >= 20) {
                uint8_t idb[8];
                if (!in.read(reinterpret_cast<char*>(idb), 8)) break;
                CaptureInterfaceMetadata iface;
                iface.id = static_cast<uint32_t>(summary_.interfaces.size());
                iface.link_type = to_link_type(read_u16(idb, be));
                iface.snap_length = read_u32(idb + 4, be);
                summary_.interfaces.push_back(iface);
            } else if (btype == kPcapngEpbType && blen >= 32) {
                uint8_t epb[20];
                if (!in.read(reinterpret_cast<char*>(epb), 20)) break;
                const uint32_t iface_id = read_u32(epb, be);
                const uint32_t tsh = read_u32(epb + 4, be);
                const uint32_t tsl = read_u32(epb + 8, be);
                const uint32_t cap = read_u32(epb + 12, be);
                const uint32_t orig = read_u32(epb + 16, be);
                const packet::LinkType lt = iface_id < summary_.interfaces.size()
                                                ? summary_.interfaces[iface_id].link_type
                                                : packet::LinkType::ethernet;
                const uint8_t res_ts = iface_id < summary_.interfaces.size()
                                           ? summary_.interfaces[iface_id].ts_resolution
                                           : 6;
                index_.push_back({
                    next_id++,
                    block_start + 28,
                    cap,
                    orig,
                    iface_id,
                    lt,
                    decode_pcapng_ts((static_cast<uint64_t>(tsh) << 32) | tsl, res_ts)});
            }
            in.seekg(static_cast<std::streamoff>(block_start + blen), std::ios::beg);
        }
        summary_.packets_read = index_.size();
        return true;
    }

    out_error = "unsupported capture format";
    return false;
}

size_t IndexedCaptureFile::packet_count() const noexcept {
    return index_.size();
}

bool IndexedCaptureFile::read_packet(size_t index, packet::Packet& out_packet, std::string& out_error) const {
    out_error.clear();
    if (index >= index_.size()) {
        out_error = "packet index out of range";
        return false;
    }
    const auto& entry = index_[index];
    std::ifstream in(path_, std::ios::binary);
    if (!in) {
        out_error = "unable to reopen capture file";
        return false;
    }
    in.seekg(static_cast<std::streamoff>(entry.file_offset), std::ios::beg);
    auto raw = std::make_shared<std::vector<uint8_t>>(entry.captured_length);
    if (entry.captured_length > 0 &&
        !in.read(reinterpret_cast<char*>(raw->data()), static_cast<std::streamsize>(entry.captured_length))) {
        out_error = "truncated packet payload at indexed offset";
        return false;
    }
    out_packet = {};
    out_packet.id = entry.id;
    out_packet.timestamp = entry.timestamp;
    out_packet.interface_id = entry.interface_id;
    out_packet.link_type = entry.link_type;
    out_packet.captured_length = entry.captured_length;
    out_packet.original_length = entry.original_length;
    out_packet.truncated = entry.captured_length < entry.original_length;
    out_packet.raw_bytes = std::move(raw);
    packet::dissect_packet(out_packet);
    return true;
}

std::vector<size_t> IndexedCaptureFile::search_bytes(std::span<const uint8_t> needle, size_t max_hits) const {
    std::vector<size_t> hits;
    if (needle.empty()) {
        return hits;
    }
    std::ifstream in(path_, std::ios::binary);
    if (!in) {
        return hits;
    }
    std::vector<uint8_t> buf;
    for (size_t i = 0; i < index_.size() && hits.size() < max_hits; ++i) {
        const auto& e = index_[i];
        if (e.captured_length < needle.size()) continue;
        buf.resize(e.captured_length);
        in.seekg(static_cast<std::streamoff>(e.file_offset), std::ios::beg);
        if (!in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(e.captured_length))) {
            continue;
        }
        if (std::search(buf.begin(), buf.end(), needle.begin(), needle.end()) != buf.end()) {
            hits.push_back(i);
        }
    }
    return hits;
}

std::vector<size_t> IndexedCaptureFile::search_text(std::string_view needle, size_t max_hits) const {
    return search_bytes(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(needle.data()), needle.size()),
        max_hits);
}

const CaptureReadSummary& IndexedCaptureFile::summary() const noexcept {
    return summary_;
}

}
