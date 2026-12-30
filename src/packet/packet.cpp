#include "packet/packet.hpp"

#include <cstdio>
#include <iomanip>
#include <sstream>

namespace wireglass::packet {

double Timestamp::as_seconds() const noexcept {
    return static_cast<double>(seconds) + static_cast<double>(nanoseconds) * 1e-9;
}

double Timestamp::diff_seconds(const Timestamp& earlier) const noexcept {
    const int64_t sec_diff = seconds - earlier.seconds;
    const int64_t ns_diff =
        static_cast<int64_t>(nanoseconds) - static_cast<int64_t>(earlier.nanoseconds);
    return static_cast<double>(sec_diff) + static_cast<double>(ns_diff) * 1e-9;
}

std::span<const uint8_t> Packet::bytes() const noexcept {
    if (!raw_bytes) {
        return {};
    }
    return *raw_bytes;
}

bool Packet::has_protocol(std::string_view protocol) const noexcept {
    return find_layer(protocol) != nullptr;
}

const DecodedField* Packet::find_field(std::string_view field_name) const noexcept {
    for (const auto& layer : layers) {
        for (const auto& field : layer.fields) {
            if (field.name == field_name) {
                return &field;
            }
        }
    }
    return nullptr;
}

const DecodedLayer* Packet::find_layer(std::string_view protocol) const noexcept {
    for (const auto& layer : layers) {
        if (layer.protocol == protocol) {
            return &layer;
        }
    }
    return nullptr;
}

std::string format_mac(std::span<const uint8_t> mac) {
    if (mac.size() < 6) {
        return {};
    }
    char buf[18];
    std::snprintf(
        buf,
        sizeof(buf),
        "%02x:%02x:%02x:%02x:%02x:%02x",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]);
    return std::string(buf);
}

std::string format_ipv4(uint32_t addr_host_order) {
    char buf[16];
    std::snprintf(
        buf,
        sizeof(buf),
        "%u.%u.%u.%u",
        (addr_host_order >> 24) & 0xFFu,
        (addr_host_order >> 16) & 0xFFu,
        (addr_host_order >> 8) & 0xFFu,
        addr_host_order & 0xFFu);
    return std::string(buf);
}

std::string format_ipv6(std::span<const uint8_t> bytes16) {
    if (bytes16.size() < 16) {
        return {};
    }
    uint16_t groups[8];
    for (size_t i = 0; i < 8; ++i) {
        groups[i] = static_cast<uint16_t>((bytes16[i * 2] << 8) | bytes16[i * 2 + 1]);
    }

    int best_start = -1;
    int best_len = 0;
    int cur_start = -1;
    int cur_len = 0;
    for (int i = 0; i < 8; ++i) {
        if (groups[i] == 0) {
            if (cur_start < 0) {
                cur_start = i;
                cur_len = 1;
            } else {
                ++cur_len;
            }
            if (cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_start = -1;
            cur_len = 0;
        }
    }
    if (best_len < 2) {
        best_start = -1;
        best_len = 0;
    }

    std::ostringstream out;
    out << std::hex;
    for (int i = 0; i < 8; ++i) {
        if (i == best_start) {
            out << "::";
            i += best_len - 1;
            continue;
        }
        if (i > 0 && !(best_start >= 0 && i == best_start + best_len)) {
            out << ':';
        }
        out << groups[i];
    }
    return out.str();
}

std::string format_hex_dump(std::span<const uint8_t> bytes) {
    std::ostringstream out;
    char line_prefix[12];
    char hex_byte[4];
    for (size_t offset = 0; offset < bytes.size(); offset += 16) {
        std::snprintf(line_prefix, sizeof(line_prefix), "%04zx  ", offset);
        out << line_prefix;
        for (size_t i = 0; i < 16; ++i) {
            if (offset + i < bytes.size()) {
                std::snprintf(hex_byte, sizeof(hex_byte), "%02x ", bytes[offset + i]);
                out << hex_byte;
            } else {
                out << "   ";
            }
            if (i == 7) {
                out << ' ';
            }
        }
        out << ' ';
        for (size_t i = 0; i < 16 && offset + i < bytes.size(); ++i) {
            const uint8_t b = bytes[offset + i];
            out << (b >= 0x20 && b <= 0x7E ? static_cast<char>(b) : '.');
        }
        if (offset + 16 < bytes.size()) {
            out << '\n';
        }
    }
    return out.str();
}

}
