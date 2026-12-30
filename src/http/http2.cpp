#include "http/http2.hpp"

#include <array>

namespace wireglass::http {

namespace {

struct StaticEntry {
    const char* name;
    const char* value;
};

constexpr std::array<StaticEntry, 17> kHpackStatic = {{
    {"", ""},
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"}
}};

void encode_int(std::vector<uint8_t>& out, uint8_t prefix_mask, uint8_t prefix_bits, uint64_t value) {
    const uint64_t max_prefix = (uint64_t{1} << prefix_bits) - 1;
    if (value < max_prefix) {
        out.push_back(static_cast<uint8_t>(prefix_mask | value));
        return;
    }
    out.push_back(static_cast<uint8_t>(prefix_mask | max_prefix));
    value -= max_prefix;
    while (value >= 128) {
        out.push_back(static_cast<uint8_t>((value & 0x7Fu) | 0x80u));
        value >>= 7;
    }
    out.push_back(static_cast<uint8_t>(value));
}

bool decode_int(std::span<const uint8_t> in, size_t& pos, uint8_t prefix_bits, uint64_t& out) {
    if (pos >= in.size()) return false;
    const uint64_t max_prefix = (uint64_t{1} << prefix_bits) - 1;
    uint64_t val = in[pos++] & max_prefix;
    if (val < max_prefix) {
        out = val;
        return true;
    }
    uint64_t shift = 0;
    while (pos < in.size() && shift < 56) {
        const uint8_t b = in[pos++];
        val += static_cast<uint64_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) {
            out = val;
            return true;
        }
        shift += 7;
    }
    return false;
}

bool decode_string(std::span<const uint8_t> in, size_t& pos, std::string& out) {
    if (pos >= in.size()) return false;
    const bool huffman = (in[pos] & 0x80u) != 0;
    uint64_t len = 0;
    if (!decode_int(in, pos, 7, len) || pos + len > in.size()) {
        return false;
    }
    if (huffman) {
        out = "[huffman:" + std::to_string(len) + "B]";
    } else {
        out.assign(reinterpret_cast<const char*>(in.data() + pos), static_cast<size_t>(len));
    }
    pos += static_cast<size_t>(len);
    return true;
}

}

bool parse_h2_frame(std::span<const uint8_t> input, H2Frame& out_frame, size_t& out_consumed) {
    out_frame = {};
    out_consumed = 0;
    if (input.size() < 9) {
        return false;
    }
    const uint32_t len = (static_cast<uint32_t>(input[0]) << 16) |
                         (static_cast<uint32_t>(input[1]) << 8) | input[2];
    if (len > 16u * 1024u * 1024u || 9u + len > input.size()) {
        return false;
    }
    out_frame.type = input[3];
    out_frame.flags = input[4];
    out_frame.stream_id = ((static_cast<uint32_t>(input[5]) << 24) |
                           (static_cast<uint32_t>(input[6]) << 16) |
                           (static_cast<uint32_t>(input[7]) << 8) |
                           input[8]) & 0x7FFFFFFFu;
    out_frame.payload.assign(input.begin() + 9, input.begin() + 9 + len);
    out_consumed = 9u + len;
    return true;
}

std::vector<uint8_t> encode_h2_frame(const H2Frame& frame) {
    const uint32_t len = static_cast<uint32_t>(frame.payload.size());
    std::vector<uint8_t> out;
    out.reserve(9 + len);
    out.push_back(static_cast<uint8_t>((len >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(len & 0xFFu));
    out.push_back(frame.type);
    out.push_back(frame.flags);
    const uint32_t sid = frame.stream_id & 0x7FFFFFFFu;
    out.push_back(static_cast<uint8_t>((sid >> 24) & 0xFFu));
    out.push_back(static_cast<uint8_t>((sid >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((sid >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(sid & 0xFFu));
    out.insert(out.end(), frame.payload.begin(), frame.payload.end());
    return out;
}

std::vector<uint8_t> hpack_encode_headers(const std::vector<HttpHeader>& headers) {
    std::vector<uint8_t> out;
    for (const auto& h : headers) {
        size_t exact = 0;
        for (size_t i = 1; i < kHpackStatic.size(); ++i) {
            if (h.name == kHpackStatic[i].name && h.value == kHpackStatic[i].value &&
                kHpackStatic[i].value[0] != '\0') {
                exact = i;
                break;
            }
        }
        if (exact > 0) {
            encode_int(out, 0x80u, 7, exact);
        } else {
            out.push_back(0x00u);
            encode_int(out, 0x00u, 7, h.name.size());
            out.insert(out.end(), h.name.begin(), h.name.end());
            encode_int(out, 0x00u, 7, h.value.size());
            out.insert(out.end(), h.value.begin(), h.value.end());
        }
    }
    return out;
}

bool hpack_decode_headers(
    std::span<const uint8_t> block,
    std::vector<HttpHeader>& out_headers,
    std::string& out_error) {
    out_headers.clear();
    out_error.clear();
    size_t pos = 0;
    while (pos < block.size()) {
        const uint8_t first = block[pos];
        if ((first & 0x80u) != 0) {
            uint64_t idx = 0;
            if (!decode_int(block, pos, 7, idx) || idx == 0 || idx >= kHpackStatic.size()) {
                out_error = "unsupported or out-of-range hpack index";
                return false;
            }
            out_headers.push_back({kHpackStatic[static_cast<size_t>(idx)].name, kHpackStatic[static_cast<size_t>(idx)].value});
        } else if ((first & 0xC0u) == 0x40u || (first & 0xF0u) == 0x00u || (first & 0xF0u) == 0x10u) {
            const uint8_t pbits = (first & 0xC0u) == 0x40u ? 6 : 4;
            uint64_t idx = 0;
            if (!decode_int(block, pos, pbits, idx)) {
                out_error = "truncated hpack literal header";
                return false;
            }
            std::string name;
            if (idx == 0) {
                if (!decode_string(block, pos, name)) {
                    out_error = "truncated hpack header name";
                    return false;
                }
            } else if (idx < kHpackStatic.size()) {
                name = kHpackStatic[static_cast<size_t>(idx)].name;
            } else {
                out_error = "hpack name index out of range";
                return false;
            }
            std::string val;
            if (!decode_string(block, pos, val)) {
                out_error = "truncated hpack header value";
                return false;
            }
            out_headers.push_back({std::move(name), std::move(val)});
        } else if ((first & 0xE0u) == 0x20u) {
            uint64_t max_size = 0;
            if (!decode_int(block, pos, 5, max_size)) {
                out_error = "truncated hpack table size update";
                return false;
            }
        } else {
            out_error = "invalid hpack prefix byte";
            return false;
        }
    }
    return true;
}

}
