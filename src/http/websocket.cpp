#include "http/websocket.hpp"

#include <algorithm>

namespace wireglass::http {

bool parse_ws_frame(std::span<const uint8_t> input, WsFrame& out_frame, size_t& out_consumed) {
    out_frame = {};
    out_consumed = 0;
    if (input.size() < 2) {
        return false;
    }

    out_frame.fin = (input[0] & 0x80u) != 0;
    out_frame.opcode = static_cast<uint8_t>(input[0] & 0x0Fu);
    out_frame.masked = (input[1] & 0x80u) != 0;
    uint64_t len = input[1] & 0x7Fu;
    size_t pos = 2;

    if (len == 126) {
        if (pos + 2 > input.size()) return false;
        len = (static_cast<uint64_t>(input[pos]) << 8) | input[pos + 1];
        pos += 2;
    } else if (len == 127) {
        if (pos + 8 > input.size()) return false;
        len = 0;
        for (int i = 0; i < 8; ++i) {
            len = (len << 8) | input[pos + static_cast<size_t>(i)];
        }
        pos += 8;
    }

    constexpr uint64_t kMaxWsPayload = 16u * 1024u * 1024u;
    if (len > kMaxWsPayload) {
        return false;
    }

    if (out_frame.masked) {
        if (pos + 4 > input.size()) return false;
        for (int i = 0; i < 4; ++i) {
            out_frame.mask_key[i] = input[pos + static_cast<size_t>(i)];
        }
        pos += 4;
    }

    if (pos + len > input.size()) {
        return false;
    }

    out_frame.payload.resize(static_cast<size_t>(len));
    for (size_t i = 0; i < static_cast<size_t>(len); ++i) {
        const uint8_t b = input[pos + i];
        out_frame.payload[i] = out_frame.masked ? static_cast<uint8_t>(b ^ out_frame.mask_key[i % 4]) : b;
    }

    out_consumed = pos + static_cast<size_t>(len);
    return true;
}

std::vector<uint8_t> encode_ws_frame(const WsFrame& frame) {
    std::vector<uint8_t> out;
    out.push_back(static_cast<uint8_t>((frame.fin ? 0x80u : 0x00u) | (frame.opcode & 0x0Fu)));

    const uint64_t len = frame.payload.size();
    const uint8_t mask_bit = frame.masked ? 0x80u : 0x00u;
    if (len < 126) {
        out.push_back(static_cast<uint8_t>(mask_bit | len));
    } else if (len <= 0xFFFFu) {
        out.push_back(static_cast<uint8_t>(mask_bit | 126u));
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(len & 0xFFu));
    } else {
        out.push_back(static_cast<uint8_t>(mask_bit | 127u));
        for (int i = 7; i >= 0; --i) {
            out.push_back(static_cast<uint8_t>((len >> (i * 8)) & 0xFFu));
        }
    }

    if (frame.masked) {
        out.insert(out.end(), frame.mask_key, frame.mask_key + 4);
        for (size_t i = 0; i < frame.payload.size(); ++i) {
            out.push_back(static_cast<uint8_t>(frame.payload[i] ^ frame.mask_key[i % 4]));
        }
    } else {
        out.insert(out.end(), frame.payload.begin(), frame.payload.end());
    }
    return out;
}

const char* ws_opcode_label(uint8_t opcode) noexcept {
    switch (opcode) {
    case 0: return "continuation";
    case 1: return "text";
    case 2: return "binary";
    case 8: return "close";
    case 9: return "ping";
    case 10: return "pong";
    default: return "reserved";
    }
}

WsHistory::WsHistory(size_t max_entries) : max_entries_(max_entries > 0 ? max_entries : 1000) {}

void WsHistory::record(WsMessageRecord msg) {
    std::lock_guard<std::mutex> lock(mutex_);
    msg.id = next_id_++;
    if (entries_.size() >= max_entries_) {
        entries_.pop_front();
    }
    entries_.push_back(std::move(msg));
}

std::vector<WsMessageRecord> WsHistory::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return {entries_.begin(), entries_.end()};
}

std::vector<WsMessageRecord> WsHistory::filter(uint64_t connection_id, std::string_view text_needle) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<WsMessageRecord> out;
    for (const auto& e : entries_) {
        if (connection_id != 0 && e.connection_id != connection_id) {
            continue;
        }
        if (!text_needle.empty()) {
            const auto* ptr = reinterpret_cast<const char*>(e.payload.data());
            const std::string_view sv(ptr, e.payload.size());
            if (sv.find(text_needle) == std::string_view::npos) {
                continue;
            }
        }
        out.push_back(e);
    }
    return out;
}

void WsHistory::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    entries_.clear();
}

}
