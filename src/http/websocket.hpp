#pragma once

#include <cstdint>
#include <deque>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace wireglass::http {

struct WsFrame {
    bool fin = true;
    uint8_t opcode = 1;
    bool masked = false;
    uint8_t mask_key[4] = {0, 0, 0, 0};
    std::vector<uint8_t> payload;
};

struct WsMessageRecord {
    uint64_t id = 0;
    uint64_t connection_id = 0;
    bool client_to_server = true;
    uint8_t opcode = 1;
    std::vector<uint8_t> payload;
    int64_t timestamp_ms = 0;
};

bool parse_ws_frame(std::span<const uint8_t> input, WsFrame& out_frame, size_t& out_consumed);
std::vector<uint8_t> encode_ws_frame(const WsFrame& frame);
const char* ws_opcode_label(uint8_t opcode) noexcept;

class WsHistory {
public:
    explicit WsHistory(size_t max_entries = 4000);
    void record(WsMessageRecord msg);
    std::vector<WsMessageRecord> snapshot() const;
    std::vector<WsMessageRecord> filter(uint64_t connection_id, std::string_view text_needle) const;
    void clear();

private:
    size_t max_entries_;
    mutable std::mutex mutex_;
    std::deque<WsMessageRecord> entries_;
    uint64_t next_id_ = 1;
};

}
