#pragma once

#include "http/http_message.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace wireglass::http {

constexpr std::string_view kHttp2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

struct H2Frame {
    uint8_t type = 0;
    uint8_t flags = 0;
    uint32_t stream_id = 0;
    std::vector<uint8_t> payload;
};

bool parse_h2_frame(std::span<const uint8_t> input, H2Frame& out_frame, size_t& out_consumed);
std::vector<uint8_t> encode_h2_frame(const H2Frame& frame);

std::vector<uint8_t> hpack_encode_headers(const std::vector<HttpHeader>& headers);
bool hpack_decode_headers(std::span<const uint8_t> block, std::vector<HttpHeader>& out_headers, std::string& out_error);

}
