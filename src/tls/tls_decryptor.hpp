#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace wireglass::tls {

enum class Tls13CipherSuite : uint16_t {
    aes_128_gcm_sha256 = 0x1301,
    aes_256_gcm_sha384 = 0x1302,
    chacha20_poly1305_sha256 = 0x1303
};

struct Tls13TrafficKeys {
    std::vector<uint8_t> key;
    std::vector<uint8_t> iv;
};

bool derive_tls13_traffic_keys(
    Tls13CipherSuite suite,
    std::span<const uint8_t> traffic_secret,
    Tls13TrafficKeys& out_keys,
    std::string& out_error);

bool encrypt_tls13_record(
    Tls13CipherSuite suite,
    const Tls13TrafficKeys& keys,
    uint64_t seq_num,
    uint8_t inner_content_type,
    std::span<const uint8_t> plaintext,
    std::vector<uint8_t>& out_record,
    std::string& out_error);

bool decrypt_tls13_record(
    Tls13CipherSuite suite,
    const Tls13TrafficKeys& keys,
    uint64_t seq_num,
    std::span<const uint8_t> record,
    std::vector<uint8_t>& out_plaintext,
    uint8_t& out_inner_content_type,
    std::string& out_error);

}
