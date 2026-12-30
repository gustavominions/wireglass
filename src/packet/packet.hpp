#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace wireglass::packet {

enum class LinkType : uint32_t {
    loopback = 0,
    ethernet = 1,
    raw_ip = 101,
    linux_sll = 113,
    unknown = 0xFFFFFFFFu
};

struct Timestamp {
    int64_t seconds = 0;
    uint32_t nanoseconds = 0;

    double as_seconds() const noexcept;
    double diff_seconds(const Timestamp& earlier) const noexcept;
};

struct ByteRange {
    size_t offset = 0;
    size_t length = 0;
};

using FieldValue = std::variant<
    std::monostate,
    uint64_t,
    int64_t,
    bool,
    std::string,
    std::vector<uint8_t>>;

struct DecodedField {
    std::string name;
    std::string display_name;
    std::string display_value;
    FieldValue value;
    ByteRange range;
};

enum class DecodeStatus {
    ok,
    truncated,
    malformed,
    unknown
};

struct DecodedLayer {
    std::string protocol;
    std::string display_name;
    std::string summary;
    ByteRange range;
    DecodeStatus status = DecodeStatus::ok;
    std::string diagnostic;
    std::vector<DecodedField> fields;
};

struct PacketAnnotation {
    bool marked = false;
    std::string comment;
};

struct Packet {
    uint64_t id = 0;
    Timestamp timestamp;
    uint32_t interface_id = 0;
    LinkType link_type = LinkType::ethernet;
    uint32_t captured_length = 0;
    uint32_t original_length = 0;
    std::shared_ptr<const std::vector<uint8_t>> raw_bytes;
    bool truncated = false;
    std::vector<DecodedLayer> layers;
    std::string source_endpoint;
    std::string destination_endpoint;
    std::string top_protocol;
    std::string info;
    uint64_t flow_id = 0;

    std::span<const uint8_t> bytes() const noexcept;
    bool has_protocol(std::string_view protocol) const noexcept;
    const DecodedField* find_field(std::string_view field_name) const noexcept;
    const DecodedLayer* find_layer(std::string_view protocol) const noexcept;
};

std::string format_mac(std::span<const uint8_t> mac);
std::string format_ipv4(uint32_t addr_host_order);
std::string format_ipv6(std::span<const uint8_t> bytes16);
std::string format_hex_dump(std::span<const uint8_t> bytes);

}
