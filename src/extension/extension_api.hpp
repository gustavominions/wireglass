#pragma once

#include "packet/packet.hpp"

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace wireglass::extension {

constexpr uint32_t kExtensionAbiVersion = 1;

struct ExtensionMetadata {
    uint32_t abi_version = kExtensionAbiVersion;
    std::string id;
    std::string name;
    std::string version;
};

using DissectorCallback = std::function<void(packet::Packet&, size_t offset, size_t length)>;
using DecoderCallback = std::function<bool(std::span<const uint8_t> input, std::vector<uint8_t>& output, std::string& error)>;

struct RegisteredExtension {
    ExtensionMetadata metadata;
    bool enabled = false;
    uint16_t match_port = 0;
    DissectorCallback dissector;
    std::string decoder_name;
    DecoderCallback decoder;
};

class ExtensionHost {
public:
    bool register_extension(RegisteredExtension ext, std::string& out_error);
    bool set_enabled(std::string_view id, bool enabled);
    bool unregister_extension(std::string_view id);
    std::vector<ExtensionMetadata> list() const;

    void apply_dissectors(packet::Packet& packet, uint16_t port, size_t offset, size_t length) const;
    bool run_decoder(
        std::string_view decoder_name,
        std::span<const uint8_t> input,
        std::vector<uint8_t>& output,
        std::string& out_error) const;

private:
    std::vector<RegisteredExtension> extensions_;
};

}
