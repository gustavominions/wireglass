#include "extension/extension_api.hpp"

#include <algorithm>

namespace wireglass::extension {

bool ExtensionHost::register_extension(RegisteredExtension ext, std::string& out_error) {
    out_error.clear();
    if (ext.metadata.abi_version != kExtensionAbiVersion) {
        out_error = "incompatible extension ABI version";
        return false;
    }
    if (ext.metadata.id.empty()) {
        out_error = "extension id must not be empty";
        return false;
    }
    for (const auto& existing : extensions_) {
        if (existing.metadata.id == ext.metadata.id) {
            out_error = "extension id already registered: " + ext.metadata.id;
            return false;
        }
    }
    // extensions always start disabled until explicitly enabled by the operator
    ext.enabled = false;
    extensions_.push_back(std::move(ext));
    return true;
}

bool ExtensionHost::set_enabled(std::string_view id, bool enabled) {
    for (auto& ext : extensions_) {
        if (ext.metadata.id == id) {
            ext.enabled = enabled;
            return true;
        }
    }
    return false;
}

bool ExtensionHost::unregister_extension(std::string_view id) {
    const auto before = extensions_.size();
    extensions_.erase(
        std::remove_if(extensions_.begin(), extensions_.end(), [&](const auto& e) { return e.metadata.id == id; }),
        extensions_.end());
    return extensions_.size() != before;
}

std::vector<ExtensionMetadata> ExtensionHost::list() const {
    std::vector<ExtensionMetadata> out;
    out.reserve(extensions_.size());
    for (const auto& e : extensions_) {
        out.push_back(e.metadata);
    }
    return out;
}

void ExtensionHost::apply_dissectors(packet::Packet& packet, uint16_t port, size_t offset, size_t length) const {
    for (const auto& ext : extensions_) {
        if (!ext.enabled || !ext.dissector) continue;
        if (ext.match_port == 0 || ext.match_port == port) {
            ext.dissector(packet, offset, length);
        }
    }
}

bool ExtensionHost::run_decoder(
    std::string_view decoder_name,
    std::span<const uint8_t> input,
    std::vector<uint8_t>& output,
    std::string& out_error) const {
    out_error.clear();
    for (const auto& ext : extensions_) {
        if (ext.enabled && ext.decoder && ext.decoder_name == decoder_name) {
            return ext.decoder(input, output, out_error);
        }
    }
    out_error = "no enabled decoder extension named: " + std::string(decoder_name);
    return false;
}

}
