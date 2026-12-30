#pragma once

#include "packet/packet.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace wireglass::capture {

enum class CaptureFileFormat {
    unknown,
    pcap,
    pcapng
};

struct CaptureInterfaceMetadata {
    uint32_t id = 0;
    packet::LinkType link_type = packet::LinkType::ethernet;
    uint32_t snap_length = 65535;
    uint8_t ts_resolution = 6;
    std::string name;
};

struct CaptureReadSummary {
    CaptureFileFormat format = CaptureFileFormat::unknown;
    std::vector<CaptureInterfaceMetadata> interfaces;
    size_t packets_read = 0;
    bool truncated = false;
    std::string error;
};

struct CaptureWriteResult {
    bool ok = false;
    size_t packets_written = 0;
    std::vector<std::string> warnings;
    std::string error;
};

CaptureFileFormat detect_capture_format(const std::filesystem::path& path);

CaptureReadSummary read_capture_file(
    const std::filesystem::path& path,
    const std::function<bool(packet::Packet&&)>& on_packet,
    size_t max_packets = 0);

CaptureWriteResult write_pcap_file(
    const std::filesystem::path& path,
    const std::vector<packet::Packet>& packets);

CaptureWriteResult write_pcapng_file(
    const std::filesystem::path& path,
    const std::vector<packet::Packet>& packets,
    const std::vector<CaptureInterfaceMetadata>& interfaces = {});

}
