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

struct CaptureInterfaceStats {
    uint32_t interface_id = 0;
    uint64_t received = 0;
    uint64_t dropped = 0;
};

struct NameResolutionRecord {
    std::string address;
    std::string hostname;
};

struct DecryptionSecretsBlock {
    uint32_t secrets_type = 0;
    std::vector<uint8_t> data;
};

struct CaptureReadSummary {
    CaptureFileFormat format = CaptureFileFormat::unknown;
    std::vector<CaptureInterfaceMetadata> interfaces;
    std::vector<CaptureInterfaceStats> interface_stats;
    std::vector<NameResolutionRecord> name_records;
    std::vector<DecryptionSecretsBlock> secret_blocks;
    std::vector<std::pair<uint64_t, std::string>> packet_comments;
    size_t packets_read = 0;
    bool truncated = false;
    std::string error;
};

struct IndexedPacketEntry {
    uint64_t id = 0;
    uint64_t file_offset = 0;
    uint32_t captured_length = 0;
    uint32_t original_length = 0;
    uint32_t interface_id = 0;
    packet::LinkType link_type = packet::LinkType::ethernet;
    packet::Timestamp timestamp;
};

class IndexedCaptureFile {
public:
    bool open(const std::filesystem::path& path, std::string& out_error);
    size_t packet_count() const noexcept;
    bool read_packet(size_t index, packet::Packet& out_packet, std::string& out_error) const;
    std::vector<size_t> search_bytes(std::span<const uint8_t> needle, size_t max_hits = 1000) const;
    std::vector<size_t> search_text(std::string_view needle, size_t max_hits = 1000) const;
    const CaptureReadSummary& summary() const noexcept;

private:
    std::filesystem::path path_;
    CaptureReadSummary summary_;
    std::vector<IndexedPacketEntry> index_;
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
