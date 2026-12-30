#pragma once

#include "packet/packet.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace wireglass::tls {

struct HostCertificate {
    std::string hostname;
    std::string cert_pem;
    std::string key_pem;
};

class LocalCa {
public:
    LocalCa();
    ~LocalCa();

    LocalCa(const LocalCa&) = delete;
    LocalCa& operator=(const LocalCa&) = delete;

    static bool openssl_available() noexcept;
    static std::string trust_warning_text();

    bool generate(const std::string& common_name, std::string& out_error);
    bool load_from_files(
        const std::filesystem::path& cert_path,
        const std::filesystem::path& key_path,
        std::string& out_error);
    bool save_to_files(
        const std::filesystem::path& cert_path,
        const std::filesystem::path& key_path,
        std::string& out_error) const;

    bool ready() const noexcept;
    std::string ca_cert_pem() const;
    bool issue_host_cert(const std::string& hostname, HostCertificate& out_cert, std::string& out_error);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct KeyLogEntry {
    std::string label;
    std::string client_random_hex;
    std::string secret_hex;
};

struct KeyLogCaptureReport {
    size_t tls_handshakes_seen = 0;
    size_t sessions_with_keys = 0;
    size_t sessions_without_keys = 0;
};

class TlsKeyLog {
public:
    bool load_from_file(const std::filesystem::path& path, std::string& out_error);
    size_t parse(std::string_view content);
    size_t entry_count() const noexcept;
    std::vector<KeyLogEntry> lookup(std::string_view client_random_hex) const;
    KeyLogCaptureReport inspect_capture(const std::vector<packet::Packet>& packets) const;

private:
    std::vector<KeyLogEntry> entries_;
};

}
