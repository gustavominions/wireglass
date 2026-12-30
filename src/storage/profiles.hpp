#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace wireglass::storage {

struct ColoringRule {
    std::string name;
    std::string filter_expr;
    uint32_t fg_rgb = 0x000000;
    uint32_t bg_rgb = 0xFFFFFF;
    bool enabled = true;
};

struct CaptureProfile {
    std::string name;
    std::string interface_name;
    uint32_t snap_length = 65535;
    bool promiscuous = false;
    std::string bpf_filter;
    uint64_t max_file_bytes = 100ull * 1024ull * 1024ull;
    uint32_t max_duration_seconds = 0;
};

struct PrivacySettings {
    size_t max_history_entries = 2000;
    size_t max_stored_body_bytes = 4u * 1024u * 1024u;
    bool redact_sensitive_on_export = true;
};

struct UserProfiles {
    std::vector<CaptureProfile> capture_profiles;
    std::vector<ColoringRule> coloring_rules;
    std::vector<std::pair<std::string, std::string>> filter_profiles;
    PrivacySettings privacy;
};

UserProfiles default_user_profiles();
bool save_user_profiles(const std::filesystem::path& path, const UserProfiles& profiles, std::string& out_error);
bool load_user_profiles(const std::filesystem::path& path, UserProfiles& out_profiles, std::string& out_error);

}
