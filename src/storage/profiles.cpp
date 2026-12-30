#include "storage/profiles.hpp"

#include <fstream>
#include <sstream>

namespace wireglass::storage {

namespace {

std::vector<std::string> split_tabs(std::string_view line) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos <= line.size()) {
        const size_t tab = line.find('\t', pos);
        if (tab == std::string_view::npos) {
            out.emplace_back(line.substr(pos));
            break;
        }
        out.emplace_back(line.substr(pos, tab - pos));
        pos = tab + 1;
    }
    return out;
}

}

UserProfiles default_user_profiles() {
    UserProfiles p;
    p.coloring_rules = {
        {"HTTP", "http", 0x000000, 0xE4FFC7, true},
        {"TLS", "tls", 0x000000, 0xE7E6FF, true},
        {"DNS", "dns", 0x000000, 0xDAEEFF, true},
        {"TCP Errors", "tcp.window == 0", 0xFFFFFF, 0x990000, true}};
    p.filter_profiles = {
        {"HTTP Traffic", "http"},
        {"DNS Queries", "dns"},
        {"TLS Handshakes", "tls.handshake.type == 1"},
        {"Marked Packets", "frame.marked"}};
    return p;
}

bool save_user_profiles(const std::filesystem::path& path, const UserProfiles& profiles, std::string& out_error) {
    out_error.clear();
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        out_error = "unable to write profiles file: " + path.string();
        return false;
    }
    out << "WGPROF\t1\n";
    out << "privacy\t" << profiles.privacy.max_history_entries << "\t"
        << profiles.privacy.max_stored_body_bytes << "\t"
        << (profiles.privacy.redact_sensitive_on_export ? "1" : "0") << "\n";
    for (const auto& cp : profiles.capture_profiles) {
        out << "capture\t" << cp.name << "\t" << cp.interface_name << "\t"
            << cp.snap_length << "\t" << (cp.promiscuous ? "1" : "0") << "\t"
            << cp.bpf_filter << "\t" << cp.max_file_bytes << "\t" << cp.max_duration_seconds << "\n";
    }
    for (const auto& cr : profiles.coloring_rules) {
        out << "color\t" << cr.name << "\t" << cr.filter_expr << "\t"
            << cr.fg_rgb << "\t" << cr.bg_rgb << "\t" << (cr.enabled ? "1" : "0") << "\n";
    }
    for (const auto& [name, expr] : profiles.filter_profiles) {
        out << "filter\t" << name << "\t" << expr << "\n";
    }
    return out.good();
}

bool load_user_profiles(const std::filesystem::path& path, UserProfiles& out_profiles, std::string& out_error) {
    out_error.clear();
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        out_error = "unable to open profiles file: " + path.string();
        return false;
    }
    std::string line;
    if (!std::getline(in, line)) {
        out_error = "empty profiles file";
        return false;
    }
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const auto hdr = split_tabs(line);
    if (hdr.size() != 2 || hdr[0] != "WGPROF" || hdr[1] != "1") {
        out_error = "unsupported profiles header";
        return false;
    }

    UserProfiles loaded;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto parts = split_tabs(line);
        if (parts.empty()) continue;
        try {
            if (parts[0] == "privacy" && parts.size() >= 4) {
                loaded.privacy.max_history_entries = std::stoull(parts[1]);
                loaded.privacy.max_stored_body_bytes = std::stoull(parts[2]);
                loaded.privacy.redact_sensitive_on_export = (parts[3] == "1");
            } else if (parts[0] == "capture" && parts.size() >= 8) {
                loaded.capture_profiles.push_back({
                    parts[1],
                    parts[2],
                    static_cast<uint32_t>(std::stoul(parts[3])),
                    parts[4] == "1",
                    parts[5],
                    std::stoull(parts[6]),
                    static_cast<uint32_t>(std::stoul(parts[7]))});
            } else if (parts[0] == "color" && parts.size() >= 6) {
                loaded.coloring_rules.push_back({
                    parts[1],
                    parts[2],
                    static_cast<uint32_t>(std::stoul(parts[3])),
                    static_cast<uint32_t>(std::stoul(parts[4])),
                    parts[5] == "1"});
            } else if (parts[0] == "filter" && parts.size() >= 3) {
                loaded.filter_profiles.emplace_back(parts[1], parts[2]);
            }
        } catch (const std::exception&) {
            out_error = "corrupt profile entry";
            return false;
        }
    }
    out_profiles = std::move(loaded);
    return true;
}

}
