#include "storage/project_file.hpp"

#include <fstream>
#include <sstream>

namespace wireglass::storage {

namespace {

constexpr uint32_t kCurrentSchema = 1;

uint64_t fnv1a_64(std::string_view input) noexcept {
    uint64_t hash = 14695981039346656037ull;
    for (char ch : input) {
        hash ^= static_cast<unsigned char>(ch);
        hash *= 1099511628211ull;
    }
    return hash;
}

std::string escape_field(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (char c : value) {
        if (c == '\\') {
            out += "\\\\";
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\t') {
            out += "\\t";
        } else if (c == '\r') {
            out += "\\r";
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string unescape_field(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '\\' && i + 1 < value.size()) {
            const char next = value[++i];
            if (next == 'n') out.push_back('\n');
            else if (next == 't') out.push_back('\t');
            else if (next == 'r') out.push_back('\r');
            else out.push_back(next);
        } else {
            out.push_back(value[i]);
        }
    }
    return out;
}

std::vector<std::string> split_tabs(std::string_view line) {
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= line.size()) {
        const size_t tab = line.find('\t', start);
        if (tab == std::string_view::npos) {
            parts.emplace_back(line.substr(start));
            break;
        }
        parts.emplace_back(line.substr(start, tab - start));
        start = tab + 1;
    }
    return parts;
}

}

ProjectIoResult save_project(const std::filesystem::path& path, const ProjectData& project) {
    std::ostringstream body;
    body << "session\t" << escape_field(project.session_name) << "\n";
    for (const auto& cap : project.capture_files) {
        body << "capture\t" << escape_field(cap) << "\n";
    }
    for (const auto& flt : project.saved_filters) {
        body << "filter\t" << escape_field(flt) << "\n";
    }
    for (const auto& rule : project.scope_rules) {
        body << "scope\t" << (rule.include ? "1" : "0") << "\t"
             << escape_field(rule.host_pattern) << "\t"
             << escape_field(rule.path_prefix) << "\n";
    }
    for (const auto& [pkt_id, ann] : project.annotations) {
        body << "annotation\t" << pkt_id << "\t" << (ann.marked ? "1" : "0") << "\t"
             << escape_field(ann.comment) << "\n";
    }

    const std::string payload = body.str();
    const uint64_t checksum = fnv1a_64(payload);

    std::filesystem::path tmp_path = path;
    tmp_path += ".tmp";

    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return {false, "unable to write temporary project file: " + tmp_path.string()};
        }
        out << "WGP\t" << kCurrentSchema << "\t" << checksum << "\n";
        out << payload;
        out.flush();
        if (!out.good()) {
            return {false, "write failed while saving project"};
        }
    }

    std::error_code ec;
    std::filesystem::rename(tmp_path, path, ec);
    if (ec) {
        std::filesystem::remove(path, ec);
        ec.clear();
        std::filesystem::rename(tmp_path, path, ec);
        if (ec) {
            std::filesystem::remove(tmp_path);
            return {false, "atomic replace failed: " + ec.message()};
        }
    }

    return {true, {}};
}

ProjectIoResult load_project(const std::filesystem::path& path, ProjectData& out_project) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {false, "unable to open project file: " + path.string()};
    }

    std::string header_line;
    if (!std::getline(in, header_line)) {
        return {false, "empty project file"};
    }
    if (!header_line.empty() && header_line.back() == '\r') {
        header_line.pop_back();
    }

    const auto hdr = split_tabs(header_line);
    if (hdr.size() != 3 || hdr[0] != "WGP") {
        return {false, "invalid wireglass project header"};
    }

    uint32_t version = 0;
    uint64_t expected_checksum = 0;
    try {
        version = static_cast<uint32_t>(std::stoul(hdr[1]));
        expected_checksum = std::stoull(hdr[2]);
    } catch (const std::exception&) {
        return {false, "corrupt wireglass project header numbers"};
    }

    if (version == 0 || version > kCurrentSchema) {
        return {false, "unsupported wireglass project schema version"};
    }

    std::ostringstream rest;
    rest << in.rdbuf();
    const std::string payload = rest.str();
    if (fnv1a_64(payload) != expected_checksum) {
        return {false, "project integrity check failed (checksum mismatch)"};
    }

    ProjectData loaded;
    loaded.schema_version = version;

    std::istringstream lines(payload);
    std::string line;
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            continue;
        }
        const auto parts = split_tabs(line);
        if (parts.empty()) {
            continue;
        }
        if (parts[0] == "session" && parts.size() >= 2) {
            loaded.session_name = unescape_field(parts[1]);
        } else if (parts[0] == "capture" && parts.size() >= 2) {
            loaded.capture_files.push_back(unescape_field(parts[1]));
        } else if (parts[0] == "filter" && parts.size() >= 2) {
            loaded.saved_filters.push_back(unescape_field(parts[1]));
        } else if (parts[0] == "scope" && parts.size() >= 4) {
            loaded.scope_rules.push_back({parts[1] == "1", unescape_field(parts[2]), unescape_field(parts[3])});
        } else if (parts[0] == "annotation" && parts.size() >= 4) {
            try {
                const uint64_t pkt_id = std::stoull(parts[1]);
                loaded.annotations[pkt_id] = {parts[2] == "1", unescape_field(parts[3])};
            } catch (const std::exception&) {
                return {false, "corrupt annotation record in project file"};
            }
        }
    }

    out_project = std::move(loaded);
    return {true, {}};
}

}
