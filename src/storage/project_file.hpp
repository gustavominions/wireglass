#pragma once

#include "packet/packet.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace wireglass::storage {

struct ScopeRuleEntry {
    bool include = true;
    std::string host_pattern;
    std::string path_prefix;
};

struct ProjectData {
    uint32_t schema_version = 1;
    std::string session_name;
    std::vector<std::string> capture_files;
    std::vector<std::string> saved_filters;
    std::vector<ScopeRuleEntry> scope_rules;
    std::map<uint64_t, packet::PacketAnnotation> annotations;
};

struct ProjectIoResult {
    bool ok = false;
    std::string error;
};

ProjectIoResult save_project(const std::filesystem::path& path, const ProjectData& project);
ProjectIoResult load_project(const std::filesystem::path& path, ProjectData& out_project);

}
