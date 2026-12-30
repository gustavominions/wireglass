#include "storage/project_file.hpp"

#include <fstream>
#include <sstream>

#ifdef WIREGLASS_HAS_SQLITE3
#include <sqlite3.h>
#endif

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
#ifdef WIREGLASS_HAS_SQLITE3
    std::filesystem::path tmp_db = path;
    tmp_db += ".tmp";
    std::error_code rm_ec;
    std::filesystem::remove(tmp_db, rm_ec);

    sqlite3* db = nullptr;
    if (sqlite3_open(tmp_db.string().c_str(), &db) != SQLITE_OK) {
        std::string msg = db ? sqlite3_errmsg(db) : "sqlite3_open failed";
        if (db) sqlite3_close(db);
        return {false, msg};
    }

    const char* ddl =
        "BEGIN IMMEDIATE;"
        "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);"
        "CREATE TABLE captures(path TEXT);"
        "CREATE TABLE filters(expr TEXT);"
        "CREATE TABLE scope_rules(include INTEGER, host TEXT, path_prefix TEXT);"
        "CREATE TABLE annotations(packet_id INTEGER PRIMARY KEY, marked INTEGER, comment TEXT);";
    char* errmsg = nullptr;
    if (sqlite3_exec(db, ddl, nullptr, nullptr, &errmsg) != SQLITE_OK) {
        std::string err = errmsg ? errmsg : "schema creation failed";
        sqlite3_free(errmsg);
        sqlite3_close(db);
        return {false, err};
    }

    auto bind_exec = [&](const char* sql, auto&& binder) -> bool {
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
        binder(stmt);
        const int rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        return rc == SQLITE_DONE;
    };

    bind_exec("INSERT INTO meta VALUES('schema_version', ?);", [&](sqlite3_stmt* s) {
        const std::string v = std::to_string(kCurrentSchema);
        sqlite3_bind_text(s, 1, v.c_str(), -1, SQLITE_TRANSIENT);
    });
    bind_exec("INSERT INTO meta VALUES('session_name', ?);", [&](sqlite3_stmt* s) {
        sqlite3_bind_text(s, 1, project.session_name.c_str(), -1, SQLITE_TRANSIENT);
    });
    for (const auto& c : project.capture_files) {
        bind_exec("INSERT INTO captures VALUES(?);", [&](sqlite3_stmt* s) {
            sqlite3_bind_text(s, 1, c.c_str(), -1, SQLITE_TRANSIENT);
        });
    }
    for (const auto& f : project.saved_filters) {
        bind_exec("INSERT INTO filters VALUES(?);", [&](sqlite3_stmt* s) {
            sqlite3_bind_text(s, 1, f.c_str(), -1, SQLITE_TRANSIENT);
        });
    }
    for (const auto& r : project.scope_rules) {
        bind_exec("INSERT INTO scope_rules VALUES(?, ?, ?);", [&](sqlite3_stmt* s) {
            sqlite3_bind_int(s, 1, r.include ? 1 : 0);
            sqlite3_bind_text(s, 2, r.host_pattern.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(s, 3, r.path_prefix.c_str(), -1, SQLITE_TRANSIENT);
        });
    }
    for (const auto& [pid, ann] : project.annotations) {
        bind_exec("INSERT INTO annotations VALUES(?, ?, ?);", [&](sqlite3_stmt* s) {
            sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(pid));
            sqlite3_bind_int(s, 2, ann.marked ? 1 : 0);
            sqlite3_bind_text(s, 3, ann.comment.c_str(), -1, SQLITE_TRANSIENT);
        });
    }

    if (sqlite3_exec(db, "COMMIT;", nullptr, nullptr, &errmsg) != SQLITE_OK) {
        std::string err = errmsg ? errmsg : "sqlite commit failed";
        sqlite3_free(errmsg);
        sqlite3_close(db);
        return {false, err};
    }
    sqlite3_close(db);

    std::error_code ec;
    std::filesystem::rename(tmp_db, path, ec);
    if (ec) {
        std::filesystem::remove(path, ec);
        ec.clear();
        std::filesystem::rename(tmp_db, path, ec);
        if (ec) {
            std::filesystem::remove(tmp_db, rm_ec);
            return {false, "atomic replace failed: " + ec.message()};
        }
    }
    return {true, {}};
#else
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
#endif
}

ProjectIoResult load_project(const std::filesystem::path& path, ProjectData& out_project) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {false, "unable to open project file: " + path.string()};
    }

    char magic[16] = {};
    in.read(magic, sizeof(magic));
    const bool is_sqlite = in.gcount() == 16 && std::string_view(magic, 16) == std::string_view("SQLite format 3\0", 16);
    in.close();

    if (is_sqlite) {
#ifdef WIREGLASS_HAS_SQLITE3
        sqlite3* db = nullptr;
        if (sqlite3_open_v2(path.string().c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
            std::string msg = db ? sqlite3_errmsg(db) : "sqlite3_open_v2 failed";
            if (db) sqlite3_close(db);
            return {false, msg};
        }
        sqlite3_stmt* chk = nullptr;
        bool intact = false;
        if (sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &chk, nullptr) == SQLITE_OK) {
            if (sqlite3_step(chk) == SQLITE_ROW) {
                const auto* txt = reinterpret_cast<const char*>(sqlite3_column_text(chk, 0));
                intact = txt && std::string_view(txt) == "ok";
            }
            sqlite3_finalize(chk);
        }
        if (!intact) {
            sqlite3_close(db);
            return {false, "sqlite project integrity check failed"};
        }

        ProjectData loaded;
        auto query = [&](const char* sql, auto&& on_row) {
            sqlite3_stmt* stmt = nullptr;
            if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
                while (sqlite3_step(stmt) == SQLITE_ROW) {
                    on_row(stmt);
                }
                sqlite3_finalize(stmt);
            }
        };
        query("SELECT key, value FROM meta;", [&](sqlite3_stmt* s) {
            const auto* k = reinterpret_cast<const char*>(sqlite3_column_text(s, 0));
            const auto* v = reinterpret_cast<const char*>(sqlite3_column_text(s, 1));
            if (k && v) {
                if (std::string_view(k) == "session_name") loaded.session_name = v;
                else if (std::string_view(k) == "schema_version") loaded.schema_version = static_cast<uint32_t>(std::stoul(v));
            }
        });
        query("SELECT path FROM captures;", [&](sqlite3_stmt* s) {
            if (const auto* v = reinterpret_cast<const char*>(sqlite3_column_text(s, 0))) loaded.capture_files.emplace_back(v);
        });
        query("SELECT expr FROM filters;", [&](sqlite3_stmt* s) {
            if (const auto* v = reinterpret_cast<const char*>(sqlite3_column_text(s, 0))) loaded.saved_filters.emplace_back(v);
        });
        query("SELECT include, host, path_prefix FROM scope_rules;", [&](sqlite3_stmt* s) {
            const bool inc = sqlite3_column_int(s, 0) != 0;
            const auto* h = reinterpret_cast<const char*>(sqlite3_column_text(s, 1));
            const auto* p = reinterpret_cast<const char*>(sqlite3_column_text(s, 2));
            loaded.scope_rules.push_back({inc, h ? h : "", p ? p : ""});
        });
        query("SELECT packet_id, marked, comment FROM annotations;", [&](sqlite3_stmt* s) {
            const uint64_t pid = static_cast<uint64_t>(sqlite3_column_int64(s, 0));
            const bool mk = sqlite3_column_int(s, 1) != 0;
            const auto* c = reinterpret_cast<const char*>(sqlite3_column_text(s, 2));
            loaded.annotations[pid] = {mk, c ? c : ""};
        });

        sqlite3_close(db);
        out_project = std::move(loaded);
        return {true, {}};
#else
        return {false, "sqlite3 project file requires a build linked with SQLite3"};
#endif
    }

    in.open(path, std::ios::binary);
    if (!in) {
        return {false, "unable to reopen project file: " + path.string()};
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
