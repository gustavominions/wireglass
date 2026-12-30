#include "mcp/mcp_server.hpp"

#include "analysis/statistics.hpp"
#include "capture/live_capture.hpp"
#include "capture/pcap_file.hpp"
#include "filter/display_filter.hpp"
#include "flow/stream_reassembly.hpp"
#include "tools/active_scanner.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <iostream>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace wireglass::mcp {

namespace {

#ifdef _WIN32
using Sock = SOCKET;
constexpr Sock kBadSock = INVALID_SOCKET;
void close_sock(Sock s) { if (s != INVALID_SOCKET) { shutdown(s, SD_BOTH); closesocket(s); } }
#else
using Sock = int;
constexpr Sock kBadSock = -1;
void close_sock(Sock s) { if (s >= 0) { shutdown(s, SHUT_RDWR); close(s); } }
#endif

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (char c : input) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
                out += buf;
            } else {
                out.push_back(c);
            }
            break;
        }
    }
    return out;
}

void skip_ws(std::string_view s, size_t& pos) {
    while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) ++pos;
}

bool parse_json_string(std::string_view s, size_t& pos, std::string& out) {
    skip_ws(s, pos);
    if (pos >= s.size() || s[pos] != '"') return false;
    ++pos;
    out.clear();
    while (pos < s.size()) {
        const char c = s[pos++];
        if (c == '"') return true;
        if (c == '\\' && pos < s.size()) {
            const char e = s[pos++];
            if (e == 'n') out.push_back('\n');
            else if (e == 'r') out.push_back('\r');
            else if (e == 't') out.push_back('\t');
            else out.push_back(e);
        } else {
            out.push_back(c);
        }
    }
    return false;
}

bool extract_raw_value(std::string_view s, size_t& pos, std::string& out_raw, bool& is_string) {
    skip_ws(s, pos);
    if (pos >= s.size()) return false;
    is_string = false;
    if (s[pos] == '"') {
        is_string = true;
        return parse_json_string(s, pos, out_raw);
    }
    if (s[pos] == '{' || s[pos] == '[') {
        const char open = s[pos];
        const char close = open == '{' ? '}' : ']';
        const size_t start = pos;
        int depth = 0;
        bool in_str = false;
        while (pos < s.size()) {
            const char c = s[pos++];
            if (in_str) {
                if (c == '\\' && pos < s.size()) ++pos;
                else if (c == '"') in_str = false;
                continue;
            }
            if (c == '"') in_str = true;
            else if (c == open) ++depth;
            else if (c == close && --depth == 0) {
                out_raw.assign(s.substr(start, pos - start));
                return true;
            }
        }
        return false;
    }
    const size_t start = pos;
    while (pos < s.size() && s[pos] != ',' && s[pos] != '}' && s[pos] != ']' &&
           !std::isspace(static_cast<unsigned char>(s[pos]))) {
        ++pos;
    }
    if (pos == start) return false;
    out_raw.assign(s.substr(start, pos - start));
    return true;
}

bool parse_json_object(std::string_view s, std::map<std::string, std::string>& out_fields, std::map<std::string, bool>* out_is_str = nullptr) {
    out_fields.clear();
    size_t pos = 0;
    skip_ws(s, pos);
    if (pos >= s.size() || s[pos] != '{') return false;
    ++pos;
    skip_ws(s, pos);
    if (pos < s.size() && s[pos] == '}') return true;

    while (pos < s.size()) {
        std::string key;
        if (!parse_json_string(s, pos, key)) return false;
        skip_ws(s, pos);
        if (pos >= s.size() || s[pos] != ':') return false;
        ++pos;
        std::string val;
        bool is_str = false;
        if (!extract_raw_value(s, pos, val, is_str)) return false;
        out_fields[key] = std::move(val);
        if (out_is_str) (*out_is_str)[key] = is_str;
        skip_ws(s, pos);
        if (pos < s.size() && s[pos] == ',') {
            ++pos;
            continue;
        }
        if (pos < s.size() && s[pos] == '}') return true;
        return false;
    }
    return false;
}

std::string json_rpc_result(const std::string& id_raw, bool id_is_str, const std::string& result_json) {
    const std::string id_part = id_raw.empty() ? "null" : (id_is_str ? ("\"" + json_escape(id_raw) + "\"") : id_raw);
    return "{\"jsonrpc\":\"2.0\",\"id\":" + id_part + ",\"result\":" + result_json + "}";
}

std::string json_rpc_error(const std::string& id_raw, bool id_is_str, int code, const std::string& message) {
    const std::string id_part = id_raw.empty() ? "null" : (id_is_str ? ("\"" + json_escape(id_raw) + "\"") : id_raw);
    return "{\"jsonrpc\":\"2.0\",\"id\":" + id_part + ",\"error\":{\"code\":" + std::to_string(code) +
           ",\"message\":\"" + json_escape(message) + "\"}}";
}

std::string wrap_tool_text(const std::string& text, bool is_error = false) {
    return "{\"content\":[{\"type\":\"text\",\"text\":\"" + json_escape(text) + "\"}],\"isError\":" +
           (is_error ? "true" : "false") + "}";
}

std::string arg_or(const std::map<std::string, std::string>& args, const std::string& k, const std::string& def = {}) {
    if (const auto it = args.find(k); it != args.end()) return it->second;
    return def;
}

}

McpServer::McpServer() {
    automations_.add_default_rules();
}

McpServer::~McpServer() {
    stop_http();
    proxy_.stop();
}

automation::AutomationEngine& McpServer::automations() noexcept {
    return automations_;
}

std::string McpServer::client_config_snippet(const std::string& binary_path) {
    return "{\n"
           "  \"mcpServers\": {\n"
           "    \"wireglass\": {\n"
           "      \"command\": \"" + json_escape(binary_path) + "\"\n"
           "    }\n"
           "  }\n"
           "}";
}

std::string McpServer::handle_json_rpc(std::string_view request_json) {
    std::map<std::string, std::string> root;
    std::map<std::string, bool> is_str;
    if (!parse_json_object(request_json, root, &is_str)) {
        return json_rpc_error("", false, -32700, "parse error: invalid json object");
    }

    const std::string id_raw = arg_or(root, "id");
    const bool id_is_str = is_str["id"];
    const std::string method = arg_or(root, "method");
    if (method.empty()) {
        return json_rpc_error(id_raw, id_is_str, -32600, "invalid request: missing method");
    }

    if (method == "notifications/initialized") {
        return {};
    }
    if (method == "ping") {
        return json_rpc_result(id_raw, id_is_str, "{}");
    }
    if (method == "initialize") {
        const std::string res =
            "{\"protocolVersion\":\"2024-11-05\","
            "\"capabilities\":{\"tools\":{},\"resources\":{},\"prompts\":{}},"
            "\"serverInfo\":{\"name\":\"wireglass\",\"version\":\"0.1.0\"}}";
        return json_rpc_result(id_raw, id_is_str, res);
    }

    if (method == "tools/list") {
        const std::string tools_json =
            "{\"tools\":["
            "{\"name\":\"list_interfaces\",\"description\":\"List local network interfaces\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
            "{\"name\":\"open_capture\",\"description\":\"Open and dissect a PCAP or PCAPNG file\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},"
            "{\"name\":\"query_packets\",\"description\":\"Filter loaded packets using Wireglass display filter syntax\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"filter\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}}}},"
            "{\"name\":\"inspect_packet\",\"description\":\"Inspect protocol layers and hex dump of a packet by ID\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"}},\"required\":[\"id\"]}},"
            "{\"name\":\"capture_statistics\",\"description\":\"Compute protocol hierarchy, endpoints, conversations and diagnostics\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"format\":{\"type\":\"string\"}}}},"
            "{\"name\":\"follow_tcp_stream\",\"description\":\"Reconstruct TCP streams from loaded capture\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"stream_id\":{\"type\":\"integer\"}}}},"
            "{\"name\":\"start_proxy\",\"description\":\"Start explicit HTTP/1.1 proxy listener\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"bind\":{\"type\":\"string\"},\"port\":{\"type\":\"integer\"}}}},"
            "{\"name\":\"stop_proxy\",\"description\":\"Stop HTTP proxy listener\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
            "{\"name\":\"proxy_history\",\"description\":\"List observed HTTP proxy exchanges\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"redact\":{\"type\":\"boolean\"}}}},"
            "{\"name\":\"send_repeater\",\"description\":\"Send an HTTP/1.1 or HTTPS request\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"method\":{\"type\":\"string\"},\"host\":{\"type\":\"string\"},\"port\":{\"type\":\"integer\"},\"path\":{\"type\":\"string\"},\"scheme\":{\"type\":\"string\"}},\"required\":[\"host\"]}},"
            "{\"name\":\"decoder_transform\",\"description\":\"Encode, decode, compress or inspect data (url, base64, hex, html, json, jwt, gzip)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"op\":{\"type\":\"string\"},\"input\":{\"type\":\"string\"}},\"required\":[\"op\",\"input\"]}},"
            "{\"name\":\"compare_diff\",\"description\":\"Compare two text inputs using LCS line diff\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"left\":{\"type\":\"string\"},\"right\":{\"type\":\"string\"}},\"required\":[\"left\",\"right\"]}},"
            "{\"name\":\"configure_scope\",\"description\":\"Add include/exclude scope rules or clear scope\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"action\":{\"type\":\"string\"},\"host\":{\"type\":\"string\"},\"path\":{\"type\":\"string\"}},\"required\":[\"action\"]}},"
            "{\"name\":\"get_sitemap\",\"description\":\"Return observed proxy sitemap entries with scope status\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
            "{\"name\":\"run_passive_scan\",\"description\":\"Run passive security checks on proxy history\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
            "{\"name\":\"run_active_scan\",\"description\":\"Run non-destructive scoped active checks (requires operator_confirmed=true and in-scope target)\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"host\":{\"type\":\"string\"},\"port\":{\"type\":\"integer\"},\"path\":{\"type\":\"string\"},\"operator_confirmed\":{\"type\":\"boolean\"}},\"required\":[\"host\",\"operator_confirmed\"]}},"
            "{\"name\":\"list_automations\",\"description\":\"List configured automation rules and recent logs\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
            "{\"name\":\"run_automation\",\"description\":\"Execute a configured automation rule by ID\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"rule_id\":{\"type\":\"string\"}},\"required\":[\"rule_id\"]}}"
            "]}";
        return json_rpc_result(id_raw, id_is_str, tools_json);
    }

    if (method == "tools/call") {
        std::map<std::string, std::string> params;
        if (!parse_json_object(arg_or(root, "params"), params)) {
            return json_rpc_error(id_raw, id_is_str, -32602, "invalid params");
        }
        const std::string name = arg_or(params, "name");
        std::map<std::string, std::string> args;
        if (const auto it = params.find("arguments"); it != params.end()) {
            parse_json_object(it->second, args);
        }
        return json_rpc_result(id_raw, id_is_str, handle_tool_call(name, args));
    }

    if (method == "resources/list") {
        const std::string res =
            "{\"resources\":["
            "{\"uri\":\"wireglass://capture/summary\",\"name\":\"Capture Summary\",\"mimeType\":\"application/json\"},"
            "{\"uri\":\"wireglass://proxy/history\",\"name\":\"Proxy History\",\"mimeType\":\"application/json\"},"
            "{\"uri\":\"wireglass://scanner/findings\",\"name\":\"Scanner Findings\",\"mimeType\":\"application/json\"},"
            "{\"uri\":\"wireglass://automations/rules\",\"name\":\"Automation Rules\",\"mimeType\":\"application/json\"}"
            "]}";
        return json_rpc_result(id_raw, id_is_str, res);
    }

    if (method == "resources/read") {
        std::map<std::string, std::string> params;
        if (!parse_json_object(arg_or(root, "params"), params)) {
            return json_rpc_error(id_raw, id_is_str, -32602, "invalid params");
        }
        const std::string uri = arg_or(params, "uri");
        bool found = false;
        const std::string body = handle_resource_read(uri, found);
        if (!found) {
            return json_rpc_error(id_raw, id_is_str, -32002, "resource not found: " + uri);
        }
        return json_rpc_result(
            id_raw,
            id_is_str,
            "{\"contents\":[{\"uri\":\"" + json_escape(uri) + "\",\"mimeType\":\"application/json\",\"text\":\"" +
                json_escape(body) + "\"}]}");
    }

    if (method == "prompts/list") {
        const std::string res =
            "{\"prompts\":["
            "{\"name\":\"analyze_capture\",\"description\":\"Investigate loaded PCAP/PCAPNG capture anomalies, flows and top talkers\"},"
            "{\"name\":\"triage_proxy_findings\",\"description\":\"Review passive and active security findings with evidence and scope\"}"
            "]}";
        return json_rpc_result(id_raw, id_is_str, res);
    }

    if (method == "prompts/get") {
        std::map<std::string, std::string> params;
        parse_json_object(arg_or(root, "params"), params);
        const std::string name = arg_or(params, "name");
        const std::string prompt_text =
            name == "triage_proxy_findings"
                ? "Call run_passive_scan and proxy_history (with redact=true), then summarize confirmed findings with exact evidence and limitations."
                : "Call capture_statistics, query_packets, and follow_tcp_stream to summarize protocols, top hosts, and any network diagnostics.";
        return json_rpc_result(
            id_raw,
            id_is_str,
            "{\"messages\":[{\"role\":\"user\",\"content\":{\"type\":\"text\",\"text\":\"" +
                json_escape(prompt_text) + "\"}}]}");
    }

    return json_rpc_error(id_raw, id_is_str, -32601, "method not found: " + method);
}

std::string McpServer::handle_tool_call(const std::string& tool_name, const std::map<std::string, std::string>& args) {
    if (tool_name == "list_interfaces") {
        std::string err;
        const auto ifaces = capture::LiveCapture::enumerate_interfaces(err);
        std::ostringstream out;
        for (const auto& i : ifaces) {
            out << i.name << " (" << i.description << ") up=" << (i.is_up ? "1" : "0")
                << " capture=" << (i.capture_supported ? "1" : "0") << "\n";
        }
        return wrap_tool_text(out.str());
    }

    if (tool_name == "open_capture") {
        const std::string path = arg_or(args, "path");
        if (path.empty()) return wrap_tool_text("missing required argument: path", true);
        std::lock_guard<std::mutex> lock(state_mutex_);
        packets_.clear();
        organizer_.clear();
        const auto summary = capture::read_capture_file(path, [&](packet::Packet&& p) {
            organizer_.classify_packet(p);
            packets_.push_back(std::move(p));
            return true;
        });
        if (!summary.error.empty() && packets_.empty()) return wrap_tool_text(summary.error, true);
        return wrap_tool_text("Loaded " + std::to_string(packets_.size()) + " packet(s) from " + path);
    }

    if (tool_name == "query_packets") {
        const std::string expr = arg_or(args, "filter");
        size_t limit = 50;
        if (const auto it = args.find("limit"); it != args.end()) {
            try { limit = std::clamp<size_t>(std::stoull(it->second), 1, 500); } catch (const std::exception&) {}
        }
        filter::DisplayFilter flt;
        filter::FilterError ferr;
        if (!filter::DisplayFilter::compile(expr, flt, ferr)) {
            return wrap_tool_text("filter error at " + std::to_string(ferr.offset) + ": " + ferr.message, true);
        }
        std::lock_guard<std::mutex> lock(state_mutex_);
        std::ostringstream out;
        size_t shown = 0;
        for (const auto& p : packets_) {
            if (!flt.matches(p)) continue;
            out << "#" << p.id << " " << p.source_endpoint << " -> " << p.destination_endpoint
                << " [" << p.top_protocol << "] " << p.captured_length << "B " << p.info << "\n";
            if (++shown >= limit) break;
        }
        return wrap_tool_text(out.str().empty() ? "no matching packets" : out.str());
    }

    if (tool_name == "inspect_packet") {
        uint64_t target_id = 0;
        try { target_id = std::stoull(arg_or(args, "id")); } catch (const std::exception&) {}
        std::lock_guard<std::mutex> lock(state_mutex_);
        for (const auto& p : packets_) {
            if (p.id != target_id) continue;
            std::ostringstream out;
            for (const auto& layer : p.layers) {
                out << "[" << layer.display_name << "] " << layer.summary << "\n";
                for (const auto& f : layer.fields) {
                    out << "  " << f.name << " = " << f.display_value << "\n";
                }
            }
            out << "\n" << packet::format_hex_dump(p.bytes());
            return wrap_tool_text(out.str());
        }
        return wrap_tool_text("packet id not found", true);
    }

    if (tool_name == "capture_statistics") {
        std::lock_guard<std::mutex> lock(state_mutex_);
        const auto stats = analysis::compute_statistics(packets_);
        const std::string fmt = arg_or(args, "format", "json");
        return wrap_tool_text(fmt == "csv" ? analysis::export_statistics_csv(stats) : analysis::export_statistics_json(stats));
    }

    if (tool_name == "follow_tcp_stream") {
        std::lock_guard<std::mutex> lock(state_mutex_);
        const auto flows = flow::reconstruct_flows(packets_);
        if (flows.tcp_streams.empty()) return wrap_tool_text("no tcp streams found");
        std::ostringstream out;
        for (const auto& st : flows.tcp_streams) {
            out << "Stream #" << st.id << " [" << flow::reassembly_status_name(st.status) << "] "
                << st.client_to_server.endpoint << " (" << st.client_to_server.bytes.size() << "B) / "
                << st.server_to_client.endpoint << " (" << st.server_to_client.bytes.size() << "B)\n";
        }
        return wrap_tool_text(out.str());
    }

    if (tool_name == "start_proxy") {
        proxy::ProxyConfig cfg;
        cfg.bind_address = arg_or(args, "bind", "127.0.0.1");
        try { cfg.port = static_cast<uint16_t>(std::stoul(arg_or(args, "port", "8080"))); } catch (const std::exception&) { cfg.port = 8080; }
        std::string err;
        if (!proxy_.start(cfg, err)) return wrap_tool_text(err, true);
        return wrap_tool_text("proxy listening on " + cfg.bind_address + ":" + std::to_string(proxy_.bound_port()));
    }

    if (tool_name == "stop_proxy") {
        proxy_.stop();
        return wrap_tool_text("proxy stopped");
    }

    if (tool_name == "proxy_history") {
        const bool redact = arg_or(args, "redact", "true") != "false";
        const auto hist = proxy_.history();
        std::ostringstream out;
        for (const auto& raw_ex : hist) {
            const auto ex = redact ? http::redact_sensitive(raw_ex) : raw_ex;
            out << "#" << ex.id << " " << ex.request.method << " " << ex.request.host << ex.request.path
                << " -> " << (ex.has_response ? std::to_string(ex.response.status_code) : "ERR") << "\n";
        }
        return wrap_tool_text(out.str().empty() ? "proxy history is empty" : out.str());
    }

    if (tool_name == "send_repeater") {
        http::HttpRequest req;
        req.method = arg_or(args, "method", "GET");
        req.host = arg_or(args, "host");
        req.scheme = arg_or(args, "scheme", "http");
        req.path = arg_or(args, "path", "/");
        try { req.port = static_cast<uint16_t>(std::stoul(arg_or(args, "port", req.scheme == "https" ? "443" : "80"))); }
        catch (const std::exception&) { req.port = 80; }
        const auto res = tools::send_http_request(req, 5000);
        if (!res.ok) return wrap_tool_text(res.error, true);
        const auto wire = http::serialize_http_response(res.response);
        return wrap_tool_text(std::string(reinterpret_cast<const char*>(wire.data()), wire.size()));
    }

    if (tool_name == "decoder_transform") {
        const std::string op = arg_or(args, "op");
        const std::string input = arg_or(args, "input");
        std::string out;
        std::string err;
        if (op == "url_encode") out = tools::url_encode(input);
        else if (op == "url_decode") { if (!tools::url_decode(input, out, err)) return wrap_tool_text(err, true); }
        else if (op == "base64_encode") out = tools::base64_encode(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(input.data()), input.size()));
        else if (op == "base64_decode") {
            std::vector<uint8_t> b;
            if (!tools::base64_decode(input, b, err)) return wrap_tool_text(err, true);
            out.assign(reinterpret_cast<const char*>(b.data()), b.size());
        } else if (op == "hex_encode") out = tools::hex_encode(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(input.data()), input.size()));
        else if (op == "json_pretty") out = tools::json_pretty(input);
        else if (op == "json_minify") out = tools::json_minify(input);
        else if (op == "jwt") {
            const auto jwt = tools::inspect_jwt(input);
            if (!jwt.valid_structure) return wrap_tool_text(jwt.error, true);
            out = "header=" + jwt.header_json + "\npayload=" + jwt.payload_json + "\nsignature_verified=false";
        } else {
            return wrap_tool_text("unsupported decoder op: " + op, true);
        }
        return wrap_tool_text(out);
    }

    if (tool_name == "compare_diff") {
        const auto diff = tools::diff_lines(arg_or(args, "left"), arg_or(args, "right"));
        return wrap_tool_text("additions=" + std::to_string(diff.additions) + " removals=" + std::to_string(diff.removals) + " changes=" + std::to_string(diff.changes));
    }

    if (tool_name == "configure_scope") {
        const std::string action = arg_or(args, "action");
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (action == "clear") scope_.clear();
        else if (action == "include") scope_.add_rule({true, arg_or(args, "host"), arg_or(args, "path", "/")});
        else if (action == "exclude") scope_.add_rule({false, arg_or(args, "host"), arg_or(args, "path", "/")});
        else return wrap_tool_text("action must be include, exclude, or clear", true);
        proxy_.set_scope(scope_);
        return wrap_tool_text("scope rules count: " + std::to_string(scope_.rules().size()));
    }

    if (tool_name == "get_sitemap") {
        std::lock_guard<std::mutex> lock(state_mutex_);
        const auto sm = tools::build_sitemap(proxy_.history(), scope_);
        std::ostringstream out;
        for (const auto& e : sm) {
            out << e.method << " " << e.host << e.path << " status=" << e.last_status << " in_scope=" << (e.in_scope ? "true" : "false") << "\n";
        }
        return wrap_tool_text(out.str().empty() ? "sitemap is empty" : out.str());
    }

    if (tool_name == "run_passive_scan") {
        std::lock_guard<std::mutex> lock(state_mutex_);
        findings_.clear();
        std::ostringstream out;
        for (const auto& ex : proxy_.history()) {
            for (const auto& f : tools::scan_passive(ex)) {
                out << "[" << tools::severity_name(f.severity) << "] " << f.id << " " << f.host << f.path << " - " << f.title << "\n";
                findings_.push_back(f);
            }
        }
        return wrap_tool_text(out.str().empty() ? "no passive findings" : out.str());
    }

    if (tool_name == "run_active_scan") {
        tools::ActiveScanConfig cfg;
        cfg.operator_confirmed = (arg_or(args, "operator_confirmed") == "true");
        http::HttpRequest req;
        req.method = "GET";
        req.host = arg_or(args, "host");
        req.path = arg_or(args, "path", "/");
        try { req.port = static_cast<uint16_t>(std::stoul(arg_or(args, "port", "80"))); } catch (const std::exception&) { req.port = 80; }
        std::atomic<bool> cancel{false};
        proxy::Scope sc_copy;
        { std::lock_guard<std::mutex> lock(state_mutex_); sc_copy = scope_; }
        const auto res = tools::run_active_scan(req, cfg, sc_copy, cancel);
        if (!res.ok) return wrap_tool_text(res.error, true);
        std::ostringstream out;
        out << "active scan completed (" << res.requests_sent << " probes, " << res.findings.size() << " findings)\n";
        for (const auto& af : res.findings) out << af.finding.id << ": " << af.finding.title << "\n";
        return wrap_tool_text(out.str());
    }

    if (tool_name == "list_automations") {
        std::ostringstream out;
        for (const auto& r : automations_.rules()) {
            out << r.id << " | " << r.name << " | trigger=" << automation::trigger_kind_name(r.trigger)
                << " | action=" << automation::action_kind_name(r.action)
                << " | enabled=" << (r.enabled ? "true" : "false") << " | runs=" << r.run_count << "\n";
        }
        return wrap_tool_text(out.str().empty() ? "no automation rules" : out.str());
    }

    if (tool_name == "run_automation") {
        const std::string rid = arg_or(args, "rule_id");
        std::lock_guard<std::mutex> lock(state_mutex_);
        const auto hist = proxy_.history();
        automation::AutomationContext ctx{&packets_, &annotations_, &hist, &scope_, &findings_};
        std::string detail;
        const bool ok = automations_.run_rule(rid, ctx, detail);
        return wrap_tool_text(detail, !ok);
    }

    return wrap_tool_text("unknown tool: " + tool_name, true);
}

std::string McpServer::handle_resource_read(const std::string& uri, bool& out_found) {
    out_found = true;
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (uri == "wireglass://capture/summary") {
        return analysis::export_statistics_json(analysis::compute_statistics(packets_));
    }
    if (uri == "wireglass://proxy/history") {
        return "{\"count\":" + std::to_string(proxy_.history().size()) + "}";
    }
    if (uri == "wireglass://scanner/findings") {
        return "{\"count\":" + std::to_string(findings_.size()) + "}";
    }
    if (uri == "wireglass://automations/rules") {
        return "{\"count\":" + std::to_string(automations_.rules().size()) + "}";
    }
    out_found = false;
    return {};
}

int McpServer::run_stdio() {
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        const std::string response = handle_json_rpc(line);
        if (!response.empty()) {
            std::cout << response << "\n" << std::flush;
        }
    }
    return 0;
}

bool McpServer::start_http(const std::string& bind_address, uint16_t port, std::string& out_error) {
    out_error.clear();
    if (http_running_.load()) {
        out_error = "mcp http server is already running";
        return false;
    }
#ifdef _WIN32
    static const bool wsa_ok = []() { WSADATA w{}; return WSAStartup(MAKEWORD(2, 2), &w) == 0; }();
    (void)wsa_ok;
#endif
    Sock ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == kBadSock) {
        out_error = "failed to create mcp http socket";
        return false;
    }
    int opt = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, bind_address.c_str(), &addr.sin_addr) != 1 ||
        bind(ls, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(ls, 16) != 0) {
        close_sock(ls);
        out_error = "failed to bind mcp http server on " + bind_address + ":" + std::to_string(port);
        return false;
    }

    sockaddr_in actual{};
#ifdef _WIN32
    int len = sizeof(actual);
#else
    socklen_t len = sizeof(actual);
#endif
    if (getsockname(ls, reinterpret_cast<sockaddr*>(&actual), &len) == 0) {
        http_port_.store(ntohs(actual.sin_port));
    } else {
        http_port_.store(port);
    }

    http_sock_ = static_cast<intptr_t>(ls);
    http_stop_.store(false);
    http_running_.store(true);
    http_thread_ = std::thread(&McpServer::http_accept_loop, this);
    return true;
}

void McpServer::stop_http() {
    http_stop_.store(true);
    if (http_sock_ != -1) {
        close_sock(static_cast<Sock>(http_sock_));
        http_sock_ = -1;
    }
    if (http_thread_.joinable()) {
        http_thread_.join();
    }
    http_running_.store(false);
    http_port_.store(0);
}

bool McpServer::http_running() const noexcept {
    return http_running_.load();
}

uint16_t McpServer::http_port() const noexcept {
    return http_port_.load();
}

void McpServer::http_accept_loop() {
    while (!http_stop_.load()) {
        const Sock ls = static_cast<Sock>(http_sock_);
        if (ls == kBadSock) break;
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(ls, &fds);
        struct timeval tv{0, 150000};
#ifdef _WIN32
        const int nfds = 0;
#else
        const int nfds = ls + 1;
#endif
        if (select(nfds, &fds, nullptr, nullptr, &tv) <= 0) continue;
        Sock c = accept(ls, nullptr, nullptr);
        if (c == kBadSock) continue;

        std::string raw;
        char buf[4096];
        const auto n = recv(c, buf, sizeof(buf), 0);
        if (n > 0) {
            raw.assign(buf, static_cast<size_t>(n));
            const size_t body_pos = raw.find("\r\n\r\n");
            const std::string body = body_pos == std::string::npos ? std::string{} : raw.substr(body_pos + 4);
            const std::string reply = handle_json_rpc(body);
            const std::string http_resp =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: " + std::to_string(reply.size()) + "\r\n"
                "Connection: close\r\n\r\n" + reply;
            send(c, http_resp.data(), static_cast<int>(http_resp.size()), 0);
        }
        close_sock(c);
    }
}

}
