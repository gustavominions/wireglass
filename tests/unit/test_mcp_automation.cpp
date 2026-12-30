#include "test_harness.hpp"

#include "automation/automation_engine.hpp"
#include "mcp/mcp_server.hpp"
#include "tools/tools.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <thread>

using namespace wireglass;

int main() {
    mcp::McpServer server;

    const std::string init_resp = server.handle_json_rpc(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})");
    WG_EXPECT(init_resp.find("2024-11-05") != std::string::npos);
    WG_EXPECT(init_resp.find("\"wireglass\"") != std::string::npos);

    const std::string list_resp = server.handle_json_rpc(R"({"jsonrpc":"2.0","id":2,"method":"tools/list"})");
    WG_EXPECT(list_resp.find("open_capture") != std::string::npos);
    WG_EXPECT(list_resp.find("run_automation") != std::string::npos);

    const std::string fixture_path = (std::filesystem::path(WIREGLASS_FIXTURES_DIR) / "sample_arp.pcap").generic_string();
    const std::string open_req =
        R"({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"open_capture","arguments":{"path":")" +
        fixture_path + R"("}}})";
    const std::string open_resp = server.handle_json_rpc(open_req);
    WG_EXPECT(open_resp.find("Loaded 1 packet") != std::string::npos);

    const std::string query_resp = server.handle_json_rpc(
        R"({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_packets","arguments":{"filter":"arp"}}})");
    WG_EXPECT(query_resp.find("ARP") != std::string::npos);

    const std::string inspect_resp = server.handle_json_rpc(
        R"({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"inspect_packet","arguments":{"id":1}}})");
    WG_EXPECT(inspect_resp.find("192.168.1.10") != std::string::npos);

    const std::string dec_resp = server.handle_json_rpc(
        R"({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"decoder_transform","arguments":{"op":"base64_encode","input":"wireglass"}}})");
    WG_EXPECT(dec_resp.find("d2lyZWdsYXNz") != std::string::npos);

    // active scan must be rejected without operator_confirmed=true
    const std::string scan_denied = server.handle_json_rpc(
        R"({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"run_active_scan","arguments":{"host":"127.0.0.1","operator_confirmed":false}}})");
    WG_EXPECT(scan_denied.find("\"isError\":true") != std::string::npos);

    const std::string res_read = server.handle_json_rpc(
        R"({"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"wireglass://capture/summary"}})");
    WG_EXPECT(res_read.find("total_packets") != std::string::npos);

    const std::string bad_json = server.handle_json_rpc("not json");
    WG_EXPECT(bad_json.find("-32700") != std::string::npos);

    // live MCP HTTP server test
    std::string http_err;
    WG_EXPECT(server.start_http("127.0.0.1", 0, http_err));
    const uint16_t mcp_port = server.http_port();
    WG_EXPECT(mcp_port > 0);
    http::HttpRequest mcp_req;
    mcp_req.method = "POST";
    mcp_req.host = "127.0.0.1";
    mcp_req.port = mcp_port;
    mcp_req.path = "/mcp";
    const std::string ping_body = R"({"jsonrpc":"2.0","id":9,"method":"ping"})";
    mcp_req.body.assign(ping_body.begin(), ping_body.end());
    mcp_req.headers.push_back({"Content-Type", "application/json"});
    mcp_req.headers.push_back({"Content-Length", std::to_string(ping_body.size())});
    const auto http_res = tools::send_http_request(mcp_req, 5000);
    WG_EXPECT(http_res.ok && http_res.response.status_code == 200);
    const std::string resp_body(http_res.response.body.begin(), http_res.response.body.end());
    WG_EXPECT(resp_body.find("\"id\":9") != std::string::npos);
    server.stop_http();

    // AutomationEngine tests
    automation::AutomationEngine eng;
    std::string aerr;
    const auto stats_out = std::filesystem::temp_directory_path() / "wg_auto_stats.json";
    WG_EXPECT(eng.add_rule({
        "r1", "Export stats", true, automation::TriggerKind::manual, "", 0,
        automation::ActionKind::export_stats_json, stats_out.string()}, aerr));
    WG_EXPECT(eng.add_rule({
        "r2", "Scheduled tick", true, automation::TriggerKind::on_schedule, "", 1,
        automation::ActionKind::log_event, "tick"}, aerr));

    std::vector<packet::Packet> empty_pkts;
    automation::AutomationContext ctx{&empty_pkts, nullptr, nullptr, nullptr, nullptr};
    std::string detail;
    WG_EXPECT(eng.run_rule("r1", ctx, detail));
    WG_EXPECT(std::filesystem::exists(stats_out));

    std::atomic<int> ticks{0};
    eng.start_scheduler([&](const std::string& rid) {
        if (rid == "r2") ticks.fetch_add(1);
    });
    for (int i = 0; i < 20 && ticks.load() == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    eng.stop_scheduler();
    WG_EXPECT(ticks.load() >= 1);

    const auto rules_file = std::filesystem::temp_directory_path() / "wg_rules.cfg";
    WG_EXPECT(eng.save_rules(rules_file, aerr));
    automation::AutomationEngine reloaded;
    WG_EXPECT(reloaded.load_rules(rules_file, aerr));
    WG_EXPECT(reloaded.rules().size() == 2);

    std::error_code ec;
    std::filesystem::remove(stats_out, ec);
    std::filesystem::remove(rules_file, ec);
    return wireglass::test::finish();
}
