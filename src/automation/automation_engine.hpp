#pragma once

#include "analysis/statistics.hpp"
#include "filter/display_filter.hpp"
#include "http/http_message.hpp"
#include "packet/packet.hpp"
#include "proxy/scope.hpp"
#include "tools/tools.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace wireglass::automation {

enum class TriggerKind {
    manual,
    on_packet,
    on_http_exchange,
    on_schedule
};

enum class ActionKind {
    log_event,
    mark_packet,
    export_pcapng,
    export_stats_json,
    export_stats_csv,
    run_passive_scan,
    webhook_notify
};

struct AutomationRule {
    std::string id;
    std::string name;
    bool enabled = true;
    TriggerKind trigger = TriggerKind::manual;
    std::string condition;
    uint32_t interval_seconds = 60;
    ActionKind action = ActionKind::log_event;
    std::string action_target;
    uint64_t run_count = 0;
};

struct AutomationLogEntry {
    int64_t timestamp_sec = 0;
    std::string rule_id;
    std::string rule_name;
    bool ok = true;
    std::string detail;
};

struct AutomationContext {
    const std::vector<packet::Packet>* packets = nullptr;
    std::map<uint64_t, packet::PacketAnnotation>* annotations = nullptr;
    const std::vector<http::HttpExchange>* http_history = nullptr;
    const proxy::Scope* scope = nullptr;
    std::vector<tools::ScannerFinding>* findings_out = nullptr;
};

const char* trigger_kind_name(TriggerKind kind) noexcept;
const char* action_kind_name(ActionKind kind) noexcept;
TriggerKind parse_trigger_kind(std::string_view name) noexcept;
ActionKind parse_action_kind(std::string_view name) noexcept;

class AutomationEngine {
public:
    AutomationEngine() = default;
    ~AutomationEngine();

    AutomationEngine(const AutomationEngine&) = delete;
    AutomationEngine& operator=(const AutomationEngine&) = delete;

    void add_default_rules();
    bool add_rule(AutomationRule rule, std::string& out_error);
    bool remove_rule(std::string_view rule_id);
    bool set_enabled(std::string_view rule_id, bool enabled);
    std::vector<AutomationRule> rules() const;
    std::vector<AutomationLogEntry> logs() const;
    void clear_logs();

    bool run_rule(std::string_view rule_id, AutomationContext& ctx, std::string& out_detail);
    size_t evaluate_packet(const packet::Packet& pkt, AutomationContext& ctx);
    size_t evaluate_http_exchange(const http::HttpExchange& ex, AutomationContext& ctx);

    void start_scheduler(std::function<void(const std::string& rule_id)> on_tick);
    void stop_scheduler();
    bool scheduler_running() const noexcept;

    bool save_rules(const std::filesystem::path& path, std::string& out_error) const;
    bool load_rules(const std::filesystem::path& path, std::string& out_error);

private:
    bool execute_action(
        const AutomationRule& rule,
        const packet::Packet* single_pkt,
        const http::HttpExchange* single_ex,
        AutomationContext& ctx,
        std::string& out_detail);
    void append_log(const std::string& rule_id, const std::string& rule_name, bool ok, const std::string& detail);

    mutable std::mutex mutex_;
    std::vector<AutomationRule> rules_;
    std::vector<AutomationLogEntry> logs_;
    std::atomic<bool> scheduler_running_{false};
    std::atomic<bool> stop_scheduler_{false};
    std::thread scheduler_thread_;
};

}
