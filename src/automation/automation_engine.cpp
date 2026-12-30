#include "automation/automation_engine.hpp"

#include "capture/pcap_file.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <sstream>

namespace wireglass::automation {

namespace {

int64_t now_epoch_seconds() noexcept {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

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

const char* trigger_kind_name(TriggerKind kind) noexcept {
    switch (kind) {
    case TriggerKind::manual: return "manual";
    case TriggerKind::on_packet: return "on_packet";
    case TriggerKind::on_http_exchange: return "on_http_exchange";
    case TriggerKind::on_schedule: return "on_schedule";
    }
    return "manual";
}

const char* action_kind_name(ActionKind kind) noexcept {
    switch (kind) {
    case ActionKind::log_event: return "log_event";
    case ActionKind::mark_packet: return "mark_packet";
    case ActionKind::export_pcapng: return "export_pcapng";
    case ActionKind::export_stats_json: return "export_stats_json";
    case ActionKind::export_stats_csv: return "export_stats_csv";
    case ActionKind::run_passive_scan: return "run_passive_scan";
    case ActionKind::webhook_notify: return "webhook_notify";
    }
    return "log_event";
}

TriggerKind parse_trigger_kind(std::string_view name) noexcept {
    if (name == "on_packet") return TriggerKind::on_packet;
    if (name == "on_http_exchange") return TriggerKind::on_http_exchange;
    if (name == "on_schedule") return TriggerKind::on_schedule;
    return TriggerKind::manual;
}

ActionKind parse_action_kind(std::string_view name) noexcept {
    if (name == "mark_packet") return ActionKind::mark_packet;
    if (name == "export_pcapng") return ActionKind::export_pcapng;
    if (name == "export_stats_json") return ActionKind::export_stats_json;
    if (name == "export_stats_csv") return ActionKind::export_stats_csv;
    if (name == "run_passive_scan") return ActionKind::run_passive_scan;
    if (name == "webhook_notify") return ActionKind::webhook_notify;
    return ActionKind::log_event;
}

AutomationEngine::~AutomationEngine() {
    stop_scheduler();
}

void AutomationEngine::add_default_rules() {
    std::string err;
    add_rule({
        "rule-flag-tcp-zero-win",
        "Flag TCP zero-window packets",
        true,
        TriggerKind::on_packet,
        "tcp.window == 0",
        0,
        ActionKind::mark_packet,
        "zero-window"}, err);
    add_rule({
        "rule-auto-passive-scan",
        "Auto passive scan HTTP proxy traffic",
        true,
        TriggerKind::on_http_exchange,
        "",
        0,
        ActionKind::run_passive_scan,
        ""}, err);
}

bool AutomationEngine::add_rule(AutomationRule rule, std::string& out_error) {
    out_error.clear();
    if (rule.id.empty() || rule.name.empty()) {
        out_error = "automation rule id and name are required";
        return false;
    }
    if (rule.trigger == TriggerKind::on_packet && !rule.condition.empty()) {
        filter::DisplayFilter test_flt;
        filter::FilterError ferr;
        if (!filter::DisplayFilter::compile(rule.condition, test_flt, ferr)) {
            out_error = "invalid packet filter condition: " + ferr.message;
            return false;
        }
    }
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& r : rules_) {
        if (r.id == rule.id) {
            out_error = "duplicate rule id: " + rule.id;
            return false;
        }
    }
    rules_.push_back(std::move(rule));
    return true;
}

bool AutomationEngine::remove_rule(std::string_view rule_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    const size_t before = rules_.size();
    rules_.erase(
        std::remove_if(rules_.begin(), rules_.end(), [&](const auto& r) { return r.id == rule_id; }),
        rules_.end());
    return rules_.size() != before;
}

bool AutomationEngine::set_enabled(std::string_view rule_id, bool enabled) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& r : rules_) {
        if (r.id == rule_id) {
            r.enabled = enabled;
            return true;
        }
    }
    return false;
}

std::vector<AutomationRule> AutomationEngine::rules() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return rules_;
}

std::vector<AutomationLogEntry> AutomationEngine::logs() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return logs_;
}

void AutomationEngine::clear_logs() {
    std::lock_guard<std::mutex> lock(mutex_);
    logs_.clear();
}

bool AutomationEngine::run_rule(std::string_view rule_id, AutomationContext& ctx, std::string& out_detail) {
    AutomationRule copy;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = std::find_if(rules_.begin(), rules_.end(), [&](const auto& r) { return r.id == rule_id; });
        if (it == rules_.end()) {
            out_detail = "automation rule not found: " + std::string(rule_id);
            return false;
        }
        copy = *it;
    }

    const bool ok = execute_action(copy, nullptr, nullptr, ctx, out_detail);
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& r : rules_) {
            if (r.id == copy.id) {
                ++r.run_count;
                break;
            }
        }
    }
    append_log(copy.id, copy.name, ok, out_detail);
    return ok;
}

size_t AutomationEngine::evaluate_packet(const packet::Packet& pkt, AutomationContext& ctx) {
    std::vector<AutomationRule> matching;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& r : rules_) {
            if (r.enabled && r.trigger == TriggerKind::on_packet) {
                matching.push_back(r);
            }
        }
    }

    size_t fired = 0;
    for (const auto& r : matching) {
        filter::DisplayFilter flt;
        filter::FilterError ferr;
        if (!filter::DisplayFilter::compile(r.condition, flt, ferr)) continue;
        if (!flt.matches(pkt)) continue;

        std::string detail;
        const bool ok = execute_action(r, &pkt, nullptr, ctx, detail);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& stored : rules_) {
                if (stored.id == r.id) {
                    ++stored.run_count;
                    break;
                }
            }
        }
        append_log(r.id, r.name, ok, detail);
        ++fired;
    }
    return fired;
}

size_t AutomationEngine::evaluate_http_exchange(const http::HttpExchange& ex, AutomationContext& ctx) {
    std::vector<AutomationRule> matching;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& r : rules_) {
            if (r.enabled && r.trigger == TriggerKind::on_http_exchange) {
                matching.push_back(r);
            }
        }
    }

    size_t fired = 0;
    for (const auto& r : matching) {
        if (!r.condition.empty() && ex.request.host.find(r.condition) == std::string::npos &&
            ex.request.path.find(r.condition) == std::string::npos) {
            continue;
        }
        std::string detail;
        const bool ok = execute_action(r, nullptr, &ex, ctx, detail);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& stored : rules_) {
                if (stored.id == r.id) {
                    ++stored.run_count;
                    break;
                }
            }
        }
        append_log(r.id, r.name, ok, detail);
        ++fired;
    }
    return fired;
}

void AutomationEngine::start_scheduler(std::function<void(const std::string& rule_id)> on_tick) {
    if (scheduler_running_.load()) return;
    stop_scheduler_.store(false);
    scheduler_running_.store(true);
    scheduler_thread_ = std::thread([this, cb = std::move(on_tick)]() {
        std::map<std::string, std::chrono::steady_clock::time_point> last_run;
        while (!stop_scheduler_.load()) {
            const auto now = std::chrono::steady_clock::now();
            std::vector<std::string> due;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                for (const auto& r : rules_) {
                    if (!r.enabled || r.trigger != TriggerKind::on_schedule || r.interval_seconds == 0) continue;
                    const auto it = last_run.find(r.id);
                    if (it == last_run.end() ||
                        std::chrono::duration_cast<std::chrono::seconds>(now - it->second).count() >=
                            static_cast<long long>(r.interval_seconds)) {
                        due.push_back(r.id);
                        last_run[r.id] = now;
                    }
                }
            }
            for (const auto& id : due) {
                if (stop_scheduler_.load()) break;
                if (cb) cb(id);
            }
            for (int i = 0; i < 10 && !stop_scheduler_.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
        scheduler_running_.store(false);
    });
}

void AutomationEngine::stop_scheduler() {
    stop_scheduler_.store(true);
    if (scheduler_thread_.joinable()) {
        scheduler_thread_.join();
    }
    scheduler_running_.store(false);
}

bool AutomationEngine::scheduler_running() const noexcept {
    return scheduler_running_.load();
}

bool AutomationEngine::save_rules(const std::filesystem::path& path, std::string& out_error) const {
    out_error.clear();
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        out_error = "unable to write automation rules file";
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    out << "WGAUTO\t1\n";
    for (const auto& r : rules_) {
        out << r.id << "\t" << r.name << "\t" << (r.enabled ? "1" : "0") << "\t"
            << trigger_kind_name(r.trigger) << "\t" << r.condition << "\t"
            << r.interval_seconds << "\t" << action_kind_name(r.action) << "\t"
            << r.action_target << "\n";
    }
    return out.good();
}

bool AutomationEngine::load_rules(const std::filesystem::path& path, std::string& out_error) {
    out_error.clear();
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        out_error = "unable to open automation rules file";
        return false;
    }
    std::string line;
    if (!std::getline(in, line)) {
        out_error = "empty automation rules file";
        return false;
    }
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line != "WGAUTO\t1") {
        out_error = "invalid automation rules header";
        return false;
    }

    std::vector<AutomationRule> loaded;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto p = split_tabs(line);
        if (p.size() < 8) continue;
        AutomationRule r;
        r.id = p[0];
        r.name = p[1];
        r.enabled = (p[2] == "1");
        r.trigger = parse_trigger_kind(p[3]);
        r.condition = p[4];
        try { r.interval_seconds = static_cast<uint32_t>(std::stoul(p[5])); } catch (const std::exception&) { r.interval_seconds = 60; }
        r.action = parse_action_kind(p[6]);
        r.action_target = p[7];
        loaded.push_back(std::move(r));
    }
    std::lock_guard<std::mutex> lock(mutex_);
    rules_ = std::move(loaded);
    return true;
}

bool AutomationEngine::execute_action(
    const AutomationRule& rule,
    const packet::Packet* single_pkt,
    const http::HttpExchange* single_ex,
    AutomationContext& ctx,
    std::string& out_detail) {
    switch (rule.action) {
    case ActionKind::log_event:
        out_detail = rule.action_target.empty() ? ("rule triggered: " + rule.name) : rule.action_target;
        return true;

    case ActionKind::mark_packet:
        if (!ctx.annotations) {
            out_detail = "no annotation map in automation context";
            return false;
        }
        if (single_pkt) {
            (*ctx.annotations)[single_pkt->id].marked = true;
            if (!rule.action_target.empty()) (*ctx.annotations)[single_pkt->id].comment = rule.action_target;
            out_detail = "marked packet #" + std::to_string(single_pkt->id);
            return true;
        }
        if (ctx.packets) {
            size_t count = 0;
            filter::DisplayFilter flt;
            filter::FilterError ferr;
            if (filter::DisplayFilter::compile(rule.condition, flt, ferr)) {
                for (const auto& p : *ctx.packets) {
                    if (flt.matches(p)) {
                        (*ctx.annotations)[p.id].marked = true;
                        if (!rule.action_target.empty()) (*ctx.annotations)[p.id].comment = rule.action_target;
                        ++count;
                    }
                }
            }
            out_detail = "marked " + std::to_string(count) + " matching packet(s)";
            return true;
        }
        out_detail = "no packets available";
        return false;

    case ActionKind::export_pcapng: {
        if (!ctx.packets || rule.action_target.empty()) {
            out_detail = "export_pcapng requires packets and target file path";
            return false;
        }
        const auto res = capture::write_pcapng_file(rule.action_target, *ctx.packets);
        out_detail = res.ok ? ("exported " + std::to_string(res.packets_written) + " packets to " + rule.action_target) : res.error;
        return res.ok;
    }

    case ActionKind::export_stats_json:
    case ActionKind::export_stats_csv: {
        if (!ctx.packets || rule.action_target.empty()) {
            out_detail = "stats export requires packets and target file path";
            return false;
        }
        const auto stats = analysis::compute_statistics(*ctx.packets);
        const std::string content = rule.action == ActionKind::export_stats_json
                                        ? analysis::export_statistics_json(stats)
                                        : analysis::export_statistics_csv(stats);
        std::ofstream f(rule.action_target, std::ios::binary | std::ios::trunc);
        if (!f || !(f << content)) {
            out_detail = "failed writing stats to " + rule.action_target;
            return false;
        }
        out_detail = "wrote statistics to " + rule.action_target;
        return true;
    }

    case ActionKind::run_passive_scan: {
        size_t found = 0;
        auto scan_one = [&](const http::HttpExchange& ex) {
            const auto res = tools::scan_passive(ex);
            found += res.size();
            if (ctx.findings_out) {
                ctx.findings_out->insert(ctx.findings_out->end(), res.begin(), res.end());
            }
        };
        if (single_ex) {
            scan_one(*single_ex);
        } else if (ctx.http_history) {
            for (const auto& ex : *ctx.http_history) scan_one(ex);
        }
        out_detail = "passive scan produced " + std::to_string(found) + " finding(s)";
        return true;
    }

    case ActionKind::webhook_notify: {
        if (rule.action_target.empty()) {
            out_detail = "webhook_notify requires target URL (e.g. http://127.0.0.1:9000/hook)";
            return false;
        }
        http::HttpRequest req;
        req.method = "POST";
        req.raw_target = rule.action_target;
        const std::string raw = "POST " + rule.action_target + " HTTP/1.1\r\nContent-Type: application/json\r\n\r\n";
        std::string perr;
        if (!http::parse_http_request(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw.data()), raw.size()), req, perr)) {
            out_detail = "invalid webhook URL: " + perr;
            return false;
        }
        if (ctx.scope && !ctx.scope->empty() && !ctx.scope->is_in_scope(req.host, req.path)) {
            out_detail = "webhook target blocked by scope policy";
            return false;
        }
        const std::string body = "{\"rule\":\"" + rule.id + "\",\"name\":\"" + rule.name + "\"}";
        req.body.assign(body.begin(), body.end());
        req.headers.push_back({"Content-Length", std::to_string(body.size())});
        const auto res = tools::send_http_request(req, 5000, true, 0);
        out_detail = res.ok ? ("webhook HTTP " + std::to_string(res.response.status_code)) : res.error;
        return res.ok;
    }
    }
    return false;
}

void AutomationEngine::append_log(
    const std::string& rule_id,
    const std::string& rule_name,
    bool ok,
    const std::string& detail) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (logs_.size() >= 1000) {
        logs_.erase(logs_.begin());
    }
    logs_.push_back({now_epoch_seconds(), rule_id, rule_name, ok, detail});
}

}
