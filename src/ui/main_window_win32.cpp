#include "ui/main_window.hpp"

#include "analysis/statistics.hpp"
#include "capture/live_capture.hpp"
#include "capture/pcap_file.hpp"
#include "filter/display_filter.hpp"
#include "flow/stream_reassembly.hpp"
#include "http/http_message.hpp"
#include "packet/packet.hpp"
#include "proxy/http_proxy.hpp"
#include "storage/profiles.hpp"
#include "storage/project_file.hpp"
#include "tls/tls_context.hpp"
#include "tools/active_scanner.hpp"
#include "tools/intruder.hpp"
#include "tools/tools.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace wireglass::ui {

namespace {

enum CommandId : int {
    kMenuOpenCapture = 1001,
    kMenuExportPcapng = 1002,
    kMenuExportPcap = 1003,
    kMenuSaveProject = 1004,
    kMenuOpenProject = 1005,
    kMenuImportKeylog = 1006,
    kMenuExit = 1007,

    kMenuInterfaces = 1010,
    kMenuStopCapture = 1011,
    kMenuMarkPacket = 1012,
    kMenuTsMode = 1013,

    kMenuStats = 1020,
    kMenuExportStatsCsv = 1021,
    kMenuFollowStream = 1022,
    kMenuGenerateCa = 1023,
    kMenuExportCa = 1024,

    kMenuAbout = 1030,

    kCtrlTab = 2000,
    kCtrlStatus = 2001,

    kCtrlFilterEdit = 2100,
    kCtrlFilterApply = 2101,
    kCtrlFilterClear = 2102,
    kCtrlCapIface = 2106,
    kCtrlCapBpf = 2107,
    kCtrlCapPromisc = 2108,
    kCtrlCapStart = 2109,
    kCtrlCapPause = 2110,
    kCtrlCapStop = 2111,
    kCtrlPacketList = 2103,
    kCtrlDetailTree = 2104,
    kCtrlHexView = 2105,

    kCtrlProxyHost = 2200,
    kCtrlProxyPort = 2201,
    kCtrlProxyToggle = 2202,
    kCtrlProxyIntercept = 2203,
    kCtrlProxyInterceptResp = 2204,
    kCtrlProxyMitm = 2205,
    kCtrlProxyForward = 2206,
    kCtrlProxyDrop = 2207,
    kCtrlProxySendRepeater = 2208,
    kCtrlProxyClear = 2209,
    kCtrlProxyList = 2210,
    kCtrlProxyDetail = 2211,

    kCtrlRepHost = 2300,
    kCtrlRepPort = 2301,
    kCtrlRepSend = 2302,
    kCtrlRepReq = 2303,
    kCtrlRepResp = 2304,

    kCtrlIntHost = 2350,
    kCtrlIntPort = 2351,
    kCtrlIntConfirm = 2352,
    kCtrlIntRun = 2353,
    kCtrlIntTmpl = 2354,
    kCtrlIntPayloads = 2355,
    kCtrlIntResults = 2356,

    kCtrlDecOp = 2400,
    kCtrlDecApply = 2401,
    kCtrlDecIn = 2402,
    kCtrlDecOut = 2403,

    kCtrlCmpLines = 2500,
    kCtrlCmpBytes = 2501,
    kCtrlCmpLeft = 2502,
    kCtrlCmpRight = 2503,
    kCtrlCmpOut = 2504,

    kCtrlScopeHost = 2550,
    kCtrlScopePath = 2551,
    kCtrlScopeAddInc = 2552,
    kCtrlScopeAddExc = 2553,
    kCtrlScopeClear = 2554,
    kCtrlSitemapRefresh = 2555,
    kCtrlSitemapList = 2556,

    kCtrlScanRun = 2600,
    kCtrlScanActive = 2601,
    kCtrlScanList = 2602,

    kCtrlWsClear = 2700,
    kCtrlWsList = 2701,
    kCtrlWsDetail = 2702,

    kCtrlStatsRefresh = 2800,
    kCtrlStatsList = 2801,
    kCtrlStatsChart = 2802,

    kTimerPoll = 3001
};

std::string get_window_text(HWND hwnd) {
    const int len = GetWindowTextLengthA(hwnd);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    GetWindowTextA(hwnd, out.data(), len + 1);
    return out;
}

std::string to_crlf(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 32);
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '\n' && (i == 0 || input[i - 1] != '\r')) {
            out.push_back('\r');
        }
        out.push_back(input[i]);
    }
    return out;
}

void add_lv_column(HWND lv, int index, const char* title, int width) {
    LVCOLUMNA col{};
    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    col.pszText = const_cast<char*>(title);
    col.cx = width;
    col.iSubItem = index;
    ListView_InsertColumn(lv, index, &col);
}

struct AppState {
    HWND main_hwnd = nullptr;
    HWND tab = nullptr;
    HWND status = nullptr;
    HFONT ui_font = nullptr;
    HFONT mono_font = nullptr;

    HWND filter_edit = nullptr;
    HWND filter_apply = nullptr;
    HWND filter_clear = nullptr;
    HWND cap_iface = nullptr;
    HWND cap_bpf = nullptr;
    HWND cap_promisc = nullptr;
    HWND cap_start = nullptr;
    HWND cap_pause = nullptr;
    HWND cap_stop = nullptr;
    HWND packet_list = nullptr;
    HWND detail_tree = nullptr;
    HWND hex_view = nullptr;
    std::vector<capture::NetworkInterface> cached_ifaces;
    int split_percent = 45;
    int splitter_y = 0;
    bool dragging_splitter = false;

    HWND proxy_host = nullptr;
    HWND proxy_port = nullptr;
    HWND proxy_toggle = nullptr;
    HWND proxy_intercept = nullptr;
    HWND proxy_intercept_resp = nullptr;
    HWND proxy_mitm = nullptr;
    HWND proxy_forward = nullptr;
    HWND proxy_drop = nullptr;
    HWND proxy_send_rep = nullptr;
    HWND proxy_clear = nullptr;
    HWND proxy_list = nullptr;
    HWND proxy_detail = nullptr;

    HWND rep_host = nullptr;
    HWND rep_port = nullptr;
    HWND rep_send = nullptr;
    HWND rep_req = nullptr;
    HWND rep_resp = nullptr;

    HWND int_host = nullptr;
    HWND int_port = nullptr;
    HWND int_confirm = nullptr;
    HWND int_run = nullptr;
    HWND int_tmpl = nullptr;
    HWND int_payloads = nullptr;
    HWND int_results = nullptr;

    HWND dec_op = nullptr;
    HWND dec_apply = nullptr;
    HWND dec_in = nullptr;
    HWND dec_out = nullptr;

    HWND cmp_lines = nullptr;
    HWND cmp_bytes = nullptr;
    HWND cmp_left = nullptr;
    HWND cmp_right = nullptr;
    HWND cmp_out = nullptr;

    HWND scope_host = nullptr;
    HWND scope_path = nullptr;
    HWND scope_add_inc = nullptr;
    HWND scope_add_exc = nullptr;
    HWND scope_clear = nullptr;
    HWND sitemap_refresh = nullptr;
    HWND sitemap_list = nullptr;

    HWND scan_run = nullptr;
    HWND scan_active = nullptr;
    HWND scan_list = nullptr;

    HWND ws_clear = nullptr;
    HWND ws_list = nullptr;
    HWND ws_detail = nullptr;
    std::vector<http::WsMessageRecord> ws_snapshot;

    HWND stats_refresh = nullptr;
    HWND stats_list = nullptr;
    HWND stats_chart = nullptr;

    int active_tab = 0;
    int ts_mode = 0; // 0 = relative, 1 = delta, 2 = absolute
    int sort_col = 0;
    bool sort_asc = true;

    std::vector<packet::Packet> packets;
    std::map<uint64_t, packet::PacketAnnotation> annotations;
    std::vector<size_t> visible_indices;
    int selected_packet_row = -1;
    filter::DisplayFilter active_filter;
    capture::LiveCapture live_capture;
    std::shared_ptr<tls::LocalCa> local_ca = std::make_shared<tls::LocalCa>();
    tls::TlsKeyLog keylog;
    proxy::HttpProxy http_proxy;
    proxy::Scope active_scope;
    std::vector<http::HttpExchange> proxy_snapshot;
    uint64_t active_intercept_id = 0;
    bool active_intercept_is_resp = false;
    std::string current_capture_path;

    void set_status(const std::string& text) {
        SendMessageA(status, SB_SETTEXTA, 0, reinterpret_cast<LPARAM>(text.c_str()));
    }

    void refresh_packet_list() {
        visible_indices.clear();
        for (size_t i = 0; i < packets.size(); ++i) {
            const auto it = annotations.find(packets[i].id);
            const packet::PacketAnnotation* ann = it == annotations.end() ? nullptr : &it->second;
            if (active_filter.matches(packets[i], ann)) {
                visible_indices.push_back(i);
            }
        }

        std::sort(visible_indices.begin(), visible_indices.end(), [&](size_t a, size_t b) {
            const auto& pa = packets[a];
            const auto& pb = packets[b];
            bool less = false;
            switch (sort_col) {
            case 2: less = pa.source_endpoint < pb.source_endpoint; break;
            case 3: less = pa.destination_endpoint < pb.destination_endpoint; break;
            case 4: less = pa.top_protocol < pb.top_protocol; break;
            case 5: less = pa.captured_length < pb.captured_length; break;
            default: less = pa.id < pb.id; break;
            }
            return sort_asc ? less : !less;
        });

        ListView_DeleteAllItems(packet_list);
        TreeView_DeleteAllItems(detail_tree);
        SetWindowTextA(hex_view, "");
        selected_packet_row = -1;

        const bool has_first = !packets.empty();
        const packet::Timestamp first_ts = has_first ? packets.front().timestamp : packet::Timestamp{};
        packet::Timestamp prev_ts = first_ts;

        for (size_t row_idx = 0; row_idx < visible_indices.size(); ++row_idx) {
            const auto& pkt = packets[visible_indices[row_idx]];
            const int row = static_cast<int>(row_idx);

            const auto ann_it = annotations.find(pkt.id);
            const bool marked = ann_it != annotations.end() && ann_it->second.marked;
            const std::string id_str = (marked ? "*" : "") + std::to_string(pkt.id);

            char time_buf[32];
            if (ts_mode == 1) {
                std::snprintf(time_buf, sizeof(time_buf), "%.6f", pkt.timestamp.diff_seconds(prev_ts));
            } else if (ts_mode == 2) {
                std::snprintf(time_buf, sizeof(time_buf), "%.6f", pkt.timestamp.as_seconds());
            } else {
                std::snprintf(time_buf, sizeof(time_buf), "%.6f", pkt.timestamp.diff_seconds(first_ts));
            }
            prev_ts = pkt.timestamp;

            const std::string len_str = std::to_string(pkt.captured_length);

            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = row;
            item.pszText = const_cast<char*>(id_str.c_str());
            ListView_InsertItem(packet_list, &item);
            ListView_SetItemText(packet_list, row, 1, time_buf);
            ListView_SetItemText(packet_list, row, 2, const_cast<char*>(pkt.source_endpoint.c_str()));
            ListView_SetItemText(packet_list, row, 3, const_cast<char*>(pkt.destination_endpoint.c_str()));
            ListView_SetItemText(packet_list, row, 4, const_cast<char*>(pkt.top_protocol.c_str()));
            ListView_SetItemText(packet_list, row, 5, const_cast<char*>(len_str.c_str()));
            ListView_SetItemText(packet_list, row, 6, const_cast<char*>(pkt.info.c_str()));
        }

        std::ostringstream st;
        st << "Packets: " << packets.size() << " (displayed: " << visible_indices.size() << ")";
        if (http_proxy.running()) {
            st << " | Proxy: port " << http_proxy.bound_port();
        }
        set_status(st.str());
    }

    void show_packet_details(int row) {
        TreeView_DeleteAllItems(detail_tree);
        selected_packet_row = row;
        if (row < 0 || static_cast<size_t>(row) >= visible_indices.size()) {
            SetWindowTextA(hex_view, "");
            return;
        }
        const auto& pkt = packets[visible_indices[static_cast<size_t>(row)]];

        for (const auto& layer : pkt.layers) {
            std::string label = layer.display_name;
            if (!layer.summary.empty()) label += " - " + layer.summary;
            if (layer.status != packet::DecodeStatus::ok && !layer.diagnostic.empty()) {
                label += " [" + layer.diagnostic + "]";
            }

            TVINSERTSTRUCTA ins{};
            ins.hParent = TVI_ROOT;
            ins.hInsertAfter = TVI_LAST;
            ins.item.mask = TVIF_TEXT | TVIF_PARAM;
            ins.item.pszText = const_cast<char*>(label.c_str());
            ins.item.lParam = static_cast<LPARAM>((layer.range.offset << 16) | (layer.range.length & 0xFFFFu));
            HTREEITEM parent = TreeView_InsertItem(detail_tree, &ins);

            for (const auto& field : layer.fields) {
                std::string flabel = field.display_name + ": " + field.display_value +
                                     " [" + std::to_string(field.range.offset) + "+" +
                                     std::to_string(field.range.length) + "]";
                TVINSERTSTRUCTA fins{};
                fins.hParent = parent;
                fins.hInsertAfter = TVI_LAST;
                fins.item.mask = TVIF_TEXT | TVIF_PARAM;
                fins.item.pszText = const_cast<char*>(flabel.c_str());
                fins.item.lParam = static_cast<LPARAM>((field.range.offset << 16) | (field.range.length & 0xFFFFu));
                TreeView_InsertItem(detail_tree, &fins);
            }
            TreeView_Expand(detail_tree, parent, TVE_EXPAND);
        }

        const std::string dump = to_crlf(packet::format_hex_dump(pkt.bytes()));
        SetWindowTextA(hex_view, dump.c_str());
    }

    void highlight_hex_range(size_t offset, size_t length) {
        if (selected_packet_row < 0 || static_cast<size_t>(selected_packet_row) >= visible_indices.size()) {
            return;
        }
        const auto& pkt = packets[visible_indices[static_cast<size_t>(selected_packet_row)]];
        const auto raw = pkt.bytes();
        if (offset >= raw.size() || length == 0) {
            return;
        }
        const size_t clamped_len = std::min(length, raw.size() - offset);
        std::ostringstream out;
        out << "Selected bytes [" << offset << ".." << (offset + clamped_len) << "] (" << clamped_len << " bytes):\n"
            << packet::format_hex_dump(raw.subspan(offset, clamped_len))
            << "\n\nFull packet (" << raw.size() << " bytes):\n"
            << packet::format_hex_dump(raw);
        const std::string crlf = to_crlf(out.str());
        SetWindowTextA(hex_view, crlf.c_str());
    }

    void refresh_proxy_history() {
        const auto fresh = http_proxy.history();
        if (fresh.size() == proxy_snapshot.size()) return;
        proxy_snapshot = fresh;
        ListView_DeleteAllItems(proxy_list);
        for (size_t i = 0; i < proxy_snapshot.size(); ++i) {
            const auto& ex = proxy_snapshot[i];
            const std::string id_str = std::to_string(ex.id);
            const std::string status_str = ex.has_response ? std::to_string(ex.response.status_code) : (ex.error.empty() ? "-" : "ERR");
            const std::string size_str = ex.has_response ? std::to_string(ex.response.body.size()) : "0";
            char ms_buf[32];
            std::snprintf(ms_buf, sizeof(ms_buf), "%.1f", ex.response.duration_ms);

            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = static_cast<int>(i);
            item.pszText = const_cast<char*>(id_str.c_str());
            ListView_InsertItem(proxy_list, &item);
            ListView_SetItemText(proxy_list, static_cast<int>(i), 1, const_cast<char*>(ex.request.method.c_str()));
            ListView_SetItemText(proxy_list, static_cast<int>(i), 2, const_cast<char*>(ex.request.host.c_str()));
            ListView_SetItemText(proxy_list, static_cast<int>(i), 3, const_cast<char*>(ex.request.path.c_str()));
            ListView_SetItemText(proxy_list, static_cast<int>(i), 4, const_cast<char*>(status_str.c_str()));
            ListView_SetItemText(proxy_list, static_cast<int>(i), 5, const_cast<char*>(size_str.c_str()));
            ListView_SetItemText(proxy_list, static_cast<int>(i), 6, ms_buf);
        }
    }

    void refresh_sitemap() {
        ListView_DeleteAllItems(sitemap_list);
        const auto entries = tools::build_sitemap(http_proxy.history(), active_scope);
        for (size_t i = 0; i < entries.size(); ++i) {
            const auto& e = entries[i];
            const std::string st = std::to_string(e.last_status);
            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = static_cast<int>(i);
            item.pszText = const_cast<char*>(e.host.c_str());
            ListView_InsertItem(sitemap_list, &item);
            ListView_SetItemText(sitemap_list, static_cast<int>(i), 1, const_cast<char*>(e.path.c_str()));
            ListView_SetItemText(sitemap_list, static_cast<int>(i), 2, const_cast<char*>(e.method.c_str()));
            ListView_SetItemText(sitemap_list, static_cast<int>(i), 3, const_cast<char*>(st.c_str()));
            ListView_SetItemText(sitemap_list, static_cast<int>(i), 4, const_cast<char*>(e.in_scope ? "yes" : "no"));
        }
    }

    void refresh_ws_history() {
        const auto fresh = http_proxy.ws_history();
        if (fresh.size() == ws_snapshot.size()) return;
        ws_snapshot = fresh;
        ListView_DeleteAllItems(ws_list);
        for (size_t i = 0; i < ws_snapshot.size(); ++i) {
            const auto& m = ws_snapshot[i];
            const std::string id_s = std::to_string(m.id);
            const std::string conn_s = std::to_string(m.connection_id);
            const std::string len_s = std::to_string(m.payload.size());
            std::string preview;
            if (m.opcode == 1) {
                preview.assign(reinterpret_cast<const char*>(m.payload.data()), std::min<size_t>(m.payload.size(), 64));
            } else {
                preview = "[binary " + len_s + " bytes]";
            }
            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = static_cast<int>(i);
            item.pszText = const_cast<char*>(id_s.c_str());
            ListView_InsertItem(ws_list, &item);
            ListView_SetItemText(ws_list, static_cast<int>(i), 1, const_cast<char*>(conn_s.c_str()));
            ListView_SetItemText(ws_list, static_cast<int>(i), 2, const_cast<char*>(m.client_to_server ? "C -> S" : "S -> C"));
            ListView_SetItemText(ws_list, static_cast<int>(i), 3, const_cast<char*>(http::ws_opcode_label(m.opcode)));
            ListView_SetItemText(ws_list, static_cast<int>(i), 4, const_cast<char*>(len_s.c_str()));
            ListView_SetItemText(ws_list, static_cast<int>(i), 5, const_cast<char*>(preview.c_str()));
        }
    }

    void refresh_statistics_tab() {
        const auto stats = analysis::compute_statistics(packets);
        ListView_DeleteAllItems(stats_list);
        int row = 0;
        for (const auto& c : stats.conversations) {
            const std::string pkts = std::to_string(c.packets);
            const std::string bytes = std::to_string(c.bytes);
            char dur[32];
            std::snprintf(dur, sizeof(dur), "%.3f", c.duration_seconds);
            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = row;
            item.pszText = const_cast<char*>(c.endpoint_a.c_str());
            ListView_InsertItem(stats_list, &item);
            ListView_SetItemText(stats_list, row, 1, const_cast<char*>(c.endpoint_b.c_str()));
            ListView_SetItemText(stats_list, row, 2, const_cast<char*>(c.protocol.c_str()));
            ListView_SetItemText(stats_list, row, 3, const_cast<char*>(pkts.c_str()));
            ListView_SetItemText(stats_list, row, 4, const_cast<char*>(bytes.c_str()));
            ListView_SetItemText(stats_list, row, 5, dur);
            ++row;
        }

        std::ostringstream out;
        out << "=== Protocol Hierarchy ===\n";
        for (const auto& [proto, cnt] : stats.protocol_counts) {
            out << "  " << proto << ": " << cnt << " packets\n";
        }
        out << "\n=== Packet Rate Over Time (packets/sec) ===\n";
        size_t max_p = 1;
        for (const auto& tb : stats.rate_series) max_p = std::max(max_p, tb.packets);
        for (const auto& tb : stats.rate_series) {
            const size_t bars = (tb.packets * 30) / max_p;
            out << "  t=" << tb.second << " | " << std::string(std::max<size_t>(1, bars), '#')
                << " " << tb.packets << " pkts (" << tb.bytes << " B)\n";
        }
        out << "\n=== Flow Sequence Diagram (first 30 packets) ===\n";
        const size_t seq_n = std::min<size_t>(packets.size(), 30);
        for (size_t i = 0; i < seq_n; ++i) {
            const auto& p = packets[i];
            out << "  #" << p.id << "  " << p.source_endpoint << " ---> " << p.destination_endpoint
                << "  [" << p.top_protocol << "] " << p.info << "\n";
        }
        SetWindowTextA(stats_chart, to_crlf(out.str()).c_str());
    }

    void update_tab_visibility() {
        auto show = [](HWND h, bool vis) { ShowWindow(h, vis ? SW_SHOW : SW_HIDE); };
        const bool t0 = (active_tab == 0);
        show(filter_edit, t0); show(filter_apply, t0); show(filter_clear, t0);
        show(cap_iface, t0); show(cap_bpf, t0); show(cap_promisc, t0);
        show(cap_start, t0); show(cap_pause, t0); show(cap_stop, t0);
        show(packet_list, t0); show(detail_tree, t0); show(hex_view, t0);

        const bool t1 = (active_tab == 1);
        show(proxy_host, t1); show(proxy_port, t1); show(proxy_toggle, t1);
        show(proxy_intercept, t1); show(proxy_intercept_resp, t1); show(proxy_mitm, t1);
        show(proxy_forward, t1); show(proxy_drop, t1); show(proxy_send_rep, t1);
        show(proxy_clear, t1); show(proxy_list, t1); show(proxy_detail, t1);

        const bool t2 = (active_tab == 2);
        show(rep_host, t2); show(rep_port, t2); show(rep_send, t2);
        show(rep_req, t2); show(rep_resp, t2);

        const bool t3 = (active_tab == 3);
        show(int_host, t3); show(int_port, t3); show(int_confirm, t3); show(int_run, t3);
        show(int_tmpl, t3); show(int_payloads, t3); show(int_results, t3);

        const bool t4 = (active_tab == 4);
        show(dec_op, t4); show(dec_apply, t4); show(dec_in, t4); show(dec_out, t4);

        const bool t5 = (active_tab == 5);
        show(cmp_lines, t5); show(cmp_bytes, t5);
        show(cmp_left, t5); show(cmp_right, t5); show(cmp_out, t5);

        const bool t6 = (active_tab == 6);
        show(scope_host, t6); show(scope_path, t6); show(scope_add_inc, t6);
        show(scope_add_exc, t6); show(scope_clear, t6); show(sitemap_refresh, t6);
        show(sitemap_list, t6);

        const bool t7 = (active_tab == 7);
        show(scan_run, t7); show(scan_active, t7); show(scan_list, t7);

        const bool t8 = (active_tab == 8);
        show(ws_clear, t8); show(ws_list, t8); show(ws_detail, t8);

        const bool t9 = (active_tab == 9);
        show(stats_refresh, t9); show(stats_list, t9); show(stats_chart, t9);
    }

    void layout(int width, int height) {
        SendMessageA(status, WM_SIZE, 0, 0);
        RECT st_rc{};
        GetWindowRect(status, &st_rc);
        const int st_h = st_rc.bottom - st_rc.top;

        MoveWindow(tab, 4, 4, width - 8, height - st_h - 8, TRUE);
        RECT page{4, 4, width - 4, height - st_h - 4};
        TabCtrl_AdjustRect(tab, FALSE, &page);
        const int x = page.left + 4;
        const int y = page.top + 4;
        const int w = page.right - page.left - 8;
        const int h = page.bottom - page.top - 8;
        const int body_y = y + 30;
        const int body_h = h - 30;
        const int top_h = (body_h * 45) / 100;
        const int bot_h = body_h - top_h - 6;

        MoveWindow(filter_edit, x, y, w - 160, 24, TRUE);
        MoveWindow(filter_apply, x + w - 154, y, 74, 24, TRUE);
        MoveWindow(filter_clear, x + w - 74, y, 74, 24, TRUE);
        const int cap_y = y + 28;
        MoveWindow(cap_iface, x, cap_y, 240, 220, TRUE);
        MoveWindow(cap_bpf, x + 246, cap_y, 200, 24, TRUE);
        MoveWindow(cap_promisc, x + 452, cap_y, 92, 24, TRUE);
        MoveWindow(cap_start, x + 550, cap_y, 70, 24, TRUE);
        MoveWindow(cap_pause, x + 624, cap_y, 70, 24, TRUE);
        MoveWindow(cap_stop, x + 698, cap_y, 70, 24, TRUE);

        const int cap_body_y = cap_y + 30;
        const int cap_body_h = std::max(80, h - 58);
        const int cap_top_h = (cap_body_h * std::clamp(split_percent, 20, 80)) / 100;
        const int cap_bot_h = std::max(40, cap_body_h - cap_top_h - 6);
        splitter_y = cap_body_y + cap_top_h + 3;
        MoveWindow(packet_list, x, cap_body_y, w, cap_top_h, TRUE);
        MoveWindow(detail_tree, x, cap_body_y + cap_top_h + 6, w / 2 - 3, cap_bot_h, TRUE);
        MoveWindow(hex_view, x + w / 2 + 3, cap_body_y + cap_top_h + 6, w - (w / 2 + 3), cap_bot_h, TRUE);

        MoveWindow(proxy_host, x, y, 100, 24, TRUE);
        MoveWindow(proxy_port, x + 104, y, 56, 24, TRUE);
        MoveWindow(proxy_toggle, x + 164, y, 92, 24, TRUE);
        MoveWindow(proxy_intercept, x + 260, y, 86, 24, TRUE);
        MoveWindow(proxy_intercept_resp, x + 350, y, 94, 24, TRUE);
        MoveWindow(proxy_mitm, x + 448, y, 96, 24, TRUE);
        MoveWindow(proxy_forward, x + 548, y, 66, 24, TRUE);
        MoveWindow(proxy_drop, x + 618, y, 54, 24, TRUE);
        MoveWindow(proxy_send_rep, x + 676, y, 114, 24, TRUE);
        MoveWindow(proxy_clear, x + 794, y, 56, 24, TRUE);
        MoveWindow(proxy_list, x, body_y, w, top_h, TRUE);
        MoveWindow(proxy_detail, x, body_y + top_h + 6, w, bot_h, TRUE);

        MoveWindow(rep_host, x, y, 200, 24, TRUE);
        MoveWindow(rep_port, x + 206, y, 64, 24, TRUE);
        MoveWindow(rep_send, x + 276, y, 90, 24, TRUE);
        MoveWindow(rep_req, x, body_y, w / 2 - 3, body_h, TRUE);
        MoveWindow(rep_resp, x + w / 2 + 3, body_y, w - (w / 2 + 3), body_h, TRUE);

        MoveWindow(int_host, x, y, 160, 24, TRUE);
        MoveWindow(int_port, x + 166, y, 60, 24, TRUE);
        MoveWindow(int_confirm, x + 234, y, 240, 24, TRUE);
        MoveWindow(int_run, x + 480, y, 120, 24, TRUE);
        MoveWindow(int_tmpl, x, body_y, (w * 2) / 3 - 3, top_h, TRUE);
        MoveWindow(int_payloads, x + (w * 2) / 3 + 3, body_y, w - ((w * 2) / 3 + 3), top_h, TRUE);
        MoveWindow(int_results, x, body_y + top_h + 6, w, bot_h, TRUE);

        MoveWindow(dec_op, x, y, 240, 260, TRUE);
        MoveWindow(dec_apply, x + 248, y, 90, 24, TRUE);
        MoveWindow(dec_in, x, body_y, w, body_h / 2 - 3, TRUE);
        MoveWindow(dec_out, x, body_y + body_h / 2 + 3, w, body_h - (body_h / 2 + 3), TRUE);

        MoveWindow(cmp_lines, x, y, 120, 24, TRUE);
        MoveWindow(cmp_bytes, x + 126, y, 120, 24, TRUE);
        MoveWindow(cmp_left, x, body_y, w / 2 - 3, top_h, TRUE);
        MoveWindow(cmp_right, x + w / 2 + 3, body_y, w - (w / 2 + 3), top_h, TRUE);
        MoveWindow(cmp_out, x, body_y + top_h + 6, w, bot_h, TRUE);

        MoveWindow(scope_host, x, y, 180, 24, TRUE);
        MoveWindow(scope_path, x + 186, y, 140, 24, TRUE);
        MoveWindow(scope_add_inc, x + 332, y, 96, 24, TRUE);
        MoveWindow(scope_add_exc, x + 434, y, 96, 24, TRUE);
        MoveWindow(scope_clear, x + 536, y, 90, 24, TRUE);
        MoveWindow(sitemap_refresh, x + 632, y, 120, 24, TRUE);
        MoveWindow(sitemap_list, x, body_y, w, body_h, TRUE);

        MoveWindow(scan_run, x, y, 190, 24, TRUE);
        MoveWindow(scan_active, x + 198, y, 220, 24, TRUE);
        MoveWindow(scan_list, x, body_y, w, body_h, TRUE);

        MoveWindow(ws_clear, x, y, 120, 24, TRUE);
        MoveWindow(ws_list, x, body_y, w, top_h, TRUE);
        MoveWindow(ws_detail, x, body_y + top_h + 6, w, bot_h, TRUE);

        MoveWindow(stats_refresh, x, y, 160, 24, TRUE);
        MoveWindow(stats_list, x, body_y, w, top_h, TRUE);
        MoveWindow(stats_chart, x, body_y + top_h + 6, w, bot_h, TRUE);
    }
};

void open_capture_dialog(AppState& state) {
    char path_buf[MAX_PATH] = {};
    OPENFILENAMEA ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = state.main_hwnd;
    ofn.lpstrFilter = "Capture Files (*.pcap;*.pcapng)\0*.pcap;*.pcapng\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = path_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameA(&ofn)) return;

    state.packets.clear();
    const auto summary = capture::read_capture_file(path_buf, [&](packet::Packet&& pkt) {
        state.packets.push_back(std::move(pkt));
        return true;
    });
    for (const auto& [pid, comment] : summary.packet_comments) {
        state.annotations[pid].comment = comment;
    }
    if (!summary.error.empty()) {
        MessageBoxA(state.main_hwnd, summary.error.c_str(), "Capture Read Warning", MB_ICONWARNING | MB_OK);
    }
    state.current_capture_path = path_buf;
    state.refresh_packet_list();
}

void export_capture_dialog(AppState& state, bool pcapng) {
    char path_buf[MAX_PATH] = {};
    OPENFILENAMEA ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = state.main_hwnd;
    ofn.lpstrFilter = pcapng ? "PCAPNG Files (*.pcapng)\0*.pcapng\0" : "PCAP Files (*.pcap)\0*.pcap\0";
    ofn.lpstrDefExt = pcapng ? "pcapng" : "pcap";
    ofn.lpstrFile = path_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;
    if (!GetSaveFileNameA(&ofn)) return;

    std::vector<packet::Packet> selected;
    selected.reserve(state.visible_indices.size());
    for (size_t idx : state.visible_indices) selected.push_back(state.packets[idx]);

    const auto res = pcapng ? capture::write_pcapng_file(path_buf, selected)
                            : capture::write_pcap_file(path_buf, selected);
    if (!res.ok) {
        MessageBoxA(state.main_hwnd, res.error.c_str(), "Export Failed", MB_ICONERROR | MB_OK);
        return;
    }
    std::string msg = "Exported " + std::to_string(res.packets_written) + " packets.";
    for (const auto& w : res.warnings) msg += "\nWarning: " + w;
    MessageBoxA(state.main_hwnd, msg.c_str(), "Export Complete", MB_ICONINFORMATION | MB_OK);
}

void run_decoder_action(AppState& state) {
    const int sel = static_cast<int>(SendMessageA(state.dec_op, CB_GETCURSEL, 0, 0));
    const std::string input = get_window_text(state.dec_in);
    std::string output;
    std::string err;

    switch (sel) {
    case 0: output = tools::url_encode(input); break;
    case 1: if (!tools::url_decode(input, output, err)) output = "Error: " + err; break;
    case 2: output = tools::base64_encode(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(input.data()), input.size())); break;
    case 3: {
        std::vector<uint8_t> bytes;
        if (tools::base64_decode(input, bytes, err)) output.assign(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        else output = "Error: " + err;
        break;
    }
    case 4: output = tools::hex_encode(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(input.data()), input.size())); break;
    case 5: {
        std::vector<uint8_t> bytes;
        if (tools::hex_decode(input, bytes, err)) output.assign(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        else output = "Error: " + err;
        break;
    }
    case 6: output = tools::html_encode(input); break;
    case 7: output = tools::html_decode(input); break;
    case 8: output = tools::json_pretty(input); break;
    case 9: output = tools::json_minify(input); break;
    case 10: {
        const auto jwt = tools::inspect_jwt(input);
        if (!jwt.valid_structure) output = "Error: " + jwt.error;
        else output = "Header:\n" + tools::json_pretty(jwt.header_json) + "\n\nPayload:\n" +
                      tools::json_pretty(jwt.payload_json) + "\n\nSignature (UNVERIFIED): " + jwt.signature_b64;
        break;
    }
    case 11: {
        std::vector<uint8_t> gz;
        if (tools::gzip_compress(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(input.data()), input.size()), gz, err))
            output = tools::hex_encode(gz);
        else output = "Error: " + err;
        break;
    }
    case 12: {
        std::vector<uint8_t> raw, plain;
        if (!tools::hex_decode(input, raw, err)) output = "Error: " + err;
        else if (!tools::gzip_decompress(raw, plain, err)) output = "Error: " + err;
        else output.assign(reinterpret_cast<const char*>(plain.data()), plain.size());
        break;
    }
    default: break;
    }

    SetWindowTextA(state.dec_out, to_crlf(output).c_str());
}

void run_comparer_action(AppState& state, bool by_bytes) {
    const std::string left = get_window_text(state.cmp_left);
    const std::string right = get_window_text(state.cmp_right);
    const auto diff = by_bytes
                          ? tools::diff_bytes(
                                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(left.data()), left.size()),
                                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(right.data()), right.size()))
                          : tools::diff_lines(left, right);

    std::ostringstream out;
    out << "Left: " << diff.left_size << " B | Right: " << diff.right_size
        << " B | Added: " << diff.additions << " | Removed: " << diff.removals
        << " | Changed: " << diff.changes << "\n\n";
    for (const auto& e : diff.entries) {
        if (e.kind == tools::DiffKind::equal) continue;
        if (e.kind == tools::DiffKind::added) out << "+ [" << e.right_index << "] " << e.right_text << "\n";
        else if (e.kind == tools::DiffKind::removed) out << "- [" << e.left_index << "] " << e.left_text << "\n";
        else if (e.kind == tools::DiffKind::changed) out << "~ [" << e.left_index << "] " << e.left_text << " ==> " << e.right_text << "\n";
    }
    SetWindowTextA(state.cmp_out, to_crlf(out.str()).c_str());
}

void run_intruder_action(AppState& state) {
    tools::IntruderConfig cfg;
    cfg.request_template = get_window_text(state.int_tmpl);
    cfg.host = get_window_text(state.int_host);
    try {
        cfg.port = static_cast<uint16_t>(std::stoul(get_window_text(state.int_port)));
    } catch (const std::exception&) {
        cfg.port = 80;
    }
    cfg.operator_confirmed = SendMessageA(state.int_confirm, BM_GETCHECK, 0, 0) == BST_CHECKED;

    std::vector<std::string> list;
    std::istringstream ps(get_window_text(state.int_payloads));
    std::string line;
    while (std::getline(ps, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) list.push_back(line);
    }
    if (!list.empty()) cfg.payload_sets.push_back(std::move(list));

    std::atomic<bool> cancel{false};
    const auto run = tools::run_intruder(cfg, state.active_scope, cancel);
    if (!run.ok) {
        MessageBoxA(state.main_hwnd, run.error.c_str(), "Intruder Blocked", MB_ICONWARNING | MB_OK);
        return;
    }

    ListView_DeleteAllItems(state.int_results);
    for (size_t i = 0; i < run.items.size(); ++i) {
        const auto& r = run.items[i];
        const std::string idx_s = std::to_string(r.index + 1);
        const std::string pay_s = r.payloads.empty() ? "" : r.payloads.front();
        const std::string st_s = r.error.empty() ? std::to_string(r.status_code) : ("ERR: " + r.error);
        const std::string len_s = std::to_string(r.response_length);
        char ms_buf[32];
        std::snprintf(ms_buf, sizeof(ms_buf), "%.1f", r.duration_ms);

        LVITEMA item{};
        item.mask = LVIF_TEXT;
        item.iItem = static_cast<int>(i);
        item.pszText = const_cast<char*>(idx_s.c_str());
        ListView_InsertItem(state.int_results, &item);
        ListView_SetItemText(state.int_results, static_cast<int>(i), 1, const_cast<char*>(pay_s.c_str()));
        ListView_SetItemText(state.int_results, static_cast<int>(i), 2, const_cast<char*>(st_s.c_str()));
        ListView_SetItemText(state.int_results, static_cast<int>(i), 3, const_cast<char*>(len_s.c_str()));
        ListView_SetItemText(state.int_results, static_cast<int>(i), 4, ms_buf);
    }
}

void run_passive_scan(AppState& state) {
    ListView_DeleteAllItems(state.scan_list);
    int row = 0;
    for (const auto& ex : state.http_proxy.history()) {
        for (const auto& f : tools::scan_passive(ex)) {
            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = row;
            item.pszText = const_cast<char*>(f.id.c_str());
            ListView_InsertItem(state.scan_list, &item);
            ListView_SetItemText(state.scan_list, row, 1, const_cast<char*>(tools::severity_name(f.severity)));
            ListView_SetItemText(state.scan_list, row, 2, const_cast<char*>(f.confidence.c_str()));
            ListView_SetItemText(state.scan_list, row, 3, const_cast<char*>(f.host.c_str()));
            ListView_SetItemText(state.scan_list, row, 4, const_cast<char*>(f.path.c_str()));
            ListView_SetItemText(state.scan_list, row, 5, const_cast<char*>(f.title.c_str()));
            ListView_SetItemText(state.scan_list, row, 6, const_cast<char*>(f.evidence.c_str()));
            ++row;
        }
    }
}

void run_active_scan_ui(AppState& state) {
    if (state.active_scope.empty()) {
        MessageBoxA(state.main_hwnd, "Configure an allowed scope in the Sitemap & Scope tab before running active checks.",
                    "Scope Required", MB_ICONWARNING | MB_OK);
        return;
    }
    const int confirm = MessageBoxA(
        state.main_hwnd,
        "Run non-destructive active checks (OPTIONS + CORS origin check) against in-scope proxy targets?",
        "Confirm Active Scan",
        MB_YESNO | MB_ICONQUESTION);
    if (confirm != IDYES) return;

    tools::ActiveScanConfig cfg;
    cfg.operator_confirmed = true;
    std::atomic<bool> cancel{false};

    int row = ListView_GetItemCount(state.scan_list);
    for (const auto& ex : state.http_proxy.history()) {
        if (!state.active_scope.is_in_scope(ex.request.host, ex.request.path)) continue;
        const auto res = tools::run_active_scan(ex.request, cfg, state.active_scope, cancel);
        for (const auto& af : res.findings) {
            const auto& f = af.finding;
            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = row;
            item.pszText = const_cast<char*>(f.id.c_str());
            ListView_InsertItem(state.scan_list, &item);
            ListView_SetItemText(state.scan_list, row, 1, const_cast<char*>(tools::severity_name(f.severity)));
            ListView_SetItemText(state.scan_list, row, 2, const_cast<char*>(f.confidence.c_str()));
            ListView_SetItemText(state.scan_list, row, 3, const_cast<char*>(f.host.c_str()));
            ListView_SetItemText(state.scan_list, row, 4, const_cast<char*>(f.path.c_str()));
            ListView_SetItemText(state.scan_list, row, 5, const_cast<char*>(f.title.c_str()));
            ListView_SetItemText(state.scan_list, row, 6, const_cast<char*>(f.evidence.c_str()));
            ++row;
        }
    }
}

LRESULT CALLBACK main_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* state = reinterpret_cast<AppState*>(GetWindowLongPtrA(hwnd, GWLP_USERDATA));

    switch (msg) {
    case WM_CREATE: {
        auto* cs = reinterpret_cast<CREATESTRUCTA*>(lp);
        state = reinterpret_cast<AppState*>(cs->lpCreateParams);
        SetWindowLongPtrA(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
        state->main_hwnd = hwnd;

        state->ui_font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
        state->mono_font = CreateFontA(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                       ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                       DEFAULT_QUALITY, FIXED_PITCH | FF_MODERN, "Consolas");
        auto set_font = [&](HWND h, bool mono = false) {
            SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(mono ? state->mono_font : state->ui_font), TRUE);
        };

        state->tab = CreateWindowExA(0, WC_TABCONTROLA, "", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                                     0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlTab), cs->hInstance, nullptr);
        set_font(state->tab);
        const char* tab_names[] = {
            "Capture", "Proxy", "Repeater", "Intruder", "Decoder",
            "Comparer", "Sitemap & Scope", "Scanner", "WebSockets", "Statistics"};
        for (int i = 0; i < 10; ++i) {
            TCITEMA ti{};
            ti.mask = TCIF_TEXT;
            ti.pszText = const_cast<char*>(tab_names[i]);
            TabCtrl_InsertItem(state->tab, i, &ti);
        }

        state->status = CreateWindowExA(0, STATUSCLASSNAMEA, "", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                                        0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(kCtrlStatus), cs->hInstance, nullptr);

        state->filter_edit = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 100, 24, hwnd, reinterpret_cast<HMENU>(kCtrlFilterEdit), cs->hInstance, nullptr);
        state->filter_apply = CreateWindowExA(0, "BUTTON", "Apply", WS_CHILD, 0, 0, 74, 24, hwnd, reinterpret_cast<HMENU>(kCtrlFilterApply), cs->hInstance, nullptr);
        state->filter_clear = CreateWindowExA(0, "BUTTON", "Clear", WS_CHILD, 0, 0, 74, 24, hwnd, reinterpret_cast<HMENU>(kCtrlFilterClear), cs->hInstance, nullptr);
        state->cap_iface = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL, 0, 0, 240, 220, hwnd, reinterpret_cast<HMENU>(kCtrlCapIface), cs->hInstance, nullptr);
        {
            std::string if_err;
            state->cached_ifaces = capture::LiveCapture::enumerate_interfaces(if_err);
            for (const auto& iface : state->cached_ifaces) {
                const std::string label = iface.description.empty() ? iface.name : (iface.description + " (" + iface.name + ")");
                SendMessageA(state->cap_iface, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
            }
            if (!state->cached_ifaces.empty()) SendMessageA(state->cap_iface, CB_SETCURSEL, 0, 0);
        }
        state->cap_bpf = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 200, 24, hwnd, reinterpret_cast<HMENU>(kCtrlCapBpf), cs->hInstance, nullptr);
        state->cap_promisc = CreateWindowExA(0, "BUTTON", "Promiscuous", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 92, 24, hwnd, reinterpret_cast<HMENU>(kCtrlCapPromisc), cs->hInstance, nullptr);
        state->cap_start = CreateWindowExA(0, "BUTTON", "Capture", WS_CHILD, 0, 0, 70, 24, hwnd, reinterpret_cast<HMENU>(kCtrlCapStart), cs->hInstance, nullptr);
        state->cap_pause = CreateWindowExA(0, "BUTTON", "Pause", WS_CHILD, 0, 0, 70, 24, hwnd, reinterpret_cast<HMENU>(kCtrlCapPause), cs->hInstance, nullptr);
        state->cap_stop = CreateWindowExA(0, "BUTTON", "Stop", WS_CHILD, 0, 0, 70, 24, hwnd, reinterpret_cast<HMENU>(kCtrlCapStop), cs->hInstance, nullptr);
        set_font(state->cap_iface); set_font(state->cap_bpf); set_font(state->cap_promisc);
        set_font(state->cap_start); set_font(state->cap_pause); set_font(state->cap_stop);
        state->packet_list = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "", WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlPacketList), cs->hInstance, nullptr);
        ListView_SetExtendedListViewStyle(state->packet_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        add_lv_column(state->packet_list, 0, "No.", 55);
        add_lv_column(state->packet_list, 1, "Time", 90);
        add_lv_column(state->packet_list, 2, "Source", 150);
        add_lv_column(state->packet_list, 3, "Destination", 150);
        add_lv_column(state->packet_list, 4, "Protocol", 75);
        add_lv_column(state->packet_list, 5, "Length", 65);
        add_lv_column(state->packet_list, 6, "Info", 380);
        state->detail_tree = CreateWindowExA(WS_EX_CLIENTEDGE, WC_TREEVIEWA, "", WS_CHILD | TVS_HASLINES | TVS_LINESATROOT | TVS_HASBUTTONS, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlDetailTree), cs->hInstance, nullptr);
        state->hex_view = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlHexView), cs->hInstance, nullptr);
        set_font(state->filter_edit); set_font(state->filter_apply); set_font(state->filter_clear);
        set_font(state->packet_list); set_font(state->detail_tree); set_font(state->hex_view, true);

        state->proxy_host = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "127.0.0.1", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 100, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyHost), cs->hInstance, nullptr);
        state->proxy_port = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "8080", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 56, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyPort), cs->hInstance, nullptr);
        state->proxy_toggle = CreateWindowExA(0, "BUTTON", "Start Proxy", WS_CHILD, 0, 0, 92, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyToggle), cs->hInstance, nullptr);
        state->proxy_intercept = CreateWindowExA(0, "BUTTON", "Intercept Req", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 86, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyIntercept), cs->hInstance, nullptr);
        state->proxy_intercept_resp = CreateWindowExA(0, "BUTTON", "Intercept Resp", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 94, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyInterceptResp), cs->hInstance, nullptr);
        state->proxy_mitm = CreateWindowExA(0, "BUTTON", "HTTPS MITM", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 96, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyMitm), cs->hInstance, nullptr);
        state->proxy_forward = CreateWindowExA(0, "BUTTON", "Forward", WS_CHILD, 0, 0, 66, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyForward), cs->hInstance, nullptr);
        state->proxy_drop = CreateWindowExA(0, "BUTTON", "Drop", WS_CHILD, 0, 0, 54, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyDrop), cs->hInstance, nullptr);
        state->proxy_send_rep = CreateWindowExA(0, "BUTTON", "Send to Repeater", WS_CHILD, 0, 0, 114, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxySendRepeater), cs->hInstance, nullptr);
        state->proxy_clear = CreateWindowExA(0, "BUTTON", "Clear", WS_CHILD, 0, 0, 56, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyClear), cs->hInstance, nullptr);
        state->proxy_list = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "", WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlProxyList), cs->hInstance, nullptr);
        ListView_SetExtendedListViewStyle(state->proxy_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        add_lv_column(state->proxy_list, 0, "#", 50);
        add_lv_column(state->proxy_list, 1, "Method", 70);
        add_lv_column(state->proxy_list, 2, "Host", 180);
        add_lv_column(state->proxy_list, 3, "Path", 260);
        add_lv_column(state->proxy_list, 4, "Status", 65);
        add_lv_column(state->proxy_list, 5, "Bytes", 75);
        add_lv_column(state->proxy_list, 6, "Time (ms)", 80);
        state->proxy_detail = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlProxyDetail), cs->hInstance, nullptr);
        set_font(state->proxy_host); set_font(state->proxy_port); set_font(state->proxy_toggle);
        set_font(state->proxy_intercept); set_font(state->proxy_intercept_resp); set_font(state->proxy_mitm);
        set_font(state->proxy_forward); set_font(state->proxy_drop); set_font(state->proxy_send_rep);
        set_font(state->proxy_clear); set_font(state->proxy_list); set_font(state->proxy_detail, true);

        state->rep_host = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "127.0.0.1", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 200, 24, hwnd, reinterpret_cast<HMENU>(kCtrlRepHost), cs->hInstance, nullptr);
        state->rep_port = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "80", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 64, 24, hwnd, reinterpret_cast<HMENU>(kCtrlRepPort), cs->hInstance, nullptr);
        state->rep_send = CreateWindowExA(0, "BUTTON", "Send", WS_CHILD, 0, 0, 90, 24, hwnd, reinterpret_cast<HMENU>(kCtrlRepSend), cs->hInstance, nullptr);
        state->rep_req = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlRepReq), cs->hInstance, nullptr);
        state->rep_resp = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlRepResp), cs->hInstance, nullptr);
        set_font(state->rep_host); set_font(state->rep_port); set_font(state->rep_send);
        set_font(state->rep_req, true); set_font(state->rep_resp, true);

        state->int_host = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "127.0.0.1", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 160, 24, hwnd, reinterpret_cast<HMENU>(kCtrlIntHost), cs->hInstance, nullptr);
        state->int_port = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "80", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 60, 24, hwnd, reinterpret_cast<HMENU>(kCtrlIntPort), cs->hInstance, nullptr);
        state->int_confirm = CreateWindowExA(0, "BUTTON", "Confirm target is authorized & in scope", WS_CHILD | BS_AUTOCHECKBOX, 0, 0, 240, 24, hwnd, reinterpret_cast<HMENU>(kCtrlIntConfirm), cs->hInstance, nullptr);
        state->int_run = CreateWindowExA(0, "BUTTON", "Run Intruder", WS_CHILD, 0, 0, 120, 24, hwnd, reinterpret_cast<HMENU>(kCtrlIntRun), cs->hInstance, nullptr);
        state->int_tmpl = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "GET /item?id=@@1@@ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlIntTmpl), cs->hInstance, nullptr);
        state->int_payloads = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "1\r\n2\r\n3\r\n", WS_CHILD | ES_MULTILINE | WS_VSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlIntPayloads), cs->hInstance, nullptr);
        state->int_results = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "", WS_CHILD | LVS_REPORT | LVS_SINGLESEL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlIntResults), cs->hInstance, nullptr);
        ListView_SetExtendedListViewStyle(state->int_results, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        add_lv_column(state->int_results, 0, "#", 50);
        add_lv_column(state->int_results, 1, "Payload", 180);
        add_lv_column(state->int_results, 2, "Status", 120);
        add_lv_column(state->int_results, 3, "Bytes", 80);
        add_lv_column(state->int_results, 4, "Time (ms)", 90);
        set_font(state->int_host); set_font(state->int_port); set_font(state->int_confirm); set_font(state->int_run);
        set_font(state->int_tmpl, true); set_font(state->int_payloads, true); set_font(state->int_results);

        state->dec_op = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL, 0, 0, 240, 260, hwnd, reinterpret_cast<HMENU>(kCtrlDecOp), cs->hInstance, nullptr);
        const char* dec_ops[] = {
            "URL Encode", "URL Decode", "Base64 Encode", "Base64 Decode",
            "Hex Encode", "Hex Decode", "HTML Encode", "HTML Decode",
            "JSON Pretty", "JSON Minify", "Inspect JWT",
            "Gzip Compress (Hex)", "Gzip Decompress (Hex)"};
        for (const char* op : dec_ops) SendMessageA(state->dec_op, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(op));
        SendMessageA(state->dec_op, CB_SETCURSEL, 0, 0);
        state->dec_apply = CreateWindowExA(0, "BUTTON", "Apply", WS_CHILD, 0, 0, 90, 24, hwnd, reinterpret_cast<HMENU>(kCtrlDecApply), cs->hInstance, nullptr);
        state->dec_in = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlDecIn), cs->hInstance, nullptr);
        state->dec_out = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlDecOut), cs->hInstance, nullptr);
        set_font(state->dec_op); set_font(state->dec_apply); set_font(state->dec_in, true); set_font(state->dec_out, true);

        state->cmp_lines = CreateWindowExA(0, "BUTTON", "Compare Lines", WS_CHILD, 0, 0, 120, 24, hwnd, reinterpret_cast<HMENU>(kCtrlCmpLines), cs->hInstance, nullptr);
        state->cmp_bytes = CreateWindowExA(0, "BUTTON", "Compare Bytes", WS_CHILD, 0, 0, 120, 24, hwnd, reinterpret_cast<HMENU>(kCtrlCmpBytes), cs->hInstance, nullptr);
        state->cmp_left = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlCmpLeft), cs->hInstance, nullptr);
        state->cmp_right = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlCmpRight), cs->hInstance, nullptr);
        state->cmp_out = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlCmpOut), cs->hInstance, nullptr);
        set_font(state->cmp_lines); set_font(state->cmp_bytes); set_font(state->cmp_left, true); set_font(state->cmp_right, true); set_font(state->cmp_out, true);

        state->scope_host = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "127.0.0.1", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 180, 24, hwnd, reinterpret_cast<HMENU>(kCtrlScopeHost), cs->hInstance, nullptr);
        state->scope_path = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "/", WS_CHILD | ES_AUTOHSCROLL, 0, 0, 140, 24, hwnd, reinterpret_cast<HMENU>(kCtrlScopePath), cs->hInstance, nullptr);
        state->scope_add_inc = CreateWindowExA(0, "BUTTON", "Add Include", WS_CHILD, 0, 0, 96, 24, hwnd, reinterpret_cast<HMENU>(kCtrlScopeAddInc), cs->hInstance, nullptr);
        state->scope_add_exc = CreateWindowExA(0, "BUTTON", "Add Exclude", WS_CHILD, 0, 0, 96, 24, hwnd, reinterpret_cast<HMENU>(kCtrlScopeAddExc), cs->hInstance, nullptr);
        state->scope_clear = CreateWindowExA(0, "BUTTON", "Clear Scope", WS_CHILD, 0, 0, 90, 24, hwnd, reinterpret_cast<HMENU>(kCtrlScopeClear), cs->hInstance, nullptr);
        state->sitemap_refresh = CreateWindowExA(0, "BUTTON", "Refresh Sitemap", WS_CHILD, 0, 0, 120, 24, hwnd, reinterpret_cast<HMENU>(kCtrlSitemapRefresh), cs->hInstance, nullptr);
        state->sitemap_list = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "", WS_CHILD | LVS_REPORT | LVS_SINGLESEL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlSitemapList), cs->hInstance, nullptr);
        ListView_SetExtendedListViewStyle(state->sitemap_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        add_lv_column(state->sitemap_list, 0, "Host", 200);
        add_lv_column(state->sitemap_list, 1, "Path", 300);
        add_lv_column(state->sitemap_list, 2, "Method", 80);
        add_lv_column(state->sitemap_list, 3, "Last Status", 90);
        add_lv_column(state->sitemap_list, 4, "In Scope", 80);
        set_font(state->scope_host); set_font(state->scope_path); set_font(state->scope_add_inc);
        set_font(state->scope_add_exc); set_font(state->scope_clear); set_font(state->sitemap_refresh);
        set_font(state->sitemap_list);

        state->scan_run = CreateWindowExA(0, "BUTTON", "Scan Proxy History (Passive)", WS_CHILD, 0, 0, 190, 24, hwnd, reinterpret_cast<HMENU>(kCtrlScanRun), cs->hInstance, nullptr);
        state->scan_active = CreateWindowExA(0, "BUTTON", "Run Scoped Active Checks", WS_CHILD, 0, 0, 220, 24, hwnd, reinterpret_cast<HMENU>(kCtrlScanActive), cs->hInstance, nullptr);
        state->scan_list = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "", WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlScanList), cs->hInstance, nullptr);
        ListView_SetExtendedListViewStyle(state->scan_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        add_lv_column(state->scan_list, 0, "ID", 150);
        add_lv_column(state->scan_list, 1, "Severity", 70);
        add_lv_column(state->scan_list, 2, "Confidence", 80);
        add_lv_column(state->scan_list, 3, "Host", 150);
        add_lv_column(state->scan_list, 4, "Path", 160);
        add_lv_column(state->scan_list, 5, "Title", 220);
        add_lv_column(state->scan_list, 6, "Evidence", 260);
        set_font(state->scan_run); set_font(state->scan_active); set_font(state->scan_list);

        state->ws_clear = CreateWindowExA(0, "BUTTON", "Clear WS History", WS_CHILD, 0, 0, 120, 24, hwnd, reinterpret_cast<HMENU>(kCtrlWsClear), cs->hInstance, nullptr);
        state->ws_list = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "", WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlWsList), cs->hInstance, nullptr);
        ListView_SetExtendedListViewStyle(state->ws_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        add_lv_column(state->ws_list, 0, "#", 50);
        add_lv_column(state->ws_list, 1, "Conn", 60);
        add_lv_column(state->ws_list, 2, "Direction", 80);
        add_lv_column(state->ws_list, 3, "Opcode", 90);
        add_lv_column(state->ws_list, 4, "Bytes", 70);
        add_lv_column(state->ws_list, 5, "Preview", 420);
        state->ws_detail = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlWsDetail), cs->hInstance, nullptr);
        set_font(state->ws_clear); set_font(state->ws_list); set_font(state->ws_detail, true);

        state->stats_refresh = CreateWindowExA(0, "BUTTON", "Refresh Statistics", WS_CHILD, 0, 0, 160, 24, hwnd, reinterpret_cast<HMENU>(kCtrlStatsRefresh), cs->hInstance, nullptr);
        state->stats_list = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "", WS_CHILD | LVS_REPORT | LVS_SINGLESEL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlStatsList), cs->hInstance, nullptr);
        ListView_SetExtendedListViewStyle(state->stats_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        add_lv_column(state->stats_list, 0, "Endpoint A", 180);
        add_lv_column(state->stats_list, 1, "Endpoint B", 180);
        add_lv_column(state->stats_list, 2, "Protocol", 90);
        add_lv_column(state->stats_list, 3, "Packets", 80);
        add_lv_column(state->stats_list, 4, "Bytes", 90);
        add_lv_column(state->stats_list, 5, "Duration (s)", 95);
        state->stats_chart = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, 0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlStatsChart), cs->hInstance, nullptr);
        set_font(state->stats_refresh); set_font(state->stats_list); set_font(state->stats_chart, true);

        state->update_tab_visibility();
        state->set_status("Ready");
        SetTimer(hwnd, kTimerPoll, 200, nullptr);
        return 0;
    }

    case WM_SIZE:
        if (state) state->layout(LOWORD(lp), HIWORD(lp));
        return 0;

    case WM_SETCURSOR:
        if (state && state->active_tab == 0) {
            POINT pt{};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (std::abs(pt.y - state->splitter_y) <= 5) {
                SetCursor(LoadCursorA(nullptr, IDC_SIZENS));
                return TRUE;
            }
        }
        return DefWindowProcA(hwnd, msg, wp, lp);

    case WM_LBUTTONDOWN:
        if (state && state->active_tab == 0) {
            const int my = static_cast<int>(static_cast<short>(HIWORD(lp)));
            if (std::abs(my - state->splitter_y) <= 5) {
                state->dragging_splitter = true;
                SetCapture(hwnd);
                return 0;
            }
        }
        break;

    case WM_MOUSEMOVE:
        if (state && state->dragging_splitter) {
            RECT rc{};
            GetClientRect(hwnd, &rc);
            const int my = static_cast<int>(static_cast<short>(HIWORD(lp)));
            const int usable = std::max(100, static_cast<int>(rc.bottom) - 130);
            state->split_percent = std::clamp(((my - 95) * 100) / usable, 20, 80);
            state->layout(rc.right, rc.bottom);
            return 0;
        }
        break;

    case WM_LBUTTONUP:
        if (state && state->dragging_splitter) {
            state->dragging_splitter = false;
            ReleaseCapture();
            return 0;
        }
        break;

    case WM_TIMER:
        if (state && wp == kTimerPoll) {
            if (state->live_capture.running()) {
                auto batch = state->live_capture.drain_packets(256);
                if (!batch.empty()) {
                    for (auto& p : batch) state->packets.push_back(std::move(p));
                    state->refresh_packet_list();
                }
            }
            if (state->http_proxy.running()) {
                state->refresh_proxy_history();
                state->refresh_ws_history();
                const auto pending = state->http_proxy.pending_intercepts();
                if (!pending.empty() && state->active_intercept_id != pending.front().id) {
                    state->active_intercept_id = pending.front().id;
                    state->active_intercept_is_resp = pending.front().is_response;
                    const auto raw = pending.front().is_response
                                         ? http::serialize_http_response(pending.front().response)
                                         : http::serialize_http_request(pending.front().request, false);
                    std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
                    SetWindowTextA(state->proxy_detail, to_crlf(text).c_str());
                    state->set_status(std::string(pending.front().is_response ? "Intercepted response #" : "Intercepted request #") +
                                      std::to_string(state->active_intercept_id));
                }
            }
        }
        return 0;

    case WM_NOTIFY:
        if (state) {
            auto* hdr = reinterpret_cast<NMHDR*>(lp);
            if (hdr->idFrom == kCtrlTab && hdr->code == TCN_SELCHANGE) {
                state->active_tab = TabCtrl_GetCurSel(state->tab);
                state->update_tab_visibility();
                if (state->active_tab == 9) state->refresh_statistics_tab();
                else if (state->active_tab == 8) state->refresh_ws_history();
            } else if (hdr->idFrom == kCtrlWsList && hdr->code == LVN_ITEMCHANGED) {
                auto* lv = reinterpret_cast<NMLISTVIEW*>(lp);
                if ((lv->uNewState & LVIS_SELECTED) != 0 &&
                    lv->iItem >= 0 && static_cast<size_t>(lv->iItem) < state->ws_snapshot.size()) {
                    const auto& m = state->ws_snapshot[static_cast<size_t>(lv->iItem)];
                    const std::string dump = packet::format_hex_dump(m.payload);
                    SetWindowTextA(state->ws_detail, to_crlf(dump).c_str());
                }
            } else if (hdr->idFrom == kCtrlPacketList && hdr->code == LVN_ITEMCHANGED) {
                auto* lv = reinterpret_cast<NMLISTVIEW*>(lp);
                if ((lv->uNewState & LVIS_SELECTED) != 0) state->show_packet_details(lv->iItem);
            } else if (hdr->idFrom == kCtrlPacketList && hdr->code == LVN_COLUMNCLICK) {
                auto* lv = reinterpret_cast<NMLISTVIEW*>(lp);
                if (state->sort_col == lv->iSubItem) state->sort_asc = !state->sort_asc;
                else { state->sort_col = lv->iSubItem; state->sort_asc = true; }
                state->refresh_packet_list();
            } else if (hdr->idFrom == kCtrlDetailTree && hdr->code == TVN_SELCHANGED) {
                auto* tv = reinterpret_cast<NMTREEVIEWA*>(lp);
                const auto param = static_cast<size_t>(tv->itemNew.lParam);
                state->highlight_hex_range(param >> 16, param & 0xFFFFu);
            } else if (hdr->idFrom == kCtrlProxyList && hdr->code == LVN_ITEMCHANGED) {
                auto* lv = reinterpret_cast<NMLISTVIEW*>(lp);
                if ((lv->uNewState & LVIS_SELECTED) != 0 &&
                    lv->iItem >= 0 && static_cast<size_t>(lv->iItem) < state->proxy_snapshot.size()) {
                    const auto& ex = state->proxy_snapshot[static_cast<size_t>(lv->iItem)];
                    const auto req_raw = http::serialize_http_request(ex.request, false);
                    std::string out(reinterpret_cast<const char*>(req_raw.data()), req_raw.size());
                    out += "\r\n--- RESPONSE ---\r\n";
                    if (ex.has_response) {
                        const auto resp_raw = http::serialize_http_response(ex.response);
                        out.append(reinterpret_cast<const char*>(resp_raw.data()), resp_raw.size());
                    } else if (!ex.error.empty()) {
                        out += "Error: " + ex.error;
                    }
                    SetWindowTextA(state->proxy_detail, to_crlf(out).c_str());
                }
            }
        }
        return 0;

    case WM_COMMAND:
        if (!state) break;
        switch (LOWORD(wp)) {
        case kMenuOpenCapture: open_capture_dialog(*state); break;
        case kMenuExportPcapng: export_capture_dialog(*state, true); break;
        case kMenuExportPcap: export_capture_dialog(*state, false); break;
        case kMenuImportKeylog: {
            char path_buf[MAX_PATH] = {};
            OPENFILENAMEA ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = "TLS Key Log (*.log;*.txt)\0*.log;*.txt\0All Files (*.*)\0*.*\0";
            ofn.lpstrFile = path_buf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST;
            if (GetOpenFileNameA(&ofn)) {
                std::string err;
                if (!state->keylog.load_from_file(path_buf, err)) {
                    MessageBoxA(hwnd, err.c_str(), "Key Log Error", MB_ICONERROR | MB_OK);
                } else {
                    const auto rep = state->keylog.inspect_capture(state->packets);
                    std::ostringstream msg;
                    msg << "Loaded " << state->keylog.entry_count() << " key log entries.\n"
                        << "TLS handshakes in capture: " << rep.tls_handshakes_seen << "\n"
                        << "Sessions with matching keys: " << rep.sessions_with_keys << "\n"
                        << "Sessions without keys: " << rep.sessions_without_keys;
                    MessageBoxA(hwnd, msg.str().c_str(), "TLS Key Log Report", MB_ICONINFORMATION | MB_OK);
                }
            }
            break;
        }
        case kMenuSaveProject: {
            char path_buf[MAX_PATH] = {};
            OPENFILENAMEA ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = "Wireglass Project (*.wgp)\0*.wgp\0";
            ofn.lpstrDefExt = "wgp";
            ofn.lpstrFile = path_buf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_OVERWRITEPROMPT;
            if (GetSaveFileNameA(&ofn)) {
                storage::ProjectData proj;
                proj.session_name = "wireglass-session";
                if (!state->current_capture_path.empty()) proj.capture_files.push_back(state->current_capture_path);
                const std::string flt = get_window_text(state->filter_edit);
                if (!flt.empty()) proj.saved_filters.push_back(flt);
                proj.annotations = state->annotations;
                for (const auto& r : state->active_scope.rules()) {
                    proj.scope_rules.push_back({r.include, r.host_pattern, r.path_prefix});
                }
                const auto io = storage::save_project(path_buf, proj);
                if (!io.ok) MessageBoxA(hwnd, io.error.c_str(), "Save Project Failed", MB_ICONERROR | MB_OK);
                else state->set_status(std::string("Saved project: ") + path_buf);
            }
            break;
        }
        case kMenuOpenProject: {
            char path_buf[MAX_PATH] = {};
            OPENFILENAMEA ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = "Wireglass Project (*.wgp)\0*.wgp\0";
            ofn.lpstrFile = path_buf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST;
            if (GetOpenFileNameA(&ofn)) {
                storage::ProjectData proj;
                const auto io = storage::load_project(path_buf, proj);
                if (!io.ok) {
                    MessageBoxA(hwnd, io.error.c_str(), "Open Project Failed", MB_ICONERROR | MB_OK);
                } else {
                    state->annotations = proj.annotations;
                    state->active_scope.clear();
                    for (const auto& r : proj.scope_rules) {
                        state->active_scope.add_rule({r.include, r.host_pattern, r.path_prefix});
                    }
                    state->http_proxy.set_scope(state->active_scope);
                    if (!proj.saved_filters.empty()) SetWindowTextA(state->filter_edit, proj.saved_filters.front().c_str());
                    state->refresh_packet_list();
                    state->set_status("Loaded project: " + proj.session_name);
                }
            }
            break;
        }
        case kMenuExit: DestroyWindow(hwnd); break;
        case kMenuInterfaces: {
            std::string err;
            const auto ifaces = capture::LiveCapture::enumerate_interfaces(err);
            std::ostringstream out;
            if (!err.empty()) out << "Capture backend notice: " << err << "\n\n";
            for (const auto& iface : ifaces) {
                out << iface.name;
                if (!iface.description.empty()) out << " (" << iface.description << ")";
                out << " [" << (iface.is_up ? "UP" : "DOWN") << ", capture=" << (iface.capture_supported ? "yes" : "no") << "]\n";
                for (const auto& a : iface.addresses) out << "  " << a << "\n";
            }
            MessageBoxA(hwnd, out.str().c_str(), "Network Interfaces", MB_OK | MB_ICONINFORMATION);
            break;
        }
        case kMenuStopCapture:
            state->live_capture.stop();
            state->set_status("Live capture stopped");
            break;
        case kMenuMarkPacket:
            if (state->selected_packet_row >= 0 &&
                static_cast<size_t>(state->selected_packet_row) < state->visible_indices.size()) {
                const uint64_t pid = state->packets[state->visible_indices[static_cast<size_t>(state->selected_packet_row)]].id;
                state->annotations[pid].marked = !state->annotations[pid].marked;
                state->refresh_packet_list();
            }
            break;
        case kMenuTsMode:
            state->ts_mode = (state->ts_mode + 1) % 3;
            state->refresh_packet_list();
            break;
        case kMenuStats: {
            const auto stats = analysis::compute_statistics(state->packets);
            MessageBoxA(hwnd, analysis::export_statistics_json(stats).c_str(), "Capture Statistics", MB_OK | MB_ICONINFORMATION);
            break;
        }
        case kMenuExportStatsCsv: {
            char path_buf[MAX_PATH] = {};
            OPENFILENAMEA ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = "CSV Files (*.csv)\0*.csv\0";
            ofn.lpstrDefExt = "csv";
            ofn.lpstrFile = path_buf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_OVERWRITEPROMPT;
            if (GetSaveFileNameA(&ofn)) {
                const auto csv = analysis::export_statistics_csv(analysis::compute_statistics(state->packets));
                std::ofstream f(path_buf, std::ios::binary | std::ios::trunc);
                f << csv;
                state->set_status(std::string("Exported CSV statistics: ") + path_buf);
            }
            break;
        }
        case kMenuFollowStream: {
            const auto flows = flow::reconstruct_flows(state->packets);
            if (flows.tcp_streams.empty()) {
                MessageBoxA(hwnd, "No TCP streams found in the loaded capture.", "Follow TCP Stream", MB_OK);
            } else {
                const auto& st = flows.tcp_streams.front();
                std::ostringstream out;
                out << "Stream #" << st.id << " [" << flow::reassembly_status_name(st.status) << "]\n"
                    << st.client_to_server.endpoint << " (" << st.client_to_server.bytes.size() << " B, gaps=" << st.client_to_server.gaps.size() << ")\n"
                    << st.server_to_client.endpoint << " (" << st.server_to_client.bytes.size() << " B, gaps=" << st.server_to_client.gaps.size() << ")\n";
                MessageBoxA(hwnd, out.str().c_str(), "Follow TCP Stream", MB_OK | MB_ICONINFORMATION);
            }
            break;
        }
        case kMenuGenerateCa: {
            std::string err;
            if (!state->local_ca->generate("Wireglass Local Proxy CA", err)) {
                MessageBoxA(hwnd, err.c_str(), "Local CA Error", MB_ICONERROR | MB_OK);
            } else {
                MessageBoxA(hwnd, ("Local CA generated.\n\n" + tls::LocalCa::trust_warning_text()).c_str(),
                            "Local CA Ready", MB_ICONINFORMATION | MB_OK);
            }
            break;
        }
        case kMenuExportCa: {
            if (!state->local_ca->ready()) {
                MessageBoxA(hwnd, "Generate the Local CA first (Analysis -> Generate Local CA).", "No Local CA", MB_ICONWARNING | MB_OK);
                break;
            }
            char path_buf[MAX_PATH] = {};
            OPENFILENAMEA ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = "PEM Certificate (*.pem;*.crt)\0*.pem;*.crt\0";
            ofn.lpstrDefExt = "pem";
            ofn.lpstrFile = path_buf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_OVERWRITEPROMPT;
            if (GetSaveFileNameA(&ofn)) {
                std::ofstream f(path_buf, std::ios::binary | std::ios::trunc);
                f << state->local_ca->ca_cert_pem();
                MessageBoxA(hwnd, ("Exported CA certificate.\n\n" + tls::LocalCa::trust_warning_text()).c_str(),
                            "CA Certificate Exported", MB_ICONINFORMATION | MB_OK);
            }
            break;
        }
        case kMenuAbout:
            MessageBoxA(hwnd, "Wireglass 0.1.0\nNetwork packet analyzer and HTTP(S) proxy\nLicense: AGPL-3.0-only",
                        "About Wireglass", MB_OK | MB_ICONINFORMATION);
            break;
        case kCtrlFilterApply: {
            const std::string expr = get_window_text(state->filter_edit);
            filter::DisplayFilter compiled;
            filter::FilterError err;
            if (!filter::DisplayFilter::compile(expr, compiled, err)) {
                const std::string msg = "Filter error at offset " + std::to_string(err.offset) + ": " + err.message;
                state->set_status(msg);
                MessageBoxA(hwnd, msg.c_str(), "Display Filter Error", MB_ICONERROR | MB_OK);
            } else {
                state->active_filter = std::move(compiled);
                state->refresh_packet_list();
            }
            break;
        }
        case kCtrlFilterClear:
            SetWindowTextA(state->filter_edit, "");
            state->active_filter = {};
            state->refresh_packet_list();
            break;
        case kCtrlCapStart: {
            const int sel = static_cast<int>(SendMessageA(state->cap_iface, CB_GETCURSEL, 0, 0));
            if (sel < 0 || static_cast<size_t>(sel) >= state->cached_ifaces.size()) {
                MessageBoxA(hwnd, "Select a network interface first.", "Live Capture", MB_ICONWARNING | MB_OK);
                break;
            }
            capture::LiveCaptureOptions opts;
            opts.interface_name = state->cached_ifaces[static_cast<size_t>(sel)].name;
            opts.bpf_filter = get_window_text(state->cap_bpf);
            opts.promiscuous = SendMessageA(state->cap_promisc, BM_GETCHECK, 0, 0) == BST_CHECKED;
            std::string err;
            if (!opts.bpf_filter.empty() && !capture::LiveCapture::validate_bpf_filter(opts.bpf_filter, err)) {
                MessageBoxA(hwnd, ("Invalid BPF filter: " + err).c_str(), "BPF Error", MB_ICONERROR | MB_OK);
                break;
            }
            if (!state->live_capture.start(opts, err)) {
                MessageBoxA(hwnd, err.c_str(), "Live Capture Failed", MB_ICONERROR | MB_OK);
            } else {
                state->set_status("Capturing on " + opts.interface_name);
            }
            break;
        }
        case kCtrlCapPause:
            if (state->live_capture.paused()) {
                state->live_capture.resume();
                SetWindowTextA(state->cap_pause, "Pause");
                state->set_status("Live capture resumed");
            } else {
                state->live_capture.pause();
                SetWindowTextA(state->cap_pause, "Resume");
                state->set_status("Live capture paused");
            }
            break;
        case kCtrlCapStop:
            state->live_capture.stop();
            state->set_status("Live capture stopped");
            break;
        case kCtrlWsClear:
            state->http_proxy.clear_ws_history();
            state->ws_snapshot.clear();
            ListView_DeleteAllItems(state->ws_list);
            SetWindowTextA(state->ws_detail, "");
            break;
        case kCtrlStatsRefresh:
            state->refresh_statistics_tab();
            break;
        case kCtrlProxyToggle:
            if (state->http_proxy.running()) {
                state->http_proxy.stop();
                SetWindowTextA(state->proxy_toggle, "Start Proxy");
                state->set_status("Proxy stopped");
            } else {
                proxy::ProxyConfig cfg;
                cfg.bind_address = get_window_text(state->proxy_host);
                try { cfg.port = static_cast<uint16_t>(std::stoul(get_window_text(state->proxy_port))); }
                catch (const std::exception&) { cfg.port = 8080; }
                cfg.enable_https_mitm = SendMessageA(state->proxy_mitm, BM_GETCHECK, 0, 0) == BST_CHECKED;
                if (cfg.enable_https_mitm) {
                    if (!state->local_ca->ready()) {
                        std::string ca_err;
                        state->local_ca->generate("Wireglass Local Proxy CA", ca_err);
                    }
                    cfg.local_ca = state->local_ca;
                }
                std::string err;
                if (!state->http_proxy.start(cfg, err)) {
                    MessageBoxA(hwnd, err.c_str(), "Proxy Start Failed", MB_ICONERROR | MB_OK);
                } else {
                    SetWindowTextA(state->proxy_toggle, "Stop Proxy");
                    state->set_status("Proxy listening on " + cfg.bind_address + ":" + std::to_string(state->http_proxy.bound_port()) +
                                      (cfg.enable_https_mitm ? " [HTTPS MITM ACTIVE]" : ""));
                }
            }
            break;
        case kCtrlProxyIntercept:
            state->http_proxy.set_intercept_enabled(SendMessageA(state->proxy_intercept, BM_GETCHECK, 0, 0) == BST_CHECKED);
            break;
        case kCtrlProxyInterceptResp:
            state->http_proxy.set_intercept_responses(SendMessageA(state->proxy_intercept_resp, BM_GETCHECK, 0, 0) == BST_CHECKED);
            break;
        case kCtrlProxyForward:
            if (state->active_intercept_id != 0) {
                const std::string edited = get_window_text(state->proxy_detail);
                const auto span = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(edited.data()), edited.size());
                std::string err;
                if (state->active_intercept_is_resp) {
                    http::HttpResponse resp;
                    if (http::parse_http_response(span, resp, err)) {
                        state->http_proxy.forward_response_intercept(state->active_intercept_id, resp);
                        state->active_intercept_id = 0;
                    } else MessageBoxA(hwnd, err.c_str(), "Invalid Edited Response", MB_ICONERROR | MB_OK);
                } else {
                    http::HttpRequest req;
                    if (http::parse_http_request(span, req, err)) {
                        state->http_proxy.forward_intercept(state->active_intercept_id, req);
                        state->active_intercept_id = 0;
                    } else MessageBoxA(hwnd, err.c_str(), "Invalid Edited Request", MB_ICONERROR | MB_OK);
                }
            }
            break;
        case kCtrlProxyDrop:
            if (state->active_intercept_id != 0) {
                state->http_proxy.drop_intercept(state->active_intercept_id);
                state->active_intercept_id = 0;
            }
            break;
        case kCtrlProxySendRepeater: {
            const int sel = ListView_GetNextItem(state->proxy_list, -1, LVNI_SELECTED);
            if (sel >= 0 && static_cast<size_t>(sel) < state->proxy_snapshot.size()) {
                const auto& req = state->proxy_snapshot[static_cast<size_t>(sel)].request;
                SetWindowTextA(state->rep_host, req.host.c_str());
                SetWindowTextA(state->rep_port, std::to_string(req.port).c_str());
                const auto raw = http::serialize_http_request(req, true);
                SetWindowTextA(state->rep_req, to_crlf(std::string(reinterpret_cast<const char*>(raw.data()), raw.size())).c_str());
                TabCtrl_SetCurSel(state->tab, 2);
                state->active_tab = 2;
                state->update_tab_visibility();
            }
            break;
        }
        case kCtrlProxyClear:
            state->http_proxy.clear_history();
            state->proxy_snapshot.clear();
            ListView_DeleteAllItems(state->proxy_list);
            SetWindowTextA(state->proxy_detail, "");
            break;
        case kCtrlRepSend: {
            const std::string raw_text = get_window_text(state->rep_req);
            http::HttpRequest req;
            std::string err;
            if (!http::parse_http_request(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw_text.data()), raw_text.size()), req, err)) {
                SetWindowTextA(state->rep_resp, ("Parse error: " + err).c_str());
                break;
            }
            req.host = get_window_text(state->rep_host);
            try { req.port = static_cast<uint16_t>(std::stoul(get_window_text(state->rep_port))); }
            catch (const std::exception&) { req.port = 80; }
            if (req.port == 443) req.scheme = "https";
            const auto res = tools::send_http_request(req);
            if (!res.ok) SetWindowTextA(state->rep_resp, ("Error: " + res.error).c_str());
            else {
                const auto wire = http::serialize_http_response(res.response);
                SetWindowTextA(state->rep_resp, to_crlf(std::string(reinterpret_cast<const char*>(wire.data()), wire.size())).c_str());
            }
            break;
        }
        case kCtrlIntRun: run_intruder_action(*state); break;
        case kCtrlDecApply: run_decoder_action(*state); break;
        case kCtrlCmpLines: run_comparer_action(*state, false); break;
        case kCtrlCmpBytes: run_comparer_action(*state, true); break;
        case kCtrlScopeAddInc:
            state->active_scope.add_rule({true, get_window_text(state->scope_host), get_window_text(state->scope_path)});
            state->http_proxy.set_scope(state->active_scope);
            state->refresh_sitemap();
            state->set_status("Added include scope rule (" + std::to_string(state->active_scope.rules().size()) + " total)");
            break;
        case kCtrlScopeAddExc:
            state->active_scope.add_rule({false, get_window_text(state->scope_host), get_window_text(state->scope_path)});
            state->http_proxy.set_scope(state->active_scope);
            state->refresh_sitemap();
            state->set_status("Added exclude scope rule (" + std::to_string(state->active_scope.rules().size()) + " total)");
            break;
        case kCtrlScopeClear:
            state->active_scope.clear();
            state->http_proxy.set_scope(state->active_scope);
            state->refresh_sitemap();
            state->set_status("Scope cleared");
            break;
        case kCtrlSitemapRefresh: state->refresh_sitemap(); break;
        case kCtrlScanRun: run_passive_scan(*state); break;
        case kCtrlScanActive: run_active_scan_ui(*state); break;
        default: break;
        }
        return 0;

    case WM_DESTROY:
        KillTimer(hwnd, kTimerPoll);
        if (state) {
            state->live_capture.stop();
            state->http_proxy.stop();
            if (state->mono_font) { DeleteObject(state->mono_font); state->mono_font = nullptr; }
        }
        PostQuitMessage(0);
        return 0;

    default:
        return DefWindowProcA(hwnd, msg, wp, lp);
    }
    return 0;
}

HMENU build_main_menu() {
    HMENU bar = CreateMenu();

    HMENU file = CreatePopupMenu();
    AppendMenuA(file, MF_STRING, kMenuOpenCapture, "&Open Capture...\tCtrl+O");
    AppendMenuA(file, MF_STRING, kMenuExportPcapng, "Export Filtered as &PCAPNG...");
    AppendMenuA(file, MF_STRING, kMenuExportPcap, "Export Filtered as P&CAP...");
    AppendMenuA(file, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(file, MF_STRING, kMenuImportKeylog, "Import TLS &Key Log...");
    AppendMenuA(file, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(file, MF_STRING, kMenuSaveProject, "&Save Project (.wgp)...");
    AppendMenuA(file, MF_STRING, kMenuOpenProject, "Open &Project (.wgp)...");
    AppendMenuA(file, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(file, MF_STRING, kMenuExit, "E&xit");
    AppendMenuA(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(file), "&File");

    HMENU cap = CreatePopupMenu();
    AppendMenuA(cap, MF_STRING, kMenuInterfaces, "&Interfaces...");
    AppendMenuA(cap, MF_STRING, kMenuStopCapture, "&Stop Live Capture");
    AppendMenuA(cap, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(cap, MF_STRING, kMenuMarkPacket, "&Mark/Unmark Selected Packet");
    AppendMenuA(cap, MF_STRING, kMenuTsMode, "Cycle &Timestamp Format");
    AppendMenuA(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(cap), "&Capture");

    HMENU analysis = CreatePopupMenu();
    AppendMenuA(analysis, MF_STRING, kMenuStats, "&Statistics (JSON)...");
    AppendMenuA(analysis, MF_STRING, kMenuExportStatsCsv, "Export Statistics (&CSV)...");
    AppendMenuA(analysis, MF_STRING, kMenuFollowStream, "&Follow TCP Stream...");
    AppendMenuA(analysis, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(analysis, MF_STRING, kMenuGenerateCa, "&Generate Local Proxy CA");
    AppendMenuA(analysis, MF_STRING, kMenuExportCa, "&Export Local CA Certificate...");
    AppendMenuA(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(analysis), "&Analysis");

    HMENU help = CreatePopupMenu();
    AppendMenuA(help, MF_STRING, kMenuAbout, "&About Wireglass");
    AppendMenuA(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(help), "&Help");

    return bar;
}

}

int run_native_app() {
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES};
    InitCommonControlsEx(&icc);

    const HINSTANCE hinst = GetModuleHandleA(nullptr);
    WNDCLASSA wc{};
    wc.lpfnWndProc = main_wnd_proc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursorA(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = "WireglassMainWindow";
    RegisterClassA(&wc);

    AppState state;
    HWND hwnd = CreateWindowExA(
        0, "WireglassMainWindow", "Wireglass", WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1240, 800, nullptr, build_main_menu(), hinst, &state);
    if (!hwnd) return 1;

    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageA(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    return static_cast<int>(msg.wParam);
}

}
