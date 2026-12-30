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
#include <dwmapi.h>
#include <uxtheme.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace wireglass::ui {

namespace {

constexpr COLORREF kDarkBg = RGB(30, 30, 30);
constexpr COLORREF kDarkSurface = RGB(37, 37, 38);
constexpr COLORREF kDarkControl = RGB(45, 45, 48);
constexpr COLORREF kDarkText = RGB(224, 224, 224);
constexpr COLORREF kDarkMuted = RGB(165, 165, 165);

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

    kMenuToggleDark = 1028,
    kMenuAbout = 1030,

    kCtrlTab = 2000,
    kCtrlStatus = 2001,

    kCtrlFilterEdit = 2100,
    kCtrlFilterApply = 2101,
    kCtrlFilterClear = 2102,
    kCtrlOpenQuick = 2112,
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
    kCtrlStatsCsvBtn = 2803,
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

void set_cue_banner(HWND edit, const wchar_t* text) {
    SendMessageW(edit, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(text));
}

void add_lv_column(HWND lv, int index, const char* title, int width) {
    LVCOLUMNA col{};
    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    col.pszText = const_cast<char*>(title);
    col.cx = width;
    col.iSubItem = index;
    ListView_InsertColumn(lv, index, &col);
}

void apply_dark_titlebar(HWND hwnd, bool dark) {
    const BOOL val = dark ? TRUE : FALSE;
    // attribute 20 is DWMWA_USE_IMMERSIVE_DARK_MODE on Win10 2004+ / Win11; 19 is older Win10
    if (FAILED(DwmSetWindowAttribute(hwnd, 20, &val, sizeof(val)))) {
        DwmSetWindowAttribute(hwnd, 19, &val, sizeof(val));
    }
}

struct AppState {
    HWND main_hwnd = nullptr;
    HWND tab = nullptr;
    HWND status = nullptr;
    HFONT ui_font = nullptr;
    HFONT bold_font = nullptr;
    HFONT mono_font = nullptr;
    HBRUSH bg_brush = nullptr;
    HBRUSH surface_brush = nullptr;
    HBRUSH ctrl_brush = nullptr;
    bool dark_mode = true;

    std::vector<HWND> all_labels;
    std::vector<HWND> all_listviews;
    std::vector<HWND> all_edits;
    std::vector<HWND> all_buttons;
    std::vector<HWND> all_combos;

    // tab 0: Capture
    HWND lbl_filter = nullptr;
    HWND filter_edit = nullptr;
    HWND filter_apply = nullptr;
    HWND filter_clear = nullptr;
    HWND open_quick = nullptr;
    HWND lbl_iface = nullptr;
    HWND cap_iface = nullptr;
    HWND lbl_bpf = nullptr;
    HWND cap_bpf = nullptr;
    HWND cap_promisc = nullptr;
    HWND cap_start = nullptr;
    HWND cap_pause = nullptr;
    HWND cap_stop = nullptr;
    HWND lbl_packets = nullptr;
    HWND packet_list = nullptr;
    HWND lbl_tree = nullptr;
    HWND detail_tree = nullptr;
    HWND lbl_hex = nullptr;
    HWND hex_view = nullptr;
    std::vector<capture::NetworkInterface> cached_ifaces;
    int split_percent = 46;
    int splitter_y = 0;
    bool dragging_splitter = false;

    // tab 1: Proxy
    HWND lbl_proxy_host = nullptr;
    HWND proxy_host = nullptr;
    HWND lbl_proxy_port = nullptr;
    HWND proxy_port = nullptr;
    HWND proxy_toggle = nullptr;
    HWND proxy_intercept = nullptr;
    HWND proxy_intercept_resp = nullptr;
    HWND proxy_mitm = nullptr;
    HWND proxy_forward = nullptr;
    HWND proxy_drop = nullptr;
    HWND proxy_send_rep = nullptr;
    HWND proxy_clear = nullptr;
    HWND lbl_proxy_hist = nullptr;
    HWND proxy_list = nullptr;
    HWND lbl_proxy_detail = nullptr;
    HWND proxy_detail = nullptr;

    // tab 2: Repeater
    HWND lbl_rep_host = nullptr;
    HWND rep_host = nullptr;
    HWND lbl_rep_port = nullptr;
    HWND rep_port = nullptr;
    HWND rep_send = nullptr;
    HWND lbl_rep_req = nullptr;
    HWND rep_req = nullptr;
    HWND lbl_rep_resp = nullptr;
    HWND rep_resp = nullptr;

    // tab 3: Intruder
    HWND lbl_int_host = nullptr;
    HWND int_host = nullptr;
    HWND lbl_int_port = nullptr;
    HWND int_port = nullptr;
    HWND int_confirm = nullptr;
    HWND int_run = nullptr;
    HWND lbl_int_tmpl = nullptr;
    HWND int_tmpl = nullptr;
    HWND lbl_int_pay = nullptr;
    HWND int_payloads = nullptr;
    HWND lbl_int_res = nullptr;
    HWND int_results = nullptr;

    // tab 4: Decoder
    HWND lbl_dec_op = nullptr;
    HWND dec_op = nullptr;
    HWND dec_apply = nullptr;
    HWND lbl_dec_in = nullptr;
    HWND dec_in = nullptr;
    HWND lbl_dec_out = nullptr;
    HWND dec_out = nullptr;

    // tab 5: Comparer
    HWND cmp_lines = nullptr;
    HWND cmp_bytes = nullptr;
    HWND lbl_cmp_left = nullptr;
    HWND cmp_left = nullptr;
    HWND lbl_cmp_right = nullptr;
    HWND cmp_right = nullptr;
    HWND lbl_cmp_out = nullptr;
    HWND cmp_out = nullptr;

    // tab 6: Sitemap & Scope
    HWND lbl_scope_host = nullptr;
    HWND scope_host = nullptr;
    HWND lbl_scope_path = nullptr;
    HWND scope_path = nullptr;
    HWND scope_add_inc = nullptr;
    HWND scope_add_exc = nullptr;
    HWND scope_clear = nullptr;
    HWND sitemap_refresh = nullptr;
    HWND lbl_sitemap = nullptr;
    HWND sitemap_list = nullptr;

    // tab 7: Scanner
    HWND scan_run = nullptr;
    HWND scan_active = nullptr;
    HWND lbl_scan = nullptr;
    HWND scan_list = nullptr;

    // tab 8: WebSockets
    HWND ws_clear = nullptr;
    HWND lbl_ws_list = nullptr;
    HWND ws_list = nullptr;
    HWND lbl_ws_detail = nullptr;
    HWND ws_detail = nullptr;
    std::vector<http::WsMessageRecord> ws_snapshot;

    // tab 9: Statistics
    HWND stats_refresh = nullptr;
    HWND stats_csv = nullptr;
    HWND lbl_stats_list = nullptr;
    HWND stats_list = nullptr;
    HWND lbl_stats_chart = nullptr;
    HWND stats_chart = nullptr;

    int active_tab = 0;
    int ts_mode = 0;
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

    HWND make_label(HINSTANCE inst, const char* text, bool bold = false) {
        HWND h = CreateWindowExA(0, "STATIC", text, WS_CHILD | SS_LEFT | SS_CENTERIMAGE,
                                 0, 0, 100, 20, main_hwnd, nullptr, inst, nullptr);
        SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(bold ? bold_font : ui_font), TRUE);
        all_labels.push_back(h);
        return h;
    }

    void apply_theme() {
        apply_dark_titlebar(main_hwnd, dark_mode);
        const wchar_t* theme = dark_mode ? L"DarkMode_Explorer" : L"Explorer";
        const COLORREF list_bg = dark_mode ? kDarkSurface : GetSysColor(COLOR_WINDOW);
        const COLORREF list_fg = dark_mode ? kDarkText : GetSysColor(COLOR_WINDOWTEXT);

        for (HWND lv : all_listviews) {
            SetWindowTheme(lv, theme, nullptr);
            ListView_SetBkColor(lv, list_bg);
            ListView_SetTextBkColor(lv, list_bg);
            ListView_SetTextColor(lv, list_fg);
            InvalidateRect(lv, nullptr, TRUE);
        }
        SetWindowTheme(detail_tree, theme, nullptr);
        TreeView_SetBkColor(detail_tree, list_bg);
        TreeView_SetTextColor(detail_tree, list_fg);
        TreeView_SetLineColor(detail_tree, dark_mode ? RGB(90, 90, 95) : RGB(180, 180, 180));
        InvalidateRect(detail_tree, nullptr, TRUE);

        for (HWND e : all_edits) {
            SetWindowTheme(e, theme, nullptr);
            InvalidateRect(e, nullptr, TRUE);
        }
        for (HWND b : all_buttons) {
            SetWindowTheme(b, theme, nullptr);
            InvalidateRect(b, nullptr, TRUE);
        }
        for (HWND c : all_combos) {
            SetWindowTheme(c, dark_mode ? L"DarkMode_CFD" : L"CFD", nullptr);
            InvalidateRect(c, nullptr, TRUE);
        }
        SetWindowTheme(tab, dark_mode ? L"" : L"Explorer", nullptr);
        SendMessageA(status, SB_SETBKCOLOR, 0, static_cast<LPARAM>(dark_mode ? kDarkControl : CLR_DEFAULT));
        RedrawWindow(main_hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
    }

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
            if (ts_mode == 1) std::snprintf(time_buf, sizeof(time_buf), "%.6f", pkt.timestamp.diff_seconds(prev_ts));
            else if (ts_mode == 2) std::snprintf(time_buf, sizeof(time_buf), "%.6f", pkt.timestamp.as_seconds());
            else std::snprintf(time_buf, sizeof(time_buf), "%.6f", pkt.timestamp.diff_seconds(first_ts));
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
        if (live_capture.running()) st << " | Capturing live";
        if (http_proxy.running()) st << " | Proxy: port " << http_proxy.bound_port();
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

        SetWindowTextA(hex_view, to_crlf(packet::format_hex_dump(pkt.bytes())).c_str());
    }

    void highlight_hex_range(size_t offset, size_t length) {
        if (selected_packet_row < 0 || static_cast<size_t>(selected_packet_row) >= visible_indices.size()) return;
        const auto& pkt = packets[visible_indices[static_cast<size_t>(selected_packet_row)]];
        const auto raw = pkt.bytes();
        if (offset >= raw.size() || length == 0) return;
        const size_t clamped = std::min(length, raw.size() - offset);
        std::ostringstream out;
        out << "Selected bytes [" << offset << ".." << (offset + clamped) << "] (" << clamped << " bytes):\n"
            << packet::format_hex_dump(raw.subspan(offset, clamped))
            << "\n\nFull packet (" << raw.size() << " bytes):\n"
            << packet::format_hex_dump(raw);
        SetWindowTextA(hex_view, to_crlf(out.str()).c_str());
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
            if (m.opcode == 1) preview.assign(reinterpret_cast<const char*>(m.payload.data()), std::min<size_t>(m.payload.size(), 64));
            else preview = "[binary " + len_s + " bytes]";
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
        for (const auto& [proto, cnt] : stats.protocol_counts) out << "  " << proto << ": " << cnt << " packets\n";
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
        show(lbl_filter, t0); show(filter_edit, t0); show(filter_apply, t0); show(filter_clear, t0); show(open_quick, t0);
        show(lbl_iface, t0); show(cap_iface, t0); show(lbl_bpf, t0); show(cap_bpf, t0); show(cap_promisc, t0);
        show(cap_start, t0); show(cap_pause, t0); show(cap_stop, t0);
        show(lbl_packets, t0); show(packet_list, t0); show(lbl_tree, t0); show(detail_tree, t0); show(lbl_hex, t0); show(hex_view, t0);

        const bool t1 = (active_tab == 1);
        show(lbl_proxy_host, t1); show(proxy_host, t1); show(lbl_proxy_port, t1); show(proxy_port, t1);
        show(proxy_toggle, t1); show(proxy_intercept, t1); show(proxy_intercept_resp, t1); show(proxy_mitm, t1);
        show(proxy_forward, t1); show(proxy_drop, t1); show(proxy_send_rep, t1); show(proxy_clear, t1);
        show(lbl_proxy_hist, t1); show(proxy_list, t1); show(lbl_proxy_detail, t1); show(proxy_detail, t1);

        const bool t2 = (active_tab == 2);
        show(lbl_rep_host, t2); show(rep_host, t2); show(lbl_rep_port, t2); show(rep_port, t2); show(rep_send, t2);
        show(lbl_rep_req, t2); show(rep_req, t2); show(lbl_rep_resp, t2); show(rep_resp, t2);

        const bool t3 = (active_tab == 3);
        show(lbl_int_host, t3); show(int_host, t3); show(lbl_int_port, t3); show(int_port, t3);
        show(int_confirm, t3); show(int_run, t3);
        show(lbl_int_tmpl, t3); show(int_tmpl, t3); show(lbl_int_pay, t3); show(int_payloads, t3);
        show(lbl_int_res, t3); show(int_results, t3);

        const bool t4 = (active_tab == 4);
        show(lbl_dec_op, t4); show(dec_op, t4); show(dec_apply, t4);
        show(lbl_dec_in, t4); show(dec_in, t4); show(lbl_dec_out, t4); show(dec_out, t4);

        const bool t5 = (active_tab == 5);
        show(cmp_lines, t5); show(cmp_bytes, t5);
        show(lbl_cmp_left, t5); show(cmp_left, t5); show(lbl_cmp_right, t5); show(cmp_right, t5);
        show(lbl_cmp_out, t5); show(cmp_out, t5);

        const bool t6 = (active_tab == 6);
        show(lbl_scope_host, t6); show(scope_host, t6); show(lbl_scope_path, t6); show(scope_path, t6);
        show(scope_add_inc, t6); show(scope_add_exc, t6); show(scope_clear, t6); show(sitemap_refresh, t6);
        show(lbl_sitemap, t6); show(sitemap_list, t6);

        const bool t7 = (active_tab == 7);
        show(scan_run, t7); show(scan_active, t7); show(lbl_scan, t7); show(scan_list, t7);

        const bool t8 = (active_tab == 8);
        show(ws_clear, t8); show(lbl_ws_list, t8); show(ws_list, t8); show(lbl_ws_detail, t8); show(ws_detail, t8);

        const bool t9 = (active_tab == 9);
        show(stats_refresh, t9); show(stats_csv, t9);
        show(lbl_stats_list, t9); show(stats_list, t9); show(lbl_stats_chart, t9); show(stats_chart, t9);
    }

    void layout(int width, int height) {
        SendMessageA(status, WM_SIZE, 0, 0);
        RECT st_rc{};
        GetWindowRect(status, &st_rc);
        const int st_h = st_rc.bottom - st_rc.top;

        MoveWindow(tab, 6, 6, width - 12, height - st_h - 12, TRUE);
        RECT page{6, 6, width - 6, height - st_h - 6};
        TabCtrl_AdjustRect(tab, FALSE, &page);
        const int x = page.left + 8;
        const int y = page.top + 8;
        const int w = std::max(200, static_cast<int>(page.right - page.left) - 16);
        const int h = std::max(200, static_cast<int>(page.bottom - page.top) - 16);
        const int body_y = y + 34;
        const int body_h = std::max(100, h - 34);
        const int top_h = (body_h * 45) / 100;
        const int bot_h = std::max(60, body_h - top_h - 26);

        // Tab 0: Capture
        MoveWindow(lbl_filter, x, y, 88, 24, TRUE);
        MoveWindow(filter_edit, x + 90, y, std::max(120, w - 340), 24, TRUE);
        MoveWindow(filter_apply, x + w - 244, y, 70, 24, TRUE);
        MoveWindow(filter_clear, x + w - 168, y, 66, 24, TRUE);
        MoveWindow(open_quick, x + w - 96, y, 96, 24, TRUE);

        const int cap_y = y + 30;
        MoveWindow(lbl_iface, x, cap_y, 62, 24, TRUE);
        MoveWindow(cap_iface, x + 64, cap_y, 260, 240, TRUE);
        MoveWindow(lbl_bpf, x + 332, cap_y, 32, 24, TRUE);
        MoveWindow(cap_bpf, x + 366, cap_y, std::max(100, w - 710), 24, TRUE);
        MoveWindow(cap_promisc, x + w - 336, cap_y, 92, 24, TRUE);
        MoveWindow(cap_start, x + w - 238, cap_y, 92, 24, TRUE);
        MoveWindow(cap_pause, x + w - 140, cap_y, 68, 24, TRUE);
        MoveWindow(cap_stop, x + w - 66, cap_y, 66, 24, TRUE);

        const int cap_hdr_y = cap_y + 30;
        MoveWindow(lbl_packets, x, cap_hdr_y, w, 18, TRUE);
        const int cap_list_y = cap_hdr_y + 20;
        const int cap_avail = std::max(120, h - (cap_list_y - y));
        const int cap_top_h = (cap_avail * std::clamp(split_percent, 20, 75)) / 100;
        const int cap_bot_hdr_y = cap_list_y + cap_top_h + 6;
        const int cap_bot_y = cap_bot_hdr_y + 20;
        const int cap_bot_h = std::max(50, cap_avail - cap_top_h - 26);
        splitter_y = cap_list_y + cap_top_h + 3;

        MoveWindow(packet_list, x, cap_list_y, w, cap_top_h, TRUE);
        MoveWindow(lbl_tree, x, cap_bot_hdr_y, w / 2 - 4, 18, TRUE);
        MoveWindow(detail_tree, x, cap_bot_y, w / 2 - 4, cap_bot_h, TRUE);
        MoveWindow(lbl_hex, x + w / 2 + 4, cap_bot_hdr_y, w - (w / 2 + 4), 18, TRUE);
        MoveWindow(hex_view, x + w / 2 + 4, cap_bot_y, w - (w / 2 + 4), cap_bot_h, TRUE);

        // Tab 1: Proxy
        MoveWindow(lbl_proxy_host, x, y, 42, 24, TRUE);
        MoveWindow(proxy_host, x + 44, y, 96, 24, TRUE);
        MoveWindow(lbl_proxy_port, x + 144, y, 34, 24, TRUE);
        MoveWindow(proxy_port, x + 180, y, 54, 24, TRUE);
        MoveWindow(proxy_toggle, x + 240, y, 90, 24, TRUE);
        MoveWindow(proxy_intercept, x + 336, y, 94, 24, TRUE);
        MoveWindow(proxy_intercept_resp, x + 434, y, 102, 24, TRUE);
        MoveWindow(proxy_mitm, x + 540, y, 96, 24, TRUE);
        MoveWindow(proxy_forward, x + 642, y, 66, 24, TRUE);
        MoveWindow(proxy_drop, x + 712, y, 54, 24, TRUE);
        MoveWindow(proxy_send_rep, x + 770, y, 114, 24, TRUE);
        MoveWindow(proxy_clear, x + 888, y, 58, 24, TRUE);
        MoveWindow(lbl_proxy_hist, x, body_y, w, 18, TRUE);
        MoveWindow(proxy_list, x, body_y + 20, w, top_h - 20, TRUE);
        MoveWindow(lbl_proxy_detail, x, body_y + top_h + 6, w, 18, TRUE);
        MoveWindow(proxy_detail, x, body_y + top_h + 26, w, bot_h, TRUE);

        // Tab 2: Repeater
        MoveWindow(lbl_rep_host, x, y, 76, 24, TRUE);
        MoveWindow(rep_host, x + 78, y, 200, 24, TRUE);
        MoveWindow(lbl_rep_port, x + 286, y, 34, 24, TRUE);
        MoveWindow(rep_port, x + 322, y, 64, 24, TRUE);
        MoveWindow(rep_send, x + 394, y, 104, 24, TRUE);
        MoveWindow(lbl_rep_req, x, body_y, w / 2 - 4, 18, TRUE);
        MoveWindow(rep_req, x, body_y + 20, w / 2 - 4, body_h - 20, TRUE);
        MoveWindow(lbl_rep_resp, x + w / 2 + 4, body_y, w - (w / 2 + 4), 18, TRUE);
        MoveWindow(rep_resp, x + w / 2 + 4, body_y + 20, w - (w / 2 + 4), body_h - 20, TRUE);

        // Tab 3: Intruder
        MoveWindow(lbl_int_host, x, y, 76, 24, TRUE);
        MoveWindow(int_host, x + 78, y, 160, 24, TRUE);
        MoveWindow(lbl_int_port, x + 244, y, 34, 24, TRUE);
        MoveWindow(int_port, x + 280, y, 60, 24, TRUE);
        MoveWindow(int_confirm, x + 348, y, 250, 24, TRUE);
        MoveWindow(int_run, x + 604, y, 110, 24, TRUE);
        const int left_w = (w * 2) / 3 - 4;
        MoveWindow(lbl_int_tmpl, x, body_y, left_w, 18, TRUE);
        MoveWindow(int_tmpl, x, body_y + 20, left_w, top_h - 20, TRUE);
        MoveWindow(lbl_int_pay, x + left_w + 8, body_y, w - left_w - 8, 18, TRUE);
        MoveWindow(int_payloads, x + left_w + 8, body_y + 20, w - left_w - 8, top_h - 20, TRUE);
        MoveWindow(lbl_int_res, x, body_y + top_h + 6, w, 18, TRUE);
        MoveWindow(int_results, x, body_y + top_h + 26, w, bot_h, TRUE);

        // Tab 4: Decoder
        MoveWindow(lbl_dec_op, x, y, 72, 24, TRUE);
        MoveWindow(dec_op, x + 74, y, 240, 260, TRUE);
        MoveWindow(dec_apply, x + 322, y, 120, 24, TRUE);
        MoveWindow(lbl_dec_in, x, body_y, w, 18, TRUE);
        MoveWindow(dec_in, x, body_y + 20, w, top_h - 20, TRUE);
        MoveWindow(lbl_dec_out, x, body_y + top_h + 6, w, 18, TRUE);
        MoveWindow(dec_out, x, body_y + top_h + 26, w, bot_h, TRUE);

        // Tab 5: Comparer
        MoveWindow(cmp_lines, x, y, 140, 24, TRUE);
        MoveWindow(cmp_bytes, x + 148, y, 120, 24, TRUE);
        MoveWindow(lbl_cmp_left, x, body_y, w / 2 - 4, 18, TRUE);
        MoveWindow(cmp_left, x, body_y + 20, w / 2 - 4, top_h - 20, TRUE);
        MoveWindow(lbl_cmp_right, x + w / 2 + 4, body_y, w - (w / 2 + 4), 18, TRUE);
        MoveWindow(cmp_right, x + w / 2 + 4, body_y + 20, w - (w / 2 + 4), top_h - 20, TRUE);
        MoveWindow(lbl_cmp_out, x, body_y + top_h + 6, w, 18, TRUE);
        MoveWindow(cmp_out, x, body_y + top_h + 26, w, bot_h, TRUE);

        // Tab 6: Sitemap & Scope
        MoveWindow(lbl_scope_host, x, y, 82, 24, TRUE);
        MoveWindow(scope_host, x + 84, y, 180, 24, TRUE);
        MoveWindow(lbl_scope_path, x + 272, y, 72, 24, TRUE);
        MoveWindow(scope_path, x + 346, y, 130, 24, TRUE);
        MoveWindow(scope_add_inc, x + 484, y, 92, 24, TRUE);
        MoveWindow(scope_add_exc, x + 582, y, 92, 24, TRUE);
        MoveWindow(scope_clear, x + 680, y, 86, 24, TRUE);
        MoveWindow(sitemap_refresh, x + 772, y, 118, 24, TRUE);
        MoveWindow(lbl_sitemap, x, body_y, w, 18, TRUE);
        MoveWindow(sitemap_list, x, body_y + 20, w, body_h - 20, TRUE);

        // Tab 7: Scanner
        MoveWindow(scan_run, x, y, 200, 24, TRUE);
        MoveWindow(scan_active, x + 208, y, 210, 24, TRUE);
        MoveWindow(lbl_scan, x, body_y, w, 18, TRUE);
        MoveWindow(scan_list, x, body_y + 20, w, body_h - 20, TRUE);

        // Tab 8: WebSockets
        MoveWindow(ws_clear, x, y, 130, 24, TRUE);
        MoveWindow(lbl_ws_list, x, body_y, w, 18, TRUE);
        MoveWindow(ws_list, x, body_y + 20, w, top_h - 20, TRUE);
        MoveWindow(lbl_ws_detail, x, body_y + top_h + 6, w, 18, TRUE);
        MoveWindow(ws_detail, x, body_y + top_h + 26, w, bot_h, TRUE);

        // Tab 9: Statistics
        MoveWindow(stats_refresh, x, y, 140, 24, TRUE);
        MoveWindow(stats_csv, x + 148, y, 120, 24, TRUE);
        MoveWindow(lbl_stats_list, x, body_y, w, 18, TRUE);
        MoveWindow(stats_list, x, body_y + 20, w, top_h - 20, TRUE);
        MoveWindow(lbl_stats_chart, x, body_y + top_h + 6, w, 18, TRUE);
        MoveWindow(stats_chart, x, body_y + top_h + 26, w, bot_h, TRUE);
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
    for (const auto& [pid, comment] : summary.packet_comments) state.annotations[pid].comment = comment;
    if (!summary.error.empty()) MessageBoxA(state.main_hwnd, summary.error.c_str(), "Capture Read Warning", MB_ICONWARNING | MB_OK);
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

void export_stats_csv_dialog(AppState& state) {
    char path_buf[MAX_PATH] = {};
    OPENFILENAMEA ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = state.main_hwnd;
    ofn.lpstrFilter = "CSV Files (*.csv)\0*.csv\0";
    ofn.lpstrDefExt = "csv";
    ofn.lpstrFile = path_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;
    if (!GetSaveFileNameA(&ofn)) return;
    std::ofstream f(path_buf, std::ios::binary | std::ios::trunc);
    f << analysis::export_statistics_csv(analysis::compute_statistics(state.packets));
    state.set_status(std::string("Exported CSV statistics: ") + path_buf);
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
    try { cfg.port = static_cast<uint16_t>(std::stoul(get_window_text(state.int_port))); }
    catch (const std::exception&) { cfg.port = 80; }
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
        MessageBoxA(state.main_hwnd, "Add an allowed scope rule in the Sitemap & Scope tab first.", "Scope Required", MB_ICONWARNING | MB_OK);
        return;
    }
    if (MessageBoxA(state.main_hwnd, "Run non-destructive active checks (OPTIONS + CORS check) on in-scope targets?",
                    "Confirm Active Scan", MB_YESNO | MB_ICONQUESTION) != IDYES) return;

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

        state->ui_font = CreateFontA(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                     DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                     CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "Segoe UI");
        state->bold_font = CreateFontA(-13, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "Segoe UI");
        state->mono_font = CreateFontA(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                       ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                       CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, "Consolas");
        state->bg_brush = CreateSolidBrush(kDarkBg);
        state->surface_brush = CreateSolidBrush(kDarkSurface);
        state->ctrl_brush = CreateSolidBrush(kDarkControl);

        auto make_edit = [&](int id, const char* initial, DWORD style, bool mono = false) {
            HWND h = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", initial, WS_CHILD | style,
                                     0, 0, 100, 24, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), cs->hInstance, nullptr);
            SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(mono ? state->mono_font : state->ui_font), TRUE);
            state->all_edits.push_back(h);
            return h;
        };
        auto make_btn = [&](int id, const char* text, DWORD extra = 0) {
            HWND h = CreateWindowExA(0, "BUTTON", text, WS_CHILD | extra,
                                     0, 0, 90, 24, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), cs->hInstance, nullptr);
            SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);
            state->all_buttons.push_back(h);
            return h;
        };
        auto make_lv = [&](int id) {
            HWND h = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
                                     WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                     0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), cs->hInstance, nullptr);
            ListView_SetExtendedListViewStyle(h, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
            SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);
            state->all_listviews.push_back(h);
            return h;
        };
        auto make_combo = [&](int id) {
            HWND h = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL,
                                     0, 0, 200, 240, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), cs->hInstance, nullptr);
            SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);
            state->all_combos.push_back(h);
            return h;
        };

        state->tab = CreateWindowExA(0, WC_TABCONTROLA, "", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                                     0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlTab), cs->hInstance, nullptr);
        SendMessageA(state->tab, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);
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
        SendMessageA(state->status, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);

        // Tab 0: Capture
        state->lbl_filter = state->make_label(cs->hInstance, "Display Filter:");
        state->filter_edit = make_edit(kCtrlFilterEdit, "", ES_AUTOHSCROLL);
        set_cue_banner(state->filter_edit, L"e.g. tcp and http or ipv4.src == 10.0.0.0/8");
        state->filter_apply = make_btn(kCtrlFilterApply, "Apply");
        state->filter_clear = make_btn(kCtrlFilterClear, "Clear");
        state->open_quick = make_btn(kCtrlOpenQuick, "Open PCAP...");

        state->lbl_iface = state->make_label(cs->hInstance, "Interface:");
        state->cap_iface = make_combo(kCtrlCapIface);
        {
            std::string if_err;
            state->cached_ifaces = capture::LiveCapture::enumerate_interfaces(if_err);
            std::stable_sort(state->cached_ifaces.begin(), state->cached_ifaces.end(), [](const auto& a, const auto& b) {
                const int score_a = (a.is_up ? 4 : 0) + (a.capture_supported ? 2 : 0) + (!a.is_loopback ? 1 : 0);
                const int score_b = (b.is_up ? 4 : 0) + (b.capture_supported ? 2 : 0) + (!b.is_loopback ? 1 : 0);
                return score_a > score_b;
            });
            for (const auto& iface : state->cached_ifaces) {
                std::string ip_hint;
                for (const auto& a : iface.addresses) {
                    if (a.find(':') == std::string::npos) { ip_hint = a; break; }
                }
                std::string label = iface.description.empty() ? iface.name : iface.description;
                if (!ip_hint.empty()) label += " [" + ip_hint + "]";
                if (!iface.is_up) label += " (down)";
                SendMessageA(state->cap_iface, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label.c_str()));
            }
            if (!state->cached_ifaces.empty()) SendMessageA(state->cap_iface, CB_SETCURSEL, 0, 0);
        }
        state->lbl_bpf = state->make_label(cs->hInstance, "BPF:");
        state->cap_bpf = make_edit(kCtrlCapBpf, "", ES_AUTOHSCROLL);
        set_cue_banner(state->cap_bpf, L"optional (Npcap), e.g. tcp port 80");
        state->cap_promisc = make_btn(kCtrlCapPromisc, "Promiscuous", BS_AUTOCHECKBOX);
        state->cap_start = make_btn(kCtrlCapStart, "Start Capture");
        state->cap_pause = make_btn(kCtrlCapPause, "Pause");
        state->cap_stop = make_btn(kCtrlCapStop, "Stop");

        state->lbl_packets = state->make_label(cs->hInstance, "Captured Packets (click column header to sort; drag divider below to resize)", true);
        state->packet_list = make_lv(kCtrlPacketList);
        add_lv_column(state->packet_list, 0, "No.", 55);
        add_lv_column(state->packet_list, 1, "Time", 90);
        add_lv_column(state->packet_list, 2, "Source", 155);
        add_lv_column(state->packet_list, 3, "Destination", 155);
        add_lv_column(state->packet_list, 4, "Protocol", 75);
        add_lv_column(state->packet_list, 5, "Length", 65);
        add_lv_column(state->packet_list, 6, "Info", 420);

        state->lbl_tree = state->make_label(cs->hInstance, "Protocol Details (select a field to inspect its bytes)", true);
        state->detail_tree = CreateWindowExA(WS_EX_CLIENTEDGE, WC_TREEVIEWA, "",
                                             WS_CHILD | TVS_HASLINES | TVS_LINESATROOT | TVS_HASBUTTONS,
                                             0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlDetailTree), cs->hInstance, nullptr);
        SendMessageA(state->detail_tree, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);

        state->lbl_hex = state->make_label(cs->hInstance, "Hex / ASCII Bytes", true);
        state->hex_view = make_edit(kCtrlHexView, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);

        // Tab 1: Proxy
        state->lbl_proxy_host = state->make_label(cs->hInstance, "Bind:");
        state->proxy_host = make_edit(kCtrlProxyHost, "127.0.0.1", ES_AUTOHSCROLL);
        state->lbl_proxy_port = state->make_label(cs->hInstance, "Port:");
        state->proxy_port = make_edit(kCtrlProxyPort, "8080", ES_AUTOHSCROLL);
        state->proxy_toggle = make_btn(kCtrlProxyToggle, "Start Proxy");
        state->proxy_intercept = make_btn(kCtrlProxyIntercept, "Intercept Req", BS_AUTOCHECKBOX);
        state->proxy_intercept_resp = make_btn(kCtrlProxyInterceptResp, "Intercept Resp", BS_AUTOCHECKBOX);
        state->proxy_mitm = make_btn(kCtrlProxyMitm, "HTTPS MITM", BS_AUTOCHECKBOX);
        state->proxy_forward = make_btn(kCtrlProxyForward, "Forward");
        state->proxy_drop = make_btn(kCtrlProxyDrop, "Drop");
        state->proxy_send_rep = make_btn(kCtrlProxySendRepeater, "Send to Repeater");
        state->proxy_clear = make_btn(kCtrlProxyClear, "Clear");
        state->lbl_proxy_hist = state->make_label(cs->hInstance, "HTTP(S) Proxy History", true);
        state->proxy_list = make_lv(kCtrlProxyList);
        add_lv_column(state->proxy_list, 0, "#", 50);
        add_lv_column(state->proxy_list, 1, "Method", 70);
        add_lv_column(state->proxy_list, 2, "Host", 180);
        add_lv_column(state->proxy_list, 3, "Path", 260);
        add_lv_column(state->proxy_list, 4, "Status", 65);
        add_lv_column(state->proxy_list, 5, "Bytes", 75);
        add_lv_column(state->proxy_list, 6, "Time (ms)", 80);
        state->lbl_proxy_detail = state->make_label(cs->hInstance, "Request / Response Inspector (editable while intercepted)", true);
        state->proxy_detail = make_edit(kCtrlProxyDetail, "", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);

        // Tab 2: Repeater
        state->lbl_rep_host = state->make_label(cs->hInstance, "Target Host:");
        state->rep_host = make_edit(kCtrlRepHost, "127.0.0.1", ES_AUTOHSCROLL);
        state->lbl_rep_port = state->make_label(cs->hInstance, "Port:");
        state->rep_port = make_edit(kCtrlRepPort, "80", ES_AUTOHSCROLL);
        state->rep_send = make_btn(kCtrlRepSend, "Send Request");
        state->lbl_rep_req = state->make_label(cs->hInstance, "HTTP Request", true);
        state->rep_req = make_edit(kCtrlRepReq, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->lbl_rep_resp = state->make_label(cs->hInstance, "HTTP Response", true);
        state->rep_resp = make_edit(kCtrlRepResp, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);

        // Tab 3: Intruder
        state->lbl_int_host = state->make_label(cs->hInstance, "Target Host:");
        state->int_host = make_edit(kCtrlIntHost, "127.0.0.1", ES_AUTOHSCROLL);
        state->lbl_int_port = state->make_label(cs->hInstance, "Port:");
        state->int_port = make_edit(kCtrlIntPort, "80", ES_AUTOHSCROLL);
        state->int_confirm = make_btn(kCtrlIntConfirm, "Confirm target is authorized & in scope", BS_AUTOCHECKBOX);
        state->int_run = make_btn(kCtrlIntRun, "Run Intruder");
        state->lbl_int_tmpl = state->make_label(cs->hInstance, "Request Template (mark payload positions with @@marker@@)", true);
        state->int_tmpl = make_edit(kCtrlIntTmpl, "GET /item?id=@@1@@ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->lbl_int_pay = state->make_label(cs->hInstance, "Payloads (one per line)", true);
        state->int_payloads = make_edit(kCtrlIntPayloads, "1\r\n2\r\n3\r\n", ES_MULTILINE | WS_VSCROLL, true);
        state->lbl_int_res = state->make_label(cs->hInstance, "Intruder Results", true);
        state->int_results = make_lv(kCtrlIntResults);
        add_lv_column(state->int_results, 0, "#", 50);
        add_lv_column(state->int_results, 1, "Payload", 180);
        add_lv_column(state->int_results, 2, "Status", 140);
        add_lv_column(state->int_results, 3, "Bytes", 80);
        add_lv_column(state->int_results, 4, "Time (ms)", 90);

        // Tab 4: Decoder
        state->lbl_dec_op = state->make_label(cs->hInstance, "Transform:");
        state->dec_op = make_combo(kCtrlDecOp);
        const char* dec_ops[] = {
            "URL Encode", "URL Decode", "Base64 Encode", "Base64 Decode",
            "Hex Encode", "Hex Decode", "HTML Encode", "HTML Decode",
            "JSON Pretty", "JSON Minify", "Inspect JWT",
            "Gzip Compress (Hex)", "Gzip Decompress (Hex)"};
        for (const char* op : dec_ops) SendMessageA(state->dec_op, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(op));
        SendMessageA(state->dec_op, CB_SETCURSEL, 0, 0);
        state->dec_apply = make_btn(kCtrlDecApply, "Apply Transform");
        state->lbl_dec_in = state->make_label(cs->hInstance, "Input", true);
        state->dec_in = make_edit(kCtrlDecIn, "", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->lbl_dec_out = state->make_label(cs->hInstance, "Output", true);
        state->dec_out = make_edit(kCtrlDecOut, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);

        // Tab 5: Comparer
        state->cmp_lines = make_btn(kCtrlCmpLines, "Compare Lines (LCS)");
        state->cmp_bytes = make_btn(kCtrlCmpBytes, "Compare Bytes");
        state->lbl_cmp_left = state->make_label(cs->hInstance, "Left Input", true);
        state->cmp_left = make_edit(kCtrlCmpLeft, "", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->lbl_cmp_right = state->make_label(cs->hInstance, "Right Input", true);
        state->cmp_right = make_edit(kCtrlCmpRight, "", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->lbl_cmp_out = state->make_label(cs->hInstance, "Diff Output", true);
        state->cmp_out = make_edit(kCtrlCmpOut, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);

        // Tab 6: Sitemap & Scope
        state->lbl_scope_host = state->make_label(cs->hInstance, "Host Pattern:");
        state->scope_host = make_edit(kCtrlScopeHost, "127.0.0.1", ES_AUTOHSCROLL);
        set_cue_banner(state->scope_host, L"e.g. *.example.com");
        state->lbl_scope_path = state->make_label(cs->hInstance, "Path Prefix:");
        state->scope_path = make_edit(kCtrlScopePath, "/", ES_AUTOHSCROLL);
        set_cue_banner(state->scope_path, L"e.g. /api");
        state->scope_add_inc = make_btn(kCtrlScopeAddInc, "Add Include");
        state->scope_add_exc = make_btn(kCtrlScopeAddExc, "Add Exclude");
        state->scope_clear = make_btn(kCtrlScopeClear, "Clear Scope");
        state->sitemap_refresh = make_btn(kCtrlSitemapRefresh, "Refresh Sitemap");
        state->lbl_sitemap = state->make_label(cs->hInstance, "Observed Endpoints & Scope Status", true);
        state->sitemap_list = make_lv(kCtrlSitemapList);
        add_lv_column(state->sitemap_list, 0, "Host", 200);
        add_lv_column(state->sitemap_list, 1, "Path", 300);
        add_lv_column(state->sitemap_list, 2, "Method", 80);
        add_lv_column(state->sitemap_list, 3, "Last Status", 90);
        add_lv_column(state->sitemap_list, 4, "In Scope", 80);

        // Tab 7: Scanner
        state->scan_run = make_btn(kCtrlScanRun, "Scan Proxy History (Passive)");
        state->scan_active = make_btn(kCtrlScanActive, "Run Scoped Active Checks");
        state->lbl_scan = state->make_label(cs->hInstance, "Security Findings (Passive & Non-Destructive Active Checks)", true);
        state->scan_list = make_lv(kCtrlScanList);
        add_lv_column(state->scan_list, 0, "ID", 150);
        add_lv_column(state->scan_list, 1, "Severity", 70);
        add_lv_column(state->scan_list, 2, "Confidence", 80);
        add_lv_column(state->scan_list, 3, "Host", 150);
        add_lv_column(state->scan_list, 4, "Path", 160);
        add_lv_column(state->scan_list, 5, "Title", 220);
        add_lv_column(state->scan_list, 6, "Evidence", 260);

        // Tab 8: WebSockets
        state->ws_clear = make_btn(kCtrlWsClear, "Clear WS History");
        state->lbl_ws_list = state->make_label(cs->hInstance, "Captured WebSocket Frames (via Proxy)", true);
        state->ws_list = make_lv(kCtrlWsList);
        add_lv_column(state->ws_list, 0, "#", 50);
        add_lv_column(state->ws_list, 1, "Conn", 60);
        add_lv_column(state->ws_list, 2, "Direction", 80);
        add_lv_column(state->ws_list, 3, "Opcode", 90);
        add_lv_column(state->ws_list, 4, "Bytes", 70);
        add_lv_column(state->ws_list, 5, "Preview", 420);
        state->lbl_ws_detail = state->make_label(cs->hInstance, "Selected Frame Payload (Hex / ASCII)", true);
        state->ws_detail = make_edit(kCtrlWsDetail, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);

        // Tab 9: Statistics
        state->stats_refresh = make_btn(kCtrlStatsRefresh, "Refresh Statistics");
        state->stats_csv = make_btn(kCtrlStatsCsvBtn, "Export CSV...");
        state->lbl_stats_list = state->make_label(cs->hInstance, "Observed Conversations", true);
        state->stats_list = make_lv(kCtrlStatsList);
        add_lv_column(state->stats_list, 0, "Endpoint A", 180);
        add_lv_column(state->stats_list, 1, "Endpoint B", 180);
        add_lv_column(state->stats_list, 2, "Protocol", 90);
        add_lv_column(state->stats_list, 3, "Packets", 80);
        add_lv_column(state->stats_list, 4, "Bytes", 90);
        add_lv_column(state->stats_list, 5, "Duration (s)", 95);
        state->lbl_stats_chart = state->make_label(cs->hInstance, "Protocol Hierarchy, Traffic Rate & Flow Sequence Diagram", true);
        state->stats_chart = make_edit(kCtrlStatsChart, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);

        state->update_tab_visibility();
        state->apply_theme();
        state->set_status("Ready - Open a PCAP/PCAPNG file, select an interface and click Start Capture, or start the HTTP Proxy");
        SetTimer(hwnd, kTimerPoll, 200, nullptr);
        return 0;
    }

    case WM_ERASEBKGND:
        if (state && state->dark_mode) {
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(reinterpret_cast<HDC>(wp), &rc, state->bg_brush);
            return 1;
        }
        return DefWindowProcA(hwnd, msg, wp, lp);

    case WM_CTLCOLORSTATIC:
        if (state && state->dark_mode) {
            HDC hdc = reinterpret_cast<HDC>(wp);
            SetTextColor(hdc, kDarkText);
            SetBkColor(hdc, kDarkBg);
            return reinterpret_cast<LRESULT>(state->bg_brush);
        }
        break;

    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX:
        if (state && state->dark_mode) {
            HDC hdc = reinterpret_cast<HDC>(wp);
            SetTextColor(hdc, kDarkText);
            SetBkColor(hdc, kDarkSurface);
            return reinterpret_cast<LRESULT>(state->surface_brush);
        }
        break;

    case WM_CTLCOLORBTN:
        if (state && state->dark_mode) {
            HDC hdc = reinterpret_cast<HDC>(wp);
            SetTextColor(hdc, kDarkText);
            SetBkColor(hdc, kDarkBg);
            return reinterpret_cast<LRESULT>(state->bg_brush);
        }
        break;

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
            const int usable = std::max(120, static_cast<int>(rc.bottom) - 160);
            state->split_percent = std::clamp(((my - 115) * 100) / usable, 20, 75);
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
                    SetWindowTextA(state->proxy_detail, to_crlf(std::string(reinterpret_cast<const char*>(raw.data()), raw.size())).c_str());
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
            } else if (hdr->idFrom == kCtrlWsList && hdr->code == LVN_ITEMCHANGED) {
                auto* lv = reinterpret_cast<NMLISTVIEW*>(lp);
                if ((lv->uNewState & LVIS_SELECTED) != 0 &&
                    lv->iItem >= 0 && static_cast<size_t>(lv->iItem) < state->ws_snapshot.size()) {
                    const auto& m = state->ws_snapshot[static_cast<size_t>(lv->iItem)];
                    SetWindowTextA(state->ws_detail, to_crlf(packet::format_hex_dump(m.payload)).c_str());
                }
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
        case kMenuOpenCapture:
        case kCtrlOpenQuick: open_capture_dialog(*state); break;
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
                for (const auto& r : state->active_scope.rules()) proj.scope_rules.push_back({r.include, r.host_pattern, r.path_prefix});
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
                    for (const auto& r : proj.scope_rules) state->active_scope.add_rule({r.include, r.host_pattern, r.path_prefix});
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
            if (!err.empty()) out << "Capture backend notice: " << err << " (built-in Windows raw IPv4 fallback available when run as Administrator)\n\n";
            for (const auto& iface : ifaces) {
                out << (iface.description.empty() ? iface.name : iface.description)
                    << " [" << (iface.is_up ? "UP" : "DOWN") << ", capture=" << (iface.capture_supported ? "yes" : "no") << "]\n";
                for (const auto& a : iface.addresses) out << "  " << a << "\n";
            }
            MessageBoxA(hwnd, out.str().c_str(), "Network Interfaces", MB_OK | MB_ICONINFORMATION);
            break;
        }
        case kMenuStopCapture:
        case kCtrlCapStop:
            state->live_capture.stop();
            state->set_status("Live capture stopped");
            break;
        case kMenuMarkPacket:
            if (state->selected_packet_row >= 0 && static_cast<size_t>(state->selected_packet_row) < state->visible_indices.size()) {
                const uint64_t pid = state->packets[state->visible_indices[static_cast<size_t>(state->selected_packet_row)]].id;
                state->annotations[pid].marked = !state->annotations[pid].marked;
                state->refresh_packet_list();
            }
            break;
        case kMenuTsMode:
            state->ts_mode = (state->ts_mode + 1) % 3;
            state->refresh_packet_list();
            break;
        case kMenuStats:
            TabCtrl_SetCurSel(state->tab, 9);
            state->active_tab = 9;
            state->update_tab_visibility();
            state->refresh_statistics_tab();
            break;
        case kMenuExportStatsCsv:
        case kCtrlStatsCsvBtn: export_stats_csv_dialog(*state); break;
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
            if (!state->local_ca->generate("Wireglass Local Proxy CA", err)) MessageBoxA(hwnd, err.c_str(), "Local CA Error", MB_ICONERROR | MB_OK);
            else MessageBoxA(hwnd, ("Local CA generated.\n\n" + tls::LocalCa::trust_warning_text()).c_str(), "Local CA Ready", MB_ICONINFORMATION | MB_OK);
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
                MessageBoxA(hwnd, ("Exported CA certificate.\n\n" + tls::LocalCa::trust_warning_text()).c_str(), "CA Certificate Exported", MB_ICONINFORMATION | MB_OK);
            }
            break;
        }
        case kMenuToggleDark:
            state->dark_mode = !state->dark_mode;
            state->apply_theme();
            break;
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
            std::string backend_info;
            const bool has_pcap = capture::LiveCapture::backend_available(backend_info);
            if (!opts.bpf_filter.empty() && has_pcap && !capture::LiveCapture::validate_bpf_filter(opts.bpf_filter, err)) {
                MessageBoxA(hwnd, ("Invalid BPF filter: " + err).c_str(), "BPF Error", MB_ICONERROR | MB_OK);
                break;
            }
            if (!state->live_capture.start(opts, err)) {
                MessageBoxA(hwnd, err.c_str(), "Live Capture", MB_ICONWARNING | MB_OK);
            } else {
                state->set_status("Capturing live on " + state->cached_ifaces[static_cast<size_t>(sel)].description +
                                  (has_pcap ? " (Npcap)" : " (Windows Raw IPv4)"));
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
        case kCtrlWsClear:
            state->http_proxy.clear_ws_history();
            state->ws_snapshot.clear();
            ListView_DeleteAllItems(state->ws_list);
            SetWindowTextA(state->ws_detail, "");
            break;
        case kCtrlStatsRefresh: state->refresh_statistics_tab(); break;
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
            if (state->ui_font) { DeleteObject(state->ui_font); state->ui_font = nullptr; }
            if (state->bold_font) { DeleteObject(state->bold_font); state->bold_font = nullptr; }
            if (state->mono_font) { DeleteObject(state->mono_font); state->mono_font = nullptr; }
            if (state->bg_brush) { DeleteObject(state->bg_brush); state->bg_brush = nullptr; }
            if (state->surface_brush) { DeleteObject(state->surface_brush); state->surface_brush = nullptr; }
            if (state->ctrl_brush) { DeleteObject(state->ctrl_brush); state->ctrl_brush = nullptr; }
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
    AppendMenuA(analysis, MF_STRING, kMenuStats, "&Statistics Tab");
    AppendMenuA(analysis, MF_STRING, kMenuExportStatsCsv, "Export Statistics (&CSV)...");
    AppendMenuA(analysis, MF_STRING, kMenuFollowStream, "&Follow TCP Stream...");
    AppendMenuA(analysis, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(analysis, MF_STRING, kMenuGenerateCa, "&Generate Local Proxy CA");
    AppendMenuA(analysis, MF_STRING, kMenuExportCa, "&Export Local CA Certificate...");
    AppendMenuA(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(analysis), "&Analysis");

    HMENU view = CreatePopupMenu();
    AppendMenuA(view, MF_STRING, kMenuToggleDark, "Toggle &Dark Theme");
    AppendMenuA(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(view), "&View");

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
    wc.hbrBackground = nullptr;
    wc.lpszClassName = "WireglassMainWindow";
    RegisterClassA(&wc);

    AppState state;
    HWND hwnd = CreateWindowExA(
        0, "WireglassMainWindow", "Wireglass", WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1280, 820, nullptr, build_main_menu(), hinst, &state);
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
