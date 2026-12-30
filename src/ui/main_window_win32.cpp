#include "ui/main_window.hpp"

#include "analysis/statistics.hpp"
#include "analysis/traffic_organizer.hpp"
#include "automation/automation_engine.hpp"
#include "capture/live_capture.hpp"
#include "capture/pcap_file.hpp"
#include "filter/display_filter.hpp"
#include "flow/stream_reassembly.hpp"
#include "http/http_message.hpp"
#include "mcp/mcp_server.hpp"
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
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace wireglass::ui {

namespace {

constexpr COLORREF kDarkBg = RGB(24, 24, 27);
constexpr COLORREF kDarkSurface = RGB(30, 30, 34);
constexpr COLORREF kDarkBar = RGB(39, 39, 44);
constexpr COLORREF kDarkActive = RGB(52, 52, 60);
constexpr COLORREF kDarkBorder = RGB(62, 62, 70);
constexpr COLORREF kAccent = RGB(59, 130, 246);
constexpr COLORREF kDarkText = RGB(232, 232, 236);
constexpr COLORREF kDarkMuted = RGB(165, 165, 175);

enum CommandId : int {
    kMenuOpenCapture = 1001,
    kMenuExportPcapng = 1002,
    kMenuExportPcap = 1003,
    kMenuSaveProject = 1004,
    kMenuOpenProject = 1005,
    kMenuImportKeylog = 1006,
    kMenuExit = 1007,

    kMenuMarkPacket = 1012,
    kMenuTsMode = 1013,
    kMenuFollowStream = 1022,
    kMenuGenerateCa = 1023,
    kMenuExportCa = 1024,
    kMenuExportStatsCsv = 1025,
    kMenuToggleDark = 1028,
    kMenuAbout = 1030,

    // Top Toolbar
    kTbOpenPcap = 2001,
    kTbCapStart = 2002,
    kTbCapPause = 2003,
    kTbCapStop = 2004,
    kTbProxyToggle = 2005,
    kTbInterceptReq = 2006,
    kTbInterceptResp = 2007,
    kTbHttpsMitm = 2008,
    kTbScanPassive = 2009,
    kTbScanActive = 2010,

    // Left Sidebar (Sites & Interfaces)
    kCtrlSitesTree = 2100,
    kCtrlScopeHost = 2101,
    kCtrlScopePath = 2102,
    kCtrlScopeInc = 2103,
    kCtrlScopeExc = 2104,
    kCtrlScopeClear = 2105,

    // Top Workspace Tabs
    kCtrlTopTab = 2200,
    kCtrlDetailTree = 2201,
    kCtrlHexView = 2202,
    kCtrlHttpReqView = 2203,
    kCtrlHttpRespView = 2204,
    kCtrlHttpForward = 2205,
    kCtrlHttpDrop = 2206,
    kCtrlHttpToRep = 2207,

    kCtrlRepHost = 2220,
    kCtrlRepPort = 2221,
    kCtrlRepSend = 2222,
    kCtrlRepReq = 2223,
    kCtrlRepResp = 2224,

    kCtrlIntHost = 2240,
    kCtrlIntPort = 2241,
    kCtrlIntConfirm = 2242,
    kCtrlIntRun = 2243,
    kCtrlIntTmpl = 2244,
    kCtrlIntPayloads = 2245,
    kCtrlIntResults = 2246,

    kCtrlDecOp = 2260,
    kCtrlDecApply = 2261,
    kCtrlDecIn = 2262,
    kCtrlDecOut = 2263,
    kCtrlCmpLines = 2264,
    kCtrlCmpBytes = 2265,
    kCtrlCmpLeft = 2266,
    kCtrlCmpRight = 2267,
    kCtrlCmpOut = 2268,

    kCtrlMcpHost = 2280,
    kCtrlMcpPort = 2281,
    kCtrlMcpToggle = 2282,
    kCtrlMcpCopy = 2283,
    kCtrlAutoRun = 2284,
    kCtrlAutoToggle = 2285,
    kCtrlAutoList = 2286,
    kCtrlAutoLog = 2287,

    // Bottom Activity Tabs
    kCtrlBotTab = 2300,
    kCtrlFilterEdit = 2301,
    kCtrlFilterApply = 2302,
    kCtrlFilterClear = 2303,
    kCtrlBpfEdit = 2304,
    kCtrlPromisc = 2305,
    kCtrlPacketList = 2306,

    kCtrlProxyHost = 2320,
    kCtrlProxyPort = 2321,
    kCtrlProxyClear = 2322,
    kCtrlProxyList = 2323,

    kCtrlAlertsList = 2330,
    kCtrlWsClear = 2340,
    kCtrlWsList = 2341,

    kCtrlStatsRefresh = 2350,
    kCtrlStatsCsv = 2351,
    kCtrlStatsList = 2352,
    kCtrlStatsChart = 2353,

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
        if (input[i] == '\n' && (i == 0 || input[i - 1] != '\r')) out.push_back('\r');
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
    if (FAILED(DwmSetWindowAttribute(hwnd, 20, &val, sizeof(val)))) {
        DwmSetWindowAttribute(hwnd, 19, &val, sizeof(val));
    }
}

LRESULT CALLBACK dark_tab_subclass(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR ref_data) {
    const bool* dark_ptr = reinterpret_cast<const bool*>(ref_data);
    if (dark_ptr && *dark_ptr) {
        if (msg == WM_ERASEBKGND) {
            RECT rc{};
            GetClientRect(hwnd, &rc);
            HBRUSH br = CreateSolidBrush(kDarkBar);
            FillRect(reinterpret_cast<HDC>(wp), &rc, br);
            DeleteObject(br);
            return 1;
        }
        if (msg == WM_PAINT) {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            HBRUSH bar_br = CreateSolidBrush(kDarkBar);
            FillRect(hdc, &rc, bar_br);
            DeleteObject(bar_br);

            HPEN border_pen = CreatePen(PS_SOLID, 1, kDarkBorder);
            HGDIOBJ old_pen = SelectObject(hdc, border_pen);
            MoveToEx(hdc, rc.left, rc.bottom - 1, nullptr);
            LineTo(hdc, rc.right, rc.bottom - 1);
            SelectObject(hdc, old_pen);
            DeleteObject(border_pen);

            const int count = TabCtrl_GetItemCount(hwnd);
            const int cur = TabCtrl_GetCurSel(hwnd);
            HFONT font = reinterpret_cast<HFONT>(SendMessageA(hwnd, WM_GETFONT, 0, 0));
            HGDIOBJ old_font = font ? SelectObject(hdc, font) : nullptr;
            SetBkMode(hdc, TRANSPARENT);

            for (int i = 0; i < count; ++i) {
                RECT tr{};
                TabCtrl_GetItemRect(hwnd, i, &tr);
                tr.top = 0;
                tr.bottom = rc.bottom - 1;
                if (i == cur) {
                    HBRUSH act_br = CreateSolidBrush(kDarkActive);
                    FillRect(hdc, &tr, act_br);
                    DeleteObject(act_br);
                    RECT accent{tr.left, tr.bottom - 2, tr.right, tr.bottom};
                    HBRUSH acc_br = CreateSolidBrush(kAccent);
                    FillRect(hdc, &accent, acc_br);
                    DeleteObject(acc_br);
                    SetTextColor(hdc, kDarkText);
                } else {
                    SetTextColor(hdc, kDarkMuted);
                }
                char text[64] = {};
                TCITEMA ti{};
                ti.mask = TCIF_TEXT;
                ti.pszText = text;
                ti.cchTextMax = sizeof(text);
                TabCtrl_GetItem(hwnd, i, &ti);
                DrawTextA(hdc, text, -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }

            if (old_font) SelectObject(hdc, old_font);
            EndPaint(hwnd, &ps);
            return 0;
        }
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

LRESULT CALLBACK dark_header_subclass(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR ref_data) {
    const bool* dark_ptr = reinterpret_cast<const bool*>(ref_data);
    if (dark_ptr && *dark_ptr && msg == WM_ERASEBKGND) {
        RECT rc{};
        GetClientRect(hwnd, &rc);
        HBRUSH br = CreateSolidBrush(kDarkBar);
        FillRect(reinterpret_cast<HDC>(wp), &rc, br);
        DeleteObject(br);
        return 1;
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

LRESULT CALLBACK dark_lv_subclass(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR ref_data) {
    const bool* dark_ptr = reinterpret_cast<const bool*>(ref_data);
    if (dark_ptr && *dark_ptr && msg == WM_NOTIFY) {
        auto* nm = reinterpret_cast<NMHDR*>(lp);
        if (nm->hwndFrom == ListView_GetHeader(hwnd) && nm->code == NM_CUSTOMDRAW) {
            auto* cd = reinterpret_cast<NMCUSTOMDRAW*>(lp);
            if (cd->dwDrawStage == CDDS_PREPAINT) {
                return CDRF_NOTIFYITEMDRAW;
            }
            if (cd->dwDrawStage == CDDS_ITEMPREPAINT) {
                HBRUSH br = CreateSolidBrush(kDarkBar);
                FillRect(cd->hdc, &cd->rc, br);
                DeleteObject(br);

                HPEN pen = CreatePen(PS_SOLID, 1, kDarkBorder);
                HGDIOBJ old_p = SelectObject(cd->hdc, pen);
                MoveToEx(cd->hdc, cd->rc.right - 1, cd->rc.top + 3, nullptr);
                LineTo(cd->hdc, cd->rc.right - 1, cd->rc.bottom - 3);
                MoveToEx(cd->hdc, cd->rc.left, cd->rc.bottom - 1, nullptr);
                LineTo(cd->hdc, cd->rc.right, cd->rc.bottom - 1);
                SelectObject(cd->hdc, old_p);
                DeleteObject(pen);

                char text[128] = {};
                HDITEMA hdi{};
                hdi.mask = HDI_TEXT;
                hdi.pszText = text;
                hdi.cchTextMax = sizeof(text);
                Header_GetItem(nm->hwndFrom, static_cast<int>(cd->dwItemSpec), &hdi);

                RECT tr = cd->rc;
                tr.left += 6;
                SetBkMode(cd->hdc, TRANSPARENT);
                SetTextColor(cd->hdc, kDarkText);
                DrawTextA(cd->hdc, text, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                return CDRF_SKIPDEFAULT;
            }
        }
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

struct AppState {
    HWND main_hwnd = nullptr;
    HFONT ui_font = nullptr;
    HFONT bold_font = nullptr;
    HFONT mono_font = nullptr;
    HBRUSH bg_brush = nullptr;
    HBRUSH surface_brush = nullptr;
    HBRUSH bar_brush = nullptr;
    bool dark_mode = true;

    std::vector<HWND> all_listviews;
    std::vector<HWND> all_trees;
    std::vector<HWND> all_edits;
    std::vector<HWND> all_buttons;
    std::vector<HWND> all_combos;

    // Toolbar
    HWND tb_open = nullptr;
    HWND tb_cap_start = nullptr;
    HWND tb_cap_pause = nullptr;
    HWND tb_cap_stop = nullptr;
    HWND tb_proxy_toggle = nullptr;
    HWND tb_int_req = nullptr;
    HWND tb_int_resp = nullptr;
    HWND tb_mitm = nullptr;
    HWND tb_scan_passive = nullptr;
    HWND tb_scan_active = nullptr;

    // Left Sidebar
    HWND lbl_sites = nullptr;
    HWND sites_tree = nullptr;
    HWND lbl_scope = nullptr;
    HWND scope_host = nullptr;
    HWND scope_path = nullptr;
    HWND scope_inc = nullptr;
    HWND scope_exc = nullptr;
    HWND scope_clear = nullptr;

    // Top Workspace Tabs
    HWND top_tab = nullptr;
    int top_active = 0;

    HWND lbl_tree = nullptr;
    HWND detail_tree = nullptr;
    HWND lbl_hex = nullptr;
    HWND hex_view = nullptr;

    HWND http_forward = nullptr;
    HWND http_drop = nullptr;
    HWND http_to_rep = nullptr;
    HWND lbl_http_req = nullptr;
    HWND http_req_view = nullptr;
    HWND lbl_http_resp = nullptr;
    HWND http_resp_view = nullptr;

    HWND lbl_rep_host = nullptr;
    HWND rep_host = nullptr;
    HWND lbl_rep_port = nullptr;
    HWND rep_port = nullptr;
    HWND rep_send = nullptr;
    HWND lbl_rep_req = nullptr;
    HWND rep_req = nullptr;
    HWND lbl_rep_resp = nullptr;
    HWND rep_resp = nullptr;

    HWND lbl_int_host = nullptr;
    HWND int_host = nullptr;
    HWND lbl_int_port = nullptr;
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

    HWND lbl_mcp = nullptr;
    HWND mcp_host = nullptr;
    HWND mcp_port = nullptr;
    HWND mcp_toggle = nullptr;
    HWND mcp_copy = nullptr;
    HWND auto_run = nullptr;
    HWND auto_toggle = nullptr;
    HWND auto_list = nullptr;
    HWND auto_log = nullptr;

    // Bottom Activity Tabs
    HWND bot_tab = nullptr;
    int bot_active = 0;

    HWND lbl_filter = nullptr;
    HWND filter_edit = nullptr;
    HWND filter_apply = nullptr;
    HWND filter_clear = nullptr;
    HWND lbl_bpf = nullptr;
    HWND bpf_edit = nullptr;
    HWND promisc_chk = nullptr;
    HWND packet_list = nullptr;

    HWND lbl_proxy_bind = nullptr;
    HWND proxy_host = nullptr;
    HWND lbl_proxy_port = nullptr;
    HWND proxy_port = nullptr;
    HWND proxy_clear = nullptr;
    HWND proxy_list = nullptr;

    HWND alerts_list = nullptr;
    HWND ws_clear = nullptr;
    HWND ws_list = nullptr;

    HWND stats_refresh = nullptr;
    HWND stats_csv = nullptr;
    HWND stats_list = nullptr;
    HWND stats_chart = nullptr;

    // Dark Status Bar
    HWND status_bar = nullptr;

    // Splitters
    int left_width = 260;
    int top_percent = 46;
    int hsplit_y = 0;
    bool drag_vsplit = false;
    bool drag_hsplit = false;

    // Core State
    int ts_mode = 0;
    int sort_col = 0;
    bool sort_asc = true;
    int selected_iface_idx = 0;
    std::vector<capture::NetworkInterface> cached_ifaces;
    std::vector<packet::Packet> packets;
    std::vector<analysis::PacketOrigin> packet_origins;
    analysis::TrafficOrganizer organizer;
    std::string tree_filter_process;
    std::string tree_filter_host;
    std::string tree_filter_protocol;
    struct TreeNodeAction {
        enum class Kind { none, select_iface, show_all, filter_process, filter_host, filter_protocol };
        Kind kind = Kind::none;
        int iface_idx = -1;
        std::string value;
    };
    std::vector<TreeNodeAction> tree_actions;
    uint64_t last_proc_refresh_tick = 0;
    std::map<uint64_t, packet::PacketAnnotation> annotations;
    std::vector<size_t> visible_indices;
    int selected_packet_row = -1;
    filter::DisplayFilter active_filter;
    capture::LiveCapture live_capture;
    std::shared_ptr<tls::LocalCa> local_ca = std::make_shared<tls::LocalCa>();
    tls::TlsKeyLog keylog;
    proxy::HttpProxy http_proxy;
    proxy::Scope active_scope;
    mcp::McpServer mcp_server;
    std::vector<tools::ScannerFinding> auto_findings;
    std::vector<http::HttpExchange> proxy_snapshot;
    std::vector<http::WsMessageRecord> ws_snapshot;
    uint64_t active_intercept_id = 0;
    bool active_intercept_is_resp = false;
    std::string current_capture_path;

    HWND make_label(HINSTANCE inst, const char* text, bool bold = false) {
        HWND h = CreateWindowExA(0, "STATIC", text, WS_CHILD | SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX,
                                 0, 0, 100, 20, main_hwnd, nullptr, inst, nullptr);
        SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(bold ? bold_font : ui_font), TRUE);
        return h;
    }

    void set_status(const std::string& text) {
        SetWindowTextA(status_bar, ("  " + text).c_str());
    }

    void apply_theme() {
        apply_dark_titlebar(main_hwnd, dark_mode);
        const wchar_t* theme = dark_mode ? L"DarkMode_Explorer" : L"Explorer";
        const COLORREF surf = dark_mode ? kDarkSurface : GetSysColor(COLOR_WINDOW);
        const COLORREF fg = dark_mode ? kDarkText : GetSysColor(COLOR_WINDOWTEXT);

        for (HWND lv : all_listviews) {
            SetWindowTheme(lv, theme, nullptr);
            ListView_SetBkColor(lv, surf);
            ListView_SetTextBkColor(lv, surf);
            ListView_SetTextColor(lv, fg);
        }
        for (HWND tv : all_trees) {
            SetWindowTheme(tv, theme, nullptr);
            TreeView_SetBkColor(tv, surf);
            TreeView_SetTextColor(tv, fg);
            TreeView_SetLineColor(tv, dark_mode ? kDarkBorder : RGB(180, 180, 180));
        }
        for (HWND e : all_edits) SetWindowTheme(e, theme, nullptr);
        for (HWND b : all_buttons) SetWindowTheme(b, theme, nullptr);
        for (HWND c : all_combos) SetWindowTheme(c, dark_mode ? L"DarkMode_CFD" : L"CFD", nullptr);
        RedrawWindow(main_hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
    }

    void populate_sites_tree() {
        TreeView_DeleteAllItems(sites_tree);
        tree_actions.clear();

        auto add_node = [&](HTREEITEM parent, const std::string& label, TreeNodeAction action) -> HTREEITEM {
            const LPARAM idx = static_cast<LPARAM>(tree_actions.size());
            tree_actions.push_back(std::move(action));
            TVINSERTSTRUCTA ins{};
            ins.hParent = parent;
            ins.hInsertAfter = TVI_LAST;
            ins.item.mask = TVIF_TEXT | TVIF_PARAM;
            ins.item.pszText = const_cast<char*>(label.c_str());
            ins.item.lParam = idx;
            return TreeView_InsertItem(sites_tree, &ins);
        };

        HTREEITEM all_node = add_node(
            TVI_ROOT,
            "All Traffic (" + std::to_string(packets.size()) + " pkts)",
            {TreeNodeAction::Kind::show_all, -1, {}});
        (void)all_node;

        HTREEITEM if_parent = add_node(TVI_ROOT, "Capture Interfaces", {});
        for (size_t i = 0; i < cached_ifaces.size(); ++i) {
            const auto& iface = cached_ifaces[i];
            std::string ip_hint;
            for (const auto& a : iface.addresses) {
                if (a.find(':') == std::string::npos) { ip_hint = a; break; }
            }
            std::string label = iface.description.empty() ? iface.name : iface.description;
            if (!ip_hint.empty()) label += " [" + ip_hint + "]";
            if (static_cast<int>(i) == selected_iface_idx) label = "> " + label;
            add_node(if_parent, label, {TreeNodeAction::Kind::select_iface, static_cast<int>(i), {}});
        }
        TreeView_Expand(sites_tree, if_parent, TVE_EXPAND);

        HTREEITEM apps_parent = add_node(
            TVI_ROOT,
            "Applications (" + std::to_string(organizer.processes().size()) + ")",
            {TreeNodeAction::Kind::show_all, -1, {}});
        for (const auto& [pname, pgroup] : organizer.processes()) {
            const std::string plabel = pname + " (" + std::to_string(pgroup.packet_count) + ")";
            HTREEITEM pnode = add_node(apps_parent, plabel, {TreeNodeAction::Kind::filter_process, -1, pname});
            for (const auto& [hip, hgroup] : pgroup.hosts) {
                std::string hlabel = hgroup.hostname.empty() ? hip : (hgroup.hostname + " [" + hip + "]");
                hlabel += " (" + std::to_string(hgroup.packet_count) + ")";
                add_node(pnode, hlabel, {TreeNodeAction::Kind::filter_host, -1, hip});
            }
        }
        TreeView_Expand(sites_tree, apps_parent, TVE_EXPAND);

        HTREEITEM hosts_parent = add_node(
            TVI_ROOT,
            "Hosts & Domains (" + std::to_string(organizer.hosts().size()) + ")",
            {TreeNodeAction::Kind::show_all, -1, {}});
        for (const auto& [hip, hgroup] : organizer.hosts()) {
            std::string hlabel = hgroup.hostname.empty() ? hip : (hgroup.hostname + " (" + hip + ")");
            if (!hgroup.services.empty()) {
                hlabel += " [" + hgroup.services.begin()->first + "]";
            }
            hlabel += " - " + std::to_string(hgroup.packet_count);
            add_node(hosts_parent, hlabel, {TreeNodeAction::Kind::filter_host, -1, hip});
        }
        TreeView_Expand(sites_tree, hosts_parent, TVE_EXPAND);

        HTREEITEM proto_parent = add_node(
            TVI_ROOT,
            "Protocols (" + std::to_string(organizer.protocols().size()) + ")",
            {TreeNodeAction::Kind::show_all, -1, {}});
        for (const auto& [proto, cnt] : organizer.protocols()) {
            add_node(
                proto_parent,
                proto + " (" + std::to_string(cnt) + ")",
                {TreeNodeAction::Kind::filter_protocol, -1, proto});
        }

        HTREEITEM sites_parent = add_node(TVI_ROOT, "Sites (Proxy)", {});
        const auto site_tree = analysis::TrafficOrganizer::build_hierarchical_sites(http_proxy.history(), active_scope);
        auto insert_site_node = [&](auto&& self, HTREEITEM parent, const analysis::SiteTreeNode& node) -> void {
            std::string label = node.label;
            if (node.in_scope && node.is_folder) label += " [in scope]";
            if (!node.is_folder && node.last_status > 0) label += " [" + std::to_string(node.last_status) + "]";
            HTREEITEM item = add_node(parent, label, {});
            for (const auto& [k, child] : node.children) {
                self(self, item, child);
            }
            if (node.is_folder) TreeView_Expand(sites_tree, item, TVE_EXPAND);
        };
        for (const auto& [origin, root] : site_tree) {
            insert_site_node(insert_site_node, sites_parent, root);
        }
        TreeView_Expand(sites_tree, sites_parent, TVE_EXPAND);
    }

    void refresh_packet_list() {
        visible_indices.clear();
        for (size_t i = 0; i < packets.size(); ++i) {
            const auto it = annotations.find(packets[i].id);
            const packet::PacketAnnotation* ann = it == annotations.end() ? nullptr : &it->second;
            if (!active_filter.matches(packets[i], ann)) continue;
            if (!tree_filter_process.empty() && i < packet_origins.size() &&
                packet_origins[i].process_name != tree_filter_process) continue;
            if (!tree_filter_host.empty() &&
                packets[i].source_endpoint != tree_filter_host &&
                packets[i].destination_endpoint != tree_filter_host) continue;
            if (!tree_filter_protocol.empty() &&
                packets[i].top_protocol != tree_filter_protocol) continue;
            visible_indices.push_back(i);
        }

        std::sort(visible_indices.begin(), visible_indices.end(), [&](size_t a, size_t b) {
            const auto& pa = packets[a];
            const auto& pb = packets[b];
            bool less = false;
            switch (sort_col) {
            case 2: less = (a < packet_origins.size() ? packet_origins[a].process_name : "") <
                           (b < packet_origins.size() ? packet_origins[b].process_name : ""); break;
            case 3: less = pa.source_endpoint < pb.source_endpoint; break;
            case 4: less = pa.destination_endpoint < pb.destination_endpoint; break;
            case 5: less = pa.top_protocol < pb.top_protocol; break;
            case 6: less = pa.captured_length < pb.captured_length; break;
            default: less = pa.id < pb.id; break;
            }
            return sort_asc ? less : !less;
        });

        ListView_DeleteAllItems(packet_list);
        const bool has_first = !packets.empty();
        const packet::Timestamp first_ts = has_first ? packets.front().timestamp : packet::Timestamp{};
        packet::Timestamp prev_ts = first_ts;

        for (size_t row_idx = 0; row_idx < visible_indices.size(); ++row_idx) {
            const size_t idx = visible_indices[row_idx];
            const auto& pkt = packets[idx];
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

            const std::string proc_str = idx < packet_origins.size() ? packet_origins[idx].process_name : "";
            const std::string src_str = organizer.format_endpoint(pkt.source_endpoint);
            const std::string dst_str = organizer.format_endpoint(pkt.destination_endpoint);

            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = row;
            item.pszText = const_cast<char*>(id_str.c_str());
            ListView_InsertItem(packet_list, &item);
            ListView_SetItemText(packet_list, row, 1, time_buf);
            ListView_SetItemText(packet_list, row, 2, const_cast<char*>(proc_str.c_str()));
            ListView_SetItemText(packet_list, row, 3, const_cast<char*>(src_str.c_str()));
            ListView_SetItemText(packet_list, row, 4, const_cast<char*>(dst_str.c_str()));
            ListView_SetItemText(packet_list, row, 5, const_cast<char*>(pkt.top_protocol.c_str()));
            ListView_SetItemText(packet_list, row, 6, const_cast<char*>(len_str.c_str()));
            ListView_SetItemText(packet_list, row, 7, const_cast<char*>(pkt.info.c_str()));
        }

        std::ostringstream st;
        st << "Packets: " << packets.size() << " (shown: " << visible_indices.size() << ")";
        if (!tree_filter_process.empty()) st << "  |  App: " << tree_filter_process;
        if (!tree_filter_host.empty()) st << "  |  Host: " << organizer.format_endpoint(tree_filter_host);
        if (!tree_filter_protocol.empty()) st << "  |  Protocol: " << tree_filter_protocol;
        if (live_capture.running()) st << "  |  Live Capture: ACTIVE";
        if (http_proxy.running()) st << "  |  Proxy: 127.0.0.1:" << http_proxy.bound_port();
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
            if (layer.status != packet::DecodeStatus::ok && !layer.diagnostic.empty()) label += " [" + layer.diagnostic + "]";

            TVINSERTSTRUCTA ins{};
            ins.hParent = TVI_ROOT;
            ins.hInsertAfter = TVI_LAST;
            ins.item.mask = TVIF_TEXT | TVIF_PARAM;
            ins.item.pszText = const_cast<char*>(label.c_str());
            ins.item.lParam = static_cast<LPARAM>((layer.range.offset << 16) | (layer.range.length & 0xFFFFu));
            HTREEITEM parent = TreeView_InsertItem(detail_tree, &ins);

            for (const auto& field : layer.fields) {
                std::string flabel = field.display_name + ": " + field.display_value +
                                     " [" + std::to_string(field.range.offset) + "+" + std::to_string(field.range.length) + "]";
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
        if (top_active != 0) {
            TabCtrl_SetCurSel(top_tab, 0);
            top_active = 0;
            update_visibility();
            InvalidateRect(top_tab, nullptr, TRUE);
        }
    }

    void highlight_hex_range(size_t offset, size_t length) {
        if (selected_packet_row < 0 || static_cast<size_t>(selected_packet_row) >= visible_indices.size()) return;
        const auto& pkt = packets[visible_indices[static_cast<size_t>(selected_packet_row)]];
        const auto raw = pkt.bytes();
        if (offset >= raw.size() || length == 0) return;
        const size_t clamped = std::min(length, raw.size() - offset);
        std::ostringstream out;
        out << "Selected bytes [" << offset << ".." << (offset + clamped) << "] (" << clamped << " B):\n"
            << packet::format_hex_dump(raw.subspan(offset, clamped))
            << "\n\nFull packet (" << raw.size() << " B):\n"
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
        populate_sites_tree();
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
            std::string preview = m.opcode == 1
                                      ? std::string(reinterpret_cast<const char*>(m.payload.data()), std::min<size_t>(m.payload.size(), 64))
                                      : "[binary " + len_s + " bytes]";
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
        out << "\n=== Packet Rate (packets/sec) ===\n";
        size_t max_p = 1;
        for (const auto& tb : stats.rate_series) max_p = std::max(max_p, tb.packets);
        for (const auto& tb : stats.rate_series) {
            const size_t bars = (tb.packets * 24) / max_p;
            out << "  t=" << tb.second << " | " << std::string(std::max<size_t>(1, bars), '#')
                << " " << tb.packets << " pkts (" << tb.bytes << " B)\n";
        }
        out << "\n=== Flow Sequence (first 25) ===\n";
        for (size_t i = 0; i < std::min<size_t>(packets.size(), 25); ++i) {
            const auto& p = packets[i];
            out << "  #" << p.id << " " << p.source_endpoint << " -> " << p.destination_endpoint
                << " [" << p.top_protocol << "] " << p.info << "\n";
        }
        SetWindowTextA(stats_chart, to_crlf(out.str()).c_str());
    }

    void refresh_automations_tab() {
        ListView_DeleteAllItems(auto_list);
        const auto rules = mcp_server.automations().rules();
        for (size_t i = 0; i < rules.size(); ++i) {
            const auto& r = rules[i];
            const std::string runs = std::to_string(r.run_count);
            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = static_cast<int>(i);
            item.pszText = const_cast<char*>(r.name.c_str());
            ListView_InsertItem(auto_list, &item);
            ListView_SetItemText(auto_list, static_cast<int>(i), 1, const_cast<char*>(automation::trigger_kind_name(r.trigger)));
            ListView_SetItemText(auto_list, static_cast<int>(i), 2, const_cast<char*>(r.condition.c_str()));
            ListView_SetItemText(auto_list, static_cast<int>(i), 3, const_cast<char*>(automation::action_kind_name(r.action)));
            ListView_SetItemText(auto_list, static_cast<int>(i), 4, const_cast<char*>(r.enabled ? "yes" : "no"));
            ListView_SetItemText(auto_list, static_cast<int>(i), 5, const_cast<char*>(runs.c_str()));
        }

        std::ostringstream log_out;
        log_out << "MCP HTTP Server: " << (mcp_server.http_running() ? ("RUNNING on port " + std::to_string(mcp_server.http_port())) : "stopped") << "\n"
                << "MCP Stdio Binary: wireglass_mcp.exe (click 'Copy MCP Config' for Claude/Cursor/Antigravity)\n\n"
                << "=== Automation Execution Log ===\n";
        for (const auto& entry : mcp_server.automations().logs()) {
            log_out << "[" << entry.timestamp_sec << "] " << (entry.ok ? "OK " : "ERR ")
                    << entry.rule_name << ": " << entry.detail << "\n";
        }
        SetWindowTextA(auto_log, to_crlf(log_out.str()).c_str());
    }

    void update_visibility() {
        auto show = [](HWND h, bool v) { ShowWindow(h, v ? SW_SHOW : SW_HIDE); };

        const bool t0 = (top_active == 0);
        show(lbl_tree, t0); show(detail_tree, t0); show(lbl_hex, t0); show(hex_view, t0);

        const bool t1 = (top_active == 1);
        show(http_forward, t1); show(http_drop, t1); show(http_to_rep, t1);
        show(lbl_http_req, t1); show(http_req_view, t1); show(lbl_http_resp, t1); show(http_resp_view, t1);

        const bool t2 = (top_active == 2);
        show(lbl_rep_host, t2); show(rep_host, t2); show(lbl_rep_port, t2); show(rep_port, t2); show(rep_send, t2);
        show(lbl_rep_req, t2); show(rep_req, t2); show(lbl_rep_resp, t2); show(rep_resp, t2);

        const bool t3 = (top_active == 3);
        show(lbl_int_host, t3); show(int_host, t3); show(lbl_int_port, t3); show(int_port, t3);
        show(int_confirm, t3); show(int_run, t3);
        show(int_tmpl, t3); show(int_payloads, t3); show(int_results, t3);

        const bool t4 = (top_active == 4);
        show(dec_op, t4); show(dec_apply, t4); show(dec_in, t4); show(dec_out, t4);
        show(cmp_lines, t4); show(cmp_bytes, t4); show(cmp_left, t4); show(cmp_right, t4); show(cmp_out, t4);

        const bool t5 = (top_active == 5);
        show(lbl_mcp, t5); show(mcp_host, t5); show(mcp_port, t5); show(mcp_toggle, t5); show(mcp_copy, t5);
        show(auto_run, t5); show(auto_toggle, t5); show(auto_list, t5); show(auto_log, t5);

        const bool b0 = (bot_active == 0);
        show(lbl_filter, b0); show(filter_edit, b0); show(filter_apply, b0); show(filter_clear, b0);
        show(lbl_bpf, b0); show(bpf_edit, b0); show(promisc_chk, b0); show(packet_list, b0);

        const bool b1 = (bot_active == 1);
        show(lbl_proxy_bind, b1); show(proxy_host, b1); show(lbl_proxy_port, b1); show(proxy_port, b1);
        show(proxy_clear, b1); show(proxy_list, b1);

        const bool b2 = (bot_active == 2);
        show(alerts_list, b2);

        const bool b3 = (bot_active == 3);
        show(ws_clear, b3); show(ws_list, b3);

        const bool b4 = (bot_active == 4);
        show(stats_refresh, b4); show(stats_csv, b4); show(stats_list, b4); show(stats_chart, b4);
    }

    void layout(int width, int height) {
        const int tb_h = 34;
        const int st_h = 24;
        const int pad = 6;

        // Top Toolbar
        int tx = pad;
        auto place_tb = [&](HWND h, int w) {
            MoveWindow(h, tx, 5, w, 24, TRUE);
            tx += w + 5;
        };
        place_tb(tb_open, 88);
        place_tb(tb_cap_start, 96);
        place_tb(tb_cap_pause, 62);
        place_tb(tb_cap_stop, 56);
        tx += 10;
        place_tb(tb_proxy_toggle, 92);
        place_tb(tb_int_req, 106);
        place_tb(tb_int_resp, 114);
        place_tb(tb_mitm, 100);
        tx += 10;
        place_tb(tb_scan_passive, 98);
        place_tb(tb_scan_active, 92);

        // Status Bar
        MoveWindow(status_bar, 0, height - st_h, width, st_h, TRUE);

        // Main Area below toolbar
        const int main_y = tb_h + 2;
        const int main_h = std::max(200, height - main_y - st_h - 2);
        const int lw = std::clamp(left_width, 180, std::max(200, width / 2));

        // Left Sidebar (Sites & Interfaces + Scope)
        const int scope_h = 84;
        MoveWindow(lbl_sites, pad, main_y + 2, lw - pad, 18, TRUE);
        MoveWindow(sites_tree, pad, main_y + 22, lw - pad, std::max(80, main_h - 22 - scope_h - 6), TRUE);
        const int sc_y = main_y + main_h - scope_h;
        MoveWindow(lbl_scope, pad, sc_y, lw - pad, 18, TRUE);
        MoveWindow(scope_host, pad, sc_y + 20, (lw - pad - 4) * 6 / 10, 24, TRUE);
        MoveWindow(scope_path, pad + (lw - pad - 4) * 6 / 10 + 4, sc_y + 20, (lw - pad - 4) - (lw - pad - 4) * 6 / 10 - 4, 24, TRUE);
        const int sb_w = (lw - pad - 8) / 3;
        MoveWindow(scope_inc, pad, sc_y + 50, sb_w, 24, TRUE);
        MoveWindow(scope_exc, pad + sb_w + 4, sc_y + 50, sb_w, 24, TRUE);
        MoveWindow(scope_clear, pad + (sb_w + 4) * 2, sc_y + 50, lw - pad - (sb_w + 4) * 2, 24, TRUE);

        // Right Area
        const int rx = lw + 6;
        const int rw = std::max(300, width - rx - pad);
        const int top_h = (main_h * std::clamp(top_percent, 25, 75)) / 100;
        const int bot_y = main_y + top_h + 6;
        const int bot_h = std::max(120, main_h - top_h - 6);
        hsplit_y = main_y + top_h + 3;

        // Top Pane Tab Bar (28px tall strip ONLY — zero white page box!)
        const int tab_h = 28;
        MoveWindow(top_tab, rx, main_y, rw, tab_h, TRUE);
        const int ty = main_y + tab_h + 4;
        const int th = std::max(60, top_h - tab_h - 4);

        // Top Tab 0: Packet Inspector
        MoveWindow(lbl_tree, rx, ty, rw / 2 - 4, 18, TRUE);
        MoveWindow(detail_tree, rx, ty + 20, rw / 2 - 4, th - 20, TRUE);
        MoveWindow(lbl_hex, rx + rw / 2 + 4, ty, rw - (rw / 2 + 4), 18, TRUE);
        MoveWindow(hex_view, rx + rw / 2 + 4, ty + 20, rw - (rw / 2 + 4), th - 20, TRUE);

        // Top Tab 1: HTTP Inspector (Request | Response)
        MoveWindow(http_forward, rx, ty, 78, 24, TRUE);
        MoveWindow(http_drop, rx + 84, ty, 64, 24, TRUE);
        MoveWindow(http_to_rep, rx + 154, ty, 120, 24, TRUE);
        MoveWindow(lbl_http_req, rx, ty + 28, rw / 2 - 4, 18, TRUE);
        MoveWindow(http_req_view, rx, ty + 48, rw / 2 - 4, std::max(40, th - 48), TRUE);
        MoveWindow(lbl_http_resp, rx + rw / 2 + 4, ty + 28, rw - (rw / 2 + 4), 18, TRUE);
        MoveWindow(http_resp_view, rx + rw / 2 + 4, ty + 48, rw - (rw / 2 + 4), std::max(40, th - 48), TRUE);

        // Top Tab 2: Repeater
        MoveWindow(lbl_rep_host, rx, ty, 44, 24, TRUE);
        MoveWindow(rep_host, rx + 46, ty, 180, 24, TRUE);
        MoveWindow(lbl_rep_port, rx + 232, ty, 34, 24, TRUE);
        MoveWindow(rep_port, rx + 268, ty, 60, 24, TRUE);
        MoveWindow(rep_send, rx + 334, ty, 96, 24, TRUE);
        MoveWindow(lbl_rep_req, rx, ty + 28, rw / 2 - 4, 18, TRUE);
        MoveWindow(rep_req, rx, ty + 48, rw / 2 - 4, std::max(40, th - 48), TRUE);
        MoveWindow(lbl_rep_resp, rx + rw / 2 + 4, ty + 28, rw - (rw / 2 + 4), 18, TRUE);
        MoveWindow(rep_resp, rx + rw / 2 + 4, ty + 48, rw - (rw / 2 + 4), std::max(40, th - 48), TRUE);

        // Top Tab 3: Intruder
        MoveWindow(lbl_int_host, rx, ty, 44, 24, TRUE);
        MoveWindow(int_host, rx + 46, ty, 150, 24, TRUE);
        MoveWindow(lbl_int_port, rx + 202, ty, 34, 24, TRUE);
        MoveWindow(int_port, rx + 238, ty, 56, 24, TRUE);
        MoveWindow(int_confirm, rx + 300, ty, 230, 24, TRUE);
        MoveWindow(int_run, rx + 536, ty, 96, 24, TRUE);
        const int ih = std::max(40, th - 30);
        const int iw = rw / 3 - 4;
        MoveWindow(int_tmpl, rx, ty + 30, iw, ih, TRUE);
        MoveWindow(int_payloads, rx + iw + 6, ty + 30, iw / 2, ih, TRUE);
        MoveWindow(int_results, rx + iw + iw / 2 + 12, ty + 30, rw - (iw + iw / 2 + 12), ih, TRUE);

        // Top Tab 4: Decoder & Comparer
        const int half = rw / 2 - 4;
        MoveWindow(dec_op, rx, ty, 190, 240, TRUE);
        MoveWindow(dec_apply, rx + 196, ty, 84, 24, TRUE);
        const int dh = std::max(40, (th - 34) / 2);
        MoveWindow(dec_in, rx, ty + 30, half, dh - 2, TRUE);
        MoveWindow(dec_out, rx, ty + 32 + dh, half, std::max(30, th - 32 - dh), TRUE);

        const int cx = rx + half + 8;
        const int cw = rw - half - 8;
        MoveWindow(cmp_lines, cx, ty, 118, 24, TRUE);
        MoveWindow(cmp_bytes, cx + 124, ty, 110, 24, TRUE);
        MoveWindow(cmp_left, cx, ty + 30, cw / 2 - 2, dh - 2, TRUE);
        MoveWindow(cmp_right, cx + cw / 2 + 2, ty + 30, cw - cw / 2 - 2, dh - 2, TRUE);
        MoveWindow(cmp_out, cx, ty + 32 + dh, cw, std::max(30, th - 32 - dh), TRUE);

        // Top Tab 5: MCP & Automations
        MoveWindow(lbl_mcp, rx, ty, 66, 24, TRUE);
        MoveWindow(mcp_host, rx + 68, ty, 100, 24, TRUE);
        MoveWindow(mcp_port, rx + 174, ty, 56, 24, TRUE);
        MoveWindow(mcp_toggle, rx + 236, ty, 118, 24, TRUE);
        MoveWindow(mcp_copy, rx + 360, ty, 114, 24, TRUE);
        MoveWindow(auto_run, rx + 482, ty, 98, 24, TRUE);
        MoveWindow(auto_toggle, rx + 586, ty, 104, 24, TRUE);
        MoveWindow(auto_list, rx, ty + 30, rw / 2 - 4, std::max(40, th - 30), TRUE);
        MoveWindow(auto_log, rx + rw / 2 + 4, ty + 30, rw - (rw / 2 + 4), std::max(40, th - 30), TRUE);

        // Bottom Pane Tab Bar (28px tall strip ONLY)
        MoveWindow(bot_tab, rx, bot_y, rw, tab_h, TRUE);
        const int by = bot_y + tab_h + 4;
        const int bh = std::max(60, bot_h - tab_h - 4);

        // Bottom Tab 0: Packets
        MoveWindow(lbl_filter, rx, by, 76, 24, TRUE);
        MoveWindow(filter_edit, rx + 78, by, std::max(120, rw - 520), 24, TRUE);
        MoveWindow(filter_apply, rx + rw - 436, by, 58, 24, TRUE);
        MoveWindow(filter_clear, rx + rw - 372, by, 54, 24, TRUE);
        MoveWindow(lbl_bpf, rx + rw - 310, by, 30, 24, TRUE);
        MoveWindow(bpf_edit, rx + rw - 278, by, 180, 24, TRUE);
        MoveWindow(promisc_chk, rx + rw - 92, by, 92, 24, TRUE);
        MoveWindow(packet_list, rx, by + 30, rw, std::max(40, bh - 30), TRUE);

        // Bottom Tab 1: HTTP History
        MoveWindow(lbl_proxy_bind, rx, by, 38, 24, TRUE);
        MoveWindow(proxy_host, rx + 40, by, 110, 24, TRUE);
        MoveWindow(lbl_proxy_port, rx + 156, by, 34, 24, TRUE);
        MoveWindow(proxy_port, rx + 192, by, 60, 24, TRUE);
        MoveWindow(proxy_clear, rx + 260, by, 96, 24, TRUE);
        MoveWindow(proxy_list, rx, by + 30, rw, std::max(40, bh - 30), TRUE);

        // Bottom Tab 2: Alerts
        MoveWindow(alerts_list, rx, by, rw, bh, TRUE);

        // Bottom Tab 3: WebSockets
        MoveWindow(ws_clear, rx, by, 120, 24, TRUE);
        MoveWindow(ws_list, rx, by + 30, rw, std::max(40, bh - 30), TRUE);

        // Bottom Tab 4: Statistics
        MoveWindow(stats_refresh, rx, by, 120, 24, TRUE);
        MoveWindow(stats_csv, rx + 126, by, 110, 24, TRUE);
        MoveWindow(stats_list, rx, by + 30, rw / 2 - 4, std::max(40, bh - 30), TRUE);
        MoveWindow(stats_chart, rx + rw / 2 + 4, by + 30, rw - (rw / 2 + 4), std::max(40, bh - 30), TRUE);

        ListView_SetColumnWidth(packet_list, 7, LVSCW_AUTOSIZE_USEHEADER);
        ListView_SetColumnWidth(proxy_list, 6, LVSCW_AUTOSIZE_USEHEADER);
        ListView_SetColumnWidth(alerts_list, 6, LVSCW_AUTOSIZE_USEHEADER);
        ListView_SetColumnWidth(ws_list, 5, LVSCW_AUTOSIZE_USEHEADER);
        ListView_SetColumnWidth(stats_list, 5, LVSCW_AUTOSIZE_USEHEADER);
        ListView_SetColumnWidth(int_results, 3, LVSCW_AUTOSIZE_USEHEADER);
        ListView_SetColumnWidth(auto_list, 5, LVSCW_AUTOSIZE_USEHEADER);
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
    state.packet_origins.clear();
    state.organizer.clear();
    const auto summary = capture::read_capture_file(path_buf, [&](packet::Packet&& pkt) {
        state.packet_origins.push_back(state.organizer.classify_packet(pkt));
        state.packets.push_back(std::move(pkt));
        return true;
    });
    for (const auto& [pid, comment] : summary.packet_comments) state.annotations[pid].comment = comment;
    if (!summary.error.empty()) MessageBoxA(state.main_hwnd, summary.error.c_str(), "Capture Read Warning", MB_ICONWARNING | MB_OK);
    state.current_capture_path = path_buf;
    state.populate_sites_tree();
    state.refresh_packet_list();
    if (!state.packets.empty()) state.show_packet_details(0);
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
    const auto res = pcapng ? capture::write_pcapng_file(path_buf, selected) : capture::write_pcap_file(path_buf, selected);
    if (!res.ok) MessageBoxA(state.main_hwnd, res.error.c_str(), "Export Failed", MB_ICONERROR | MB_OK);
    else state.set_status("Exported " + std::to_string(res.packets_written) + " packets");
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
        std::vector<uint8_t> b;
        if (tools::base64_decode(input, b, err)) output.assign(reinterpret_cast<const char*>(b.data()), b.size());
        else output = "Error: " + err;
        break;
    }
    case 4: output = tools::hex_encode(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(input.data()), input.size())); break;
    case 5: {
        std::vector<uint8_t> b;
        if (tools::hex_decode(input, b, err)) output.assign(reinterpret_cast<const char*>(b.data()), b.size());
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
        if (!tools::hex_decode(input, raw, err) || !tools::gzip_decompress(raw, plain, err)) output = "Error: " + err;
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
        << " B | +" << diff.additions << " -" << diff.removals << " ~" << diff.changes << "\n\n";
    for (const auto& e : diff.entries) {
        if (e.kind == tools::DiffKind::equal) continue;
        if (e.kind == tools::DiffKind::added) out << "+ [" << e.right_index << "] " << e.right_text << "\n";
        else if (e.kind == tools::DiffKind::removed) out << "- [" << e.left_index << "] " << e.left_text << "\n";
        else if (e.kind == tools::DiffKind::changed) out << "~ [" << e.left_index << "] " << e.left_text << " ==> " << e.right_text << "\n";
    }
    SetWindowTextA(state.cmp_out, to_crlf(out.str()).c_str());
}

void run_passive_scan(AppState& state) {
    ListView_DeleteAllItems(state.alerts_list);
    int row = 0;
    for (const auto& ex : state.http_proxy.history()) {
        for (const auto& f : tools::scan_passive(ex)) {
            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = row;
            item.pszText = const_cast<char*>(f.id.c_str());
            ListView_InsertItem(state.alerts_list, &item);
            ListView_SetItemText(state.alerts_list, row, 1, const_cast<char*>(tools::severity_name(f.severity)));
            ListView_SetItemText(state.alerts_list, row, 2, const_cast<char*>(f.confidence.c_str()));
            ListView_SetItemText(state.alerts_list, row, 3, const_cast<char*>(f.host.c_str()));
            ListView_SetItemText(state.alerts_list, row, 4, const_cast<char*>(f.path.c_str()));
            ListView_SetItemText(state.alerts_list, row, 5, const_cast<char*>(f.title.c_str()));
            ListView_SetItemText(state.alerts_list, row, 6, const_cast<char*>(f.evidence.c_str()));
            ++row;
        }
    }
    TabCtrl_SetCurSel(state.bot_tab, 2);
    state.bot_active = 2;
    state.update_visibility();
    InvalidateRect(state.bot_tab, nullptr, TRUE);
    state.set_status("Passive scan complete: " + std::to_string(row) + " finding(s)");
}

void run_active_scan_ui(AppState& state) {
    if (state.active_scope.empty()) {
        MessageBoxA(state.main_hwnd, "Add an allowed scope rule in the left sidebar first.", "Scope Required", MB_ICONWARNING | MB_OK);
        return;
    }
    if (MessageBoxA(state.main_hwnd, "Run non-destructive active checks (OPTIONS + CORS) against in-scope proxy targets?",
                    "Confirm Active Scan", MB_YESNO | MB_ICONQUESTION) != IDYES) return;

    tools::ActiveScanConfig cfg;
    cfg.operator_confirmed = true;
    std::atomic<bool> cancel{false};
    int row = ListView_GetItemCount(state.alerts_list);
    for (const auto& ex : state.http_proxy.history()) {
        if (!state.active_scope.is_in_scope(ex.request.host, ex.request.path)) continue;
        const auto res = tools::run_active_scan(ex.request, cfg, state.active_scope, cancel);
        for (const auto& af : res.findings) {
            const auto& f = af.finding;
            LVITEMA item{};
            item.mask = LVIF_TEXT;
            item.iItem = row;
            item.pszText = const_cast<char*>(f.id.c_str());
            ListView_InsertItem(state.alerts_list, &item);
            ListView_SetItemText(state.alerts_list, row, 1, const_cast<char*>(tools::severity_name(f.severity)));
            ListView_SetItemText(state.alerts_list, row, 2, const_cast<char*>(f.confidence.c_str()));
            ListView_SetItemText(state.alerts_list, row, 3, const_cast<char*>(f.host.c_str()));
            ListView_SetItemText(state.alerts_list, row, 4, const_cast<char*>(f.path.c_str()));
            ListView_SetItemText(state.alerts_list, row, 5, const_cast<char*>(f.title.c_str()));
            ListView_SetItemText(state.alerts_list, row, 6, const_cast<char*>(f.evidence.c_str()));
            ++row;
        }
    }
    TabCtrl_SetCurSel(state.bot_tab, 2);
    state.bot_active = 2;
    state.update_visibility();
    InvalidateRect(state.bot_tab, nullptr, TRUE);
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
        state->bar_brush = CreateSolidBrush(kDarkBar);

        auto make_edit = [&](int id, const char* initial, DWORD style, bool mono = false) {
            HWND h = CreateWindowExA(0, "EDIT", initial, WS_CHILD | WS_BORDER | style,
                                     0, 0, 100, 24, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), cs->hInstance, nullptr);
            SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(mono ? state->mono_font : state->ui_font), TRUE);
            state->all_edits.push_back(h);
            return h;
        };
        auto make_btn = [&](int id, const char* text, DWORD extra = 0) {
            HWND h = CreateWindowExA(0, "BUTTON", text, WS_CHILD | WS_VISIBLE | extra,
                                     0, 0, 90, 24, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), cs->hInstance, nullptr);
            SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);
            state->all_buttons.push_back(h);
            return h;
        };
        auto make_lv = [&](int id) {
            HWND h = CreateWindowExA(0, WC_LISTVIEWA, "",
                                     WS_CHILD | WS_BORDER | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                     0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), cs->hInstance, nullptr);
            ListView_SetExtendedListViewStyle(h, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
            SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);
            SetWindowSubclass(h, dark_lv_subclass, 1, reinterpret_cast<DWORD_PTR>(&state->dark_mode));
            if (HWND hdr = ListView_GetHeader(h)) {
                SetWindowSubclass(hdr, dark_header_subclass, 3, reinterpret_cast<DWORD_PTR>(&state->dark_mode));
            }
            state->all_listviews.push_back(h);
            return h;
        };
        auto make_tv = [&](int id) {
            HWND h = CreateWindowExA(0, WC_TREEVIEWA, "",
                                     WS_CHILD | WS_BORDER | TVS_HASLINES | TVS_LINESATROOT | TVS_HASBUTTONS | TVS_SHOWSELALWAYS,
                                     0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), cs->hInstance, nullptr);
            SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);
            state->all_trees.push_back(h);
            return h;
        };
        auto make_tab = [&](int id, const char* const* names, int count) {
            HWND h = CreateWindowExA(0, WC_TABCONTROLA, "", WS_CHILD | WS_VISIBLE | TCS_TABS,
                                     0, 0, 100, 28, hwnd, reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), cs->hInstance, nullptr);
            SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);
            TabCtrl_SetPadding(h, 12, 4);
            for (int i = 0; i < count; ++i) {
                TCITEMA ti{};
                ti.mask = TCIF_TEXT;
                ti.pszText = const_cast<char*>(names[i]);
                TabCtrl_InsertItem(h, i, &ti);
            }
            SetWindowSubclass(h, dark_tab_subclass, 2, reinterpret_cast<DWORD_PTR>(&state->dark_mode));
            return h;
        };

        // Top Toolbar
        state->tb_open = make_btn(kTbOpenPcap, "Open PCAP");
        state->tb_cap_start = make_btn(kTbCapStart, "Start Capture");
        state->tb_cap_pause = make_btn(kTbCapPause, "Pause");
        state->tb_cap_stop = make_btn(kTbCapStop, "Stop");
        state->tb_proxy_toggle = make_btn(kTbProxyToggle, "Start Proxy");
        state->tb_int_req = make_btn(kTbInterceptReq, "Intercept Req", BS_AUTOCHECKBOX);
        state->tb_int_resp = make_btn(kTbInterceptResp, "Intercept Resp", BS_AUTOCHECKBOX);
        state->tb_mitm = make_btn(kTbHttpsMitm, "HTTPS MITM", BS_AUTOCHECKBOX);
        state->tb_scan_passive = make_btn(kTbScanPassive, "Passive Scan");
        state->tb_scan_active = make_btn(kTbScanActive, "Active Scan");

        // Left Sidebar
        state->lbl_sites = state->make_label(cs->hInstance, "Sites & Interfaces", true);
        ShowWindow(state->lbl_sites, SW_SHOW);
        state->sites_tree = make_tv(kCtrlSitesTree);
        ShowWindow(state->sites_tree, SW_SHOW);

        state->lbl_scope = state->make_label(cs->hInstance, "Target Scope", true);
        ShowWindow(state->lbl_scope, SW_SHOW);
        state->scope_host = make_edit(kCtrlScopeHost, "127.0.0.1", ES_AUTOHSCROLL);
        ShowWindow(state->scope_host, SW_SHOW);
        set_cue_banner(state->scope_host, L"host (*.site.com)");
        state->scope_path = make_edit(kCtrlScopePath, "/", ES_AUTOHSCROLL);
        ShowWindow(state->scope_path, SW_SHOW);
        set_cue_banner(state->scope_path, L"/path");
        state->scope_inc = make_btn(kCtrlScopeInc, "+ Include");
        state->scope_exc = make_btn(kCtrlScopeExc, "- Exclude");
        state->scope_clear = make_btn(kCtrlScopeClear, "Clear");

        // Enumerate interfaces sorted with active IPv4 first
        {
            std::string if_err;
            state->cached_ifaces = capture::LiveCapture::enumerate_interfaces(if_err);
            std::stable_sort(state->cached_ifaces.begin(), state->cached_ifaces.end(), [](const auto& a, const auto& b) {
                const int sa = (a.is_up ? 4 : 0) + (a.capture_supported ? 2 : 0) + (!a.is_loopback ? 1 : 0);
                const int sb = (b.is_up ? 4 : 0) + (b.capture_supported ? 2 : 0) + (!b.is_loopback ? 1 : 0);
                return sa > sb;
            });
            state->populate_sites_tree();
        }

        // Top Workspace Tabs
        const char* top_names[] = {"Packet Inspector", "HTTP Inspector", "Repeater", "Intruder", "Decoder & Comparer", "MCP & Automations"};
        state->top_tab = make_tab(kCtrlTopTab, top_names, 6);

        state->lbl_tree = state->make_label(cs->hInstance, "Protocol Details (click a field to inspect its bytes)", true);
        state->detail_tree = make_tv(kCtrlDetailTree);
        state->lbl_hex = state->make_label(cs->hInstance, "Hex / ASCII Bytes", true);
        state->hex_view = make_edit(kCtrlHexView, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);

        state->http_forward = make_btn(kCtrlHttpForward, "Forward");
        state->http_drop = make_btn(kCtrlHttpDrop, "Drop");
        state->http_to_rep = make_btn(kCtrlHttpToRep, "Send to Repeater");
        state->lbl_http_req = state->make_label(cs->hInstance, "Request (editable when intercepted)", true);
        state->http_req_view = make_edit(kCtrlHttpReqView, "", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->lbl_http_resp = state->make_label(cs->hInstance, "Response", true);
        state->http_resp_view = make_edit(kCtrlHttpRespView, "", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);

        state->lbl_rep_host = state->make_label(cs->hInstance, "Host:");
        state->rep_host = make_edit(kCtrlRepHost, "127.0.0.1", ES_AUTOHSCROLL);
        state->lbl_rep_port = state->make_label(cs->hInstance, "Port:");
        state->rep_port = make_edit(kCtrlRepPort, "80", ES_AUTOHSCROLL);
        state->rep_send = make_btn(kCtrlRepSend, "Send Request");
        state->lbl_rep_req = state->make_label(cs->hInstance, "Request", true);
        state->rep_req = make_edit(kCtrlRepReq, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->lbl_rep_resp = state->make_label(cs->hInstance, "Response", true);
        state->rep_resp = make_edit(kCtrlRepResp, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);

        state->lbl_int_host = state->make_label(cs->hInstance, "Host:");
        state->int_host = make_edit(kCtrlIntHost, "127.0.0.1", ES_AUTOHSCROLL);
        state->lbl_int_port = state->make_label(cs->hInstance, "Port:");
        state->int_port = make_edit(kCtrlIntPort, "80", ES_AUTOHSCROLL);
        state->int_confirm = make_btn(kCtrlIntConfirm, "Confirm target authorized & in scope", BS_AUTOCHECKBOX);
        state->int_run = make_btn(kCtrlIntRun, "Run Intruder");
        state->int_tmpl = make_edit(kCtrlIntTmpl, "GET /item?id=@@1@@ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->int_payloads = make_edit(kCtrlIntPayloads, "1\r\n2\r\n3\r\n", ES_MULTILINE | WS_VSCROLL, true);
        state->int_results = make_lv(kCtrlIntResults);
        add_lv_column(state->int_results, 0, "#", 40);
        add_lv_column(state->int_results, 1, "Payload", 100);
        add_lv_column(state->int_results, 2, "Status", 90);
        add_lv_column(state->int_results, 3, "Bytes", 65);

        state->dec_op = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL, 0, 0, 190, 240, hwnd, reinterpret_cast<HMENU>(kCtrlDecOp), cs->hInstance, nullptr);
        SendMessageA(state->dec_op, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);
        state->all_combos.push_back(state->dec_op);
        const char* dec_ops[] = {
            "URL Encode", "URL Decode", "Base64 Encode", "Base64 Decode",
            "Hex Encode", "Hex Decode", "HTML Encode", "HTML Decode",
            "JSON Pretty", "JSON Minify", "Inspect JWT",
            "Gzip Compress (Hex)", "Gzip Decompress (Hex)"};
        for (const char* op : dec_ops) SendMessageA(state->dec_op, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(op));
        SendMessageA(state->dec_op, CB_SETCURSEL, 0, 0);
        state->dec_apply = make_btn(kCtrlDecApply, "Transform");
        state->dec_in = make_edit(kCtrlDecIn, "", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->dec_out = make_edit(kCtrlDecOut, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);
        state->cmp_lines = make_btn(kCtrlCmpLines, "Diff Lines (LCS)");
        state->cmp_bytes = make_btn(kCtrlCmpBytes, "Diff Bytes");
        state->cmp_left = make_edit(kCtrlCmpLeft, "", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->cmp_right = make_edit(kCtrlCmpRight, "", ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, true);
        state->cmp_out = make_edit(kCtrlCmpOut, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);

        state->lbl_mcp = state->make_label(cs->hInstance, "MCP HTTP:");
        state->mcp_host = make_edit(kCtrlMcpHost, "127.0.0.1", ES_AUTOHSCROLL);
        state->mcp_port = make_edit(kCtrlMcpPort, "9091", ES_AUTOHSCROLL);
        state->mcp_toggle = make_btn(kCtrlMcpToggle, "Start MCP Server");
        state->mcp_copy = make_btn(kCtrlMcpCopy, "Copy MCP Config");
        state->auto_run = make_btn(kCtrlAutoRun, "Run Rule Now");
        state->auto_toggle = make_btn(kCtrlAutoToggle, "Enable / Disable");
        state->auto_list = make_lv(kCtrlAutoList);
        add_lv_column(state->auto_list, 0, "Rule", 175);
        add_lv_column(state->auto_list, 1, "Trigger", 95);
        add_lv_column(state->auto_list, 2, "Condition", 110);
        add_lv_column(state->auto_list, 3, "Action", 110);
        add_lv_column(state->auto_list, 4, "Enabled", 58);
        add_lv_column(state->auto_list, 5, "Runs", 50);
        state->auto_log = make_edit(kCtrlAutoLog, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);
        state->refresh_automations_tab();

        // Bottom Activity Tabs
        const char* bot_names[] = {"Packets", "HTTP History", "Alerts", "WebSockets", "Statistics"};
        state->bot_tab = make_tab(kCtrlBotTab, bot_names, 5);

        state->lbl_filter = state->make_label(cs->hInstance, "Display Filter:");
        state->filter_edit = make_edit(kCtrlFilterEdit, "", ES_AUTOHSCROLL);
        set_cue_banner(state->filter_edit, L"e.g. tcp and http or ipv4.src == 10.0.0.0/8");
        state->filter_apply = make_btn(kCtrlFilterApply, "Apply");
        state->filter_clear = make_btn(kCtrlFilterClear, "Clear");
        state->lbl_bpf = state->make_label(cs->hInstance, "BPF:");
        state->bpf_edit = make_edit(kCtrlBpfEdit, "", ES_AUTOHSCROLL);
        set_cue_banner(state->bpf_edit, L"optional (Npcap)");
        state->promisc_chk = make_btn(kCtrlPromisc, "Promiscuous", BS_AUTOCHECKBOX);
        state->packet_list = make_lv(kCtrlPacketList);
        add_lv_column(state->packet_list, 0, "No.", 50);
        add_lv_column(state->packet_list, 1, "Time", 78);
        add_lv_column(state->packet_list, 2, "Process", 115);
        add_lv_column(state->packet_list, 3, "Source", 135);
        add_lv_column(state->packet_list, 4, "Destination", 175);
        add_lv_column(state->packet_list, 5, "Protocol", 68);
        add_lv_column(state->packet_list, 6, "Length", 56);
        add_lv_column(state->packet_list, 7, "Info", 320);

        state->lbl_proxy_bind = state->make_label(cs->hInstance, "Bind:");
        state->proxy_host = make_edit(kCtrlProxyHost, "127.0.0.1", ES_AUTOHSCROLL);
        state->lbl_proxy_port = state->make_label(cs->hInstance, "Port:");
        state->proxy_port = make_edit(kCtrlProxyPort, "8080", ES_AUTOHSCROLL);
        state->proxy_clear = make_btn(kCtrlProxyClear, "Clear History");
        state->proxy_list = make_lv(kCtrlProxyList);
        add_lv_column(state->proxy_list, 0, "#", 50);
        add_lv_column(state->proxy_list, 1, "Method", 70);
        add_lv_column(state->proxy_list, 2, "Host", 180);
        add_lv_column(state->proxy_list, 3, "Path", 250);
        add_lv_column(state->proxy_list, 4, "Status", 65);
        add_lv_column(state->proxy_list, 5, "Bytes", 75);
        add_lv_column(state->proxy_list, 6, "Time (ms)", 80);

        state->alerts_list = make_lv(kCtrlAlertsList);
        add_lv_column(state->alerts_list, 0, "ID", 150);
        add_lv_column(state->alerts_list, 1, "Severity", 70);
        add_lv_column(state->alerts_list, 2, "Confidence", 80);
        add_lv_column(state->alerts_list, 3, "Host", 150);
        add_lv_column(state->alerts_list, 4, "Path", 160);
        add_lv_column(state->alerts_list, 5, "Title", 210);
        add_lv_column(state->alerts_list, 6, "Evidence", 240);

        state->ws_clear = make_btn(kCtrlWsClear, "Clear WS History");
        state->ws_list = make_lv(kCtrlWsList);
        add_lv_column(state->ws_list, 0, "#", 50);
        add_lv_column(state->ws_list, 1, "Conn", 60);
        add_lv_column(state->ws_list, 2, "Direction", 80);
        add_lv_column(state->ws_list, 3, "Opcode", 90);
        add_lv_column(state->ws_list, 4, "Bytes", 70);
        add_lv_column(state->ws_list, 5, "Preview", 400);

        state->stats_refresh = make_btn(kCtrlStatsRefresh, "Refresh Stats");
        state->stats_csv = make_btn(kCtrlStatsCsv, "Export CSV...");
        state->stats_list = make_lv(kCtrlStatsList);
        add_lv_column(state->stats_list, 0, "Endpoint A", 150);
        add_lv_column(state->stats_list, 1, "Endpoint B", 150);
        add_lv_column(state->stats_list, 2, "Proto", 70);
        add_lv_column(state->stats_list, 3, "Pkts", 60);
        add_lv_column(state->stats_list, 4, "Bytes", 75);
        add_lv_column(state->stats_list, 5, "Dur (s)", 70);
        state->stats_chart = make_edit(kCtrlStatsChart, "", ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL, true);

        // Dark Status Bar
        state->status_bar = CreateWindowExA(0, "STATIC", "", WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE,
                                            0, 0, 100, 24, hwnd, nullptr, cs->hInstance, nullptr);
        SendMessageA(state->status_bar, WM_SETFONT, reinterpret_cast<WPARAM>(state->ui_font), TRUE);

        state->update_visibility();
        state->apply_theme();
        state->set_status("Ready - Select an interface on the left and click Start Capture, Open PCAP, or Start Proxy");
        SetTimer(hwnd, kTimerPoll, 200, nullptr);
        return 0;
    }

    case WM_ERASEBKGND:
        if (state && state->dark_mode) {
            HDC hdc = reinterpret_cast<HDC>(wp);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, state->bg_brush);
            RECT tb{0, 0, rc.right, 34};
            FillRect(hdc, &tb, state->bar_brush);
            HPEN pen = CreatePen(PS_SOLID, 1, kDarkBorder);
            HGDIOBJ old_p = SelectObject(hdc, pen);
            MoveToEx(hdc, 0, 34, nullptr);
            LineTo(hdc, rc.right, 34);
            SelectObject(hdc, old_p);
            DeleteObject(pen);
            return 1;
        }
        return DefWindowProcA(hwnd, msg, wp, lp);

    case WM_CTLCOLORSTATIC:
        if (state && state->dark_mode) {
            HDC hdc = reinterpret_cast<HDC>(wp);
            HWND ctrl = reinterpret_cast<HWND>(lp);
            SetTextColor(hdc, kDarkText);
            if (ctrl == state->status_bar) {
                SetBkColor(hdc, kDarkBar);
                return reinterpret_cast<LRESULT>(state->bar_brush);
            }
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
            HWND ctrl = reinterpret_cast<HWND>(lp);
            SetTextColor(hdc, kDarkText);
            const bool in_toolbar = (ctrl == state->tb_int_req || ctrl == state->tb_int_resp || ctrl == state->tb_mitm);
            SetBkColor(hdc, in_toolbar ? kDarkBar : kDarkBg);
            return reinterpret_cast<LRESULT>(in_toolbar ? state->bar_brush : state->bg_brush);
        }
        break;

    case WM_SIZE:
        if (state) state->layout(LOWORD(lp), HIWORD(lp));
        return 0;

    case WM_SETCURSOR:
        if (state) {
            POINT pt{};
            GetCursorPos(&pt);
            ScreenToClient(hwnd, &pt);
            if (std::abs(pt.x - (state->left_width + 3)) <= 4 && pt.y > 36) {
                SetCursor(LoadCursorA(nullptr, IDC_SIZEWE));
                return TRUE;
            }
            if (pt.x > state->left_width + 6 && std::abs(pt.y - state->hsplit_y) <= 4) {
                SetCursor(LoadCursorA(nullptr, IDC_SIZENS));
                return TRUE;
            }
        }
        return DefWindowProcA(hwnd, msg, wp, lp);

    case WM_LBUTTONDOWN:
        if (state) {
            const int mx = static_cast<int>(static_cast<short>(LOWORD(lp)));
            const int my = static_cast<int>(static_cast<short>(HIWORD(lp)));
            if (std::abs(mx - (state->left_width + 3)) <= 4 && my > 36) {
                state->drag_vsplit = true;
                SetCapture(hwnd);
                return 0;
            }
            if (mx > state->left_width + 6 && std::abs(my - state->hsplit_y) <= 4) {
                state->drag_hsplit = true;
                SetCapture(hwnd);
                return 0;
            }
        }
        break;

    case WM_MOUSEMOVE:
        if (state && (state->drag_vsplit || state->drag_hsplit)) {
            RECT rc{};
            GetClientRect(hwnd, &rc);
            const int mx = static_cast<int>(static_cast<short>(LOWORD(lp)));
            const int my = static_cast<int>(static_cast<short>(HIWORD(lp)));
            if (state->drag_vsplit) {
                state->left_width = std::clamp(mx, 180, std::max(200, static_cast<int>(rc.right) / 2));
            }
            if (state->drag_hsplit) {
                const int usable = std::max(120, static_cast<int>(rc.bottom) - 64);
                state->top_percent = std::clamp(((my - 36) * 100) / usable, 25, 75);
            }
            state->layout(rc.right, rc.bottom);
            return 0;
        }
        break;

    case WM_LBUTTONUP:
        if (state && (state->drag_vsplit || state->drag_hsplit)) {
            state->drag_vsplit = false;
            state->drag_hsplit = false;
            ReleaseCapture();
            return 0;
        }
        break;

    case WM_TIMER:
        if (state && wp == kTimerPoll) {
            if (state->live_capture.running()) {
                auto batch = state->live_capture.drain_packets(256);
                if (!batch.empty()) {
                    const uint64_t now_tick = GetTickCount64();
                    if (now_tick - state->last_proc_refresh_tick >= 1000) {
                        state->organizer.refresh_process_table();
                        state->last_proc_refresh_tick = now_tick;
                    }
                    for (auto& p : batch) {
                        state->packet_origins.push_back(state->organizer.classify_packet(p));
                        automation::AutomationContext actx{&state->packets, &state->annotations, nullptr, &state->active_scope, &state->auto_findings};
                        state->mcp_server.automations().evaluate_packet(p, actx);
                        state->packets.push_back(std::move(p));
                    }
                    state->populate_sites_tree();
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
                    const auto req_raw = http::serialize_http_request(pending.front().request, false);
                    SetWindowTextA(state->http_req_view, to_crlf(std::string(reinterpret_cast<const char*>(req_raw.data()), req_raw.size())).c_str());
                    if (pending.front().is_response) {
                        const auto resp_raw = http::serialize_http_response(pending.front().response);
                        SetWindowTextA(state->http_resp_view, to_crlf(std::string(reinterpret_cast<const char*>(resp_raw.data()), resp_raw.size())).c_str());
                    } else {
                        SetWindowTextA(state->http_resp_view, "(Waiting for operator: click Forward or Drop)");
                    }
                    TabCtrl_SetCurSel(state->top_tab, 1);
                    state->top_active = 1;
                    state->update_visibility();
                    InvalidateRect(state->top_tab, nullptr, TRUE);
                    state->set_status(std::string(pending.front().is_response ? "Intercepted response #" : "Intercepted request #") +
                                      std::to_string(state->active_intercept_id));
                }
            }
        }
        return 0;

    case WM_NOTIFY:
        if (state) {
            auto* hdr = reinterpret_cast<NMHDR*>(lp);
            if (hdr->idFrom == kCtrlTopTab && hdr->code == TCN_SELCHANGE) {
                state->top_active = TabCtrl_GetCurSel(state->top_tab);
                state->update_visibility();
                InvalidateRect(state->top_tab, nullptr, TRUE);
                if (state->top_active == 5) state->refresh_automations_tab();
            } else if (hdr->idFrom == kCtrlBotTab && hdr->code == TCN_SELCHANGE) {
                state->bot_active = TabCtrl_GetCurSel(state->bot_tab);
                state->update_visibility();
                InvalidateRect(state->bot_tab, nullptr, TRUE);
                if (state->bot_active == 4) state->refresh_statistics_tab();
                else if (state->bot_active == 3) state->refresh_ws_history();
            } else if (hdr->idFrom == kCtrlSitesTree && hdr->code == TVN_SELCHANGED) {
                auto* tv = reinterpret_cast<NMTREEVIEWA*>(lp);
                const size_t idx = static_cast<size_t>(tv->itemNew.lParam);
                if (idx < state->tree_actions.size()) {
                    const auto act = state->tree_actions[idx];
                    if (act.kind == AppState::TreeNodeAction::Kind::select_iface &&
                        act.iface_idx >= 0 && static_cast<size_t>(act.iface_idx) < state->cached_ifaces.size()) {
                        state->selected_iface_idx = act.iface_idx;
                        state->set_status("Selected interface: " + state->cached_ifaces[static_cast<size_t>(act.iface_idx)].description);
                    } else if (act.kind == AppState::TreeNodeAction::Kind::show_all) {
                        state->tree_filter_process.clear();
                        state->tree_filter_host.clear();
                        state->tree_filter_protocol.clear();
                        state->refresh_packet_list();
                    } else if (act.kind == AppState::TreeNodeAction::Kind::filter_process) {
                        state->tree_filter_process = act.value;
                        state->tree_filter_host.clear();
                        state->tree_filter_protocol.clear();
                        state->refresh_packet_list();
                    } else if (act.kind == AppState::TreeNodeAction::Kind::filter_host) {
                        state->tree_filter_process.clear();
                        state->tree_filter_host = act.value;
                        state->tree_filter_protocol.clear();
                        state->refresh_packet_list();
                    } else if (act.kind == AppState::TreeNodeAction::Kind::filter_protocol) {
                        state->tree_filter_process.clear();
                        state->tree_filter_host.clear();
                        state->tree_filter_protocol = act.value;
                        state->refresh_packet_list();
                    }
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
                    SetWindowTextA(state->http_req_view, to_crlf(std::string(reinterpret_cast<const char*>(req_raw.data()), req_raw.size())).c_str());
                    if (ex.has_response) {
                        const auto resp_raw = http::serialize_http_response(ex.response);
                        SetWindowTextA(state->http_resp_view, to_crlf(std::string(reinterpret_cast<const char*>(resp_raw.data()), resp_raw.size())).c_str());
                    } else {
                        SetWindowTextA(state->http_resp_view, ex.error.c_str());
                    }
                    TabCtrl_SetCurSel(state->top_tab, 1);
                    state->top_active = 1;
                    state->update_visibility();
                    InvalidateRect(state->top_tab, nullptr, TRUE);
                }
            } else if (hdr->idFrom == kCtrlWsList && hdr->code == LVN_ITEMCHANGED) {
                auto* lv = reinterpret_cast<NMLISTVIEW*>(lp);
                if ((lv->uNewState & LVIS_SELECTED) != 0 &&
                    lv->iItem >= 0 && static_cast<size_t>(lv->iItem) < state->ws_snapshot.size()) {
                    const auto& m = state->ws_snapshot[static_cast<size_t>(lv->iItem)];
                    SetWindowTextA(state->hex_view, to_crlf(packet::format_hex_dump(m.payload)).c_str());
                    TabCtrl_SetCurSel(state->top_tab, 0);
                    state->top_active = 0;
                    state->update_visibility();
                    InvalidateRect(state->top_tab, nullptr, TRUE);
                }
            }
        }
        return 0;

    case WM_COMMAND:
        if (!state) break;
        switch (LOWORD(wp)) {
        case kMenuOpenCapture:
        case kTbOpenPcap: open_capture_dialog(*state); break;
        case kMenuExportPcapng: export_capture_dialog(*state, true); break;
        case kMenuExportPcap: export_capture_dialog(*state, false); break;
        case kMenuExportStatsCsv:
        case kCtrlStatsCsv: export_stats_csv_dialog(*state); break;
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
                if (!state->keylog.load_from_file(path_buf, err)) MessageBoxA(hwnd, err.c_str(), "Key Log Error", MB_ICONERROR | MB_OK);
                else {
                    const auto rep = state->keylog.inspect_capture(state->packets);
                    std::ostringstream msg;
                    msg << "Loaded " << state->keylog.entry_count() << " entries. Handshakes: "
                        << rep.tls_handshakes_seen << ", matched: " << rep.sessions_with_keys;
                    MessageBoxA(hwnd, msg.str().c_str(), "TLS Key Log", MB_ICONINFORMATION | MB_OK);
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
                if (!io.ok) MessageBoxA(hwnd, io.error.c_str(), "Open Project Failed", MB_ICONERROR | MB_OK);
                else {
                    state->annotations = proj.annotations;
                    state->active_scope.clear();
                    for (const auto& r : proj.scope_rules) state->active_scope.add_rule({r.include, r.host_pattern, r.path_prefix});
                    state->http_proxy.set_scope(state->active_scope);
                    if (!proj.saved_filters.empty()) SetWindowTextA(state->filter_edit, proj.saved_filters.front().c_str());
                    state->populate_sites_tree();
                    state->refresh_packet_list();
                }
            }
            break;
        }
        case kMenuExit: DestroyWindow(hwnd); break;
        case kTbCapStart: {
            if (state->selected_iface_idx < 0 || static_cast<size_t>(state->selected_iface_idx) >= state->cached_ifaces.size()) {
                MessageBoxA(hwnd, "Select an interface under Capture Interfaces in the left sidebar.", "Live Capture", MB_ICONWARNING | MB_OK);
                break;
            }
            capture::LiveCaptureOptions opts;
            opts.interface_name = state->cached_ifaces[static_cast<size_t>(state->selected_iface_idx)].name;
            opts.bpf_filter = get_window_text(state->bpf_edit);
            opts.promiscuous = SendMessageA(state->promisc_chk, BM_GETCHECK, 0, 0) == BST_CHECKED;
            std::string err, backend_info;
            const bool has_pcap = capture::LiveCapture::backend_available(backend_info);
            if (!opts.bpf_filter.empty() && has_pcap && !capture::LiveCapture::validate_bpf_filter(opts.bpf_filter, err)) {
                MessageBoxA(hwnd, ("Invalid BPF filter: " + err).c_str(), "BPF Error", MB_ICONERROR | MB_OK);
                break;
            }
            if (!state->live_capture.start(opts, err)) {
                MessageBoxA(hwnd, err.c_str(), "Live Capture", MB_ICONWARNING | MB_OK);
            } else {
                TabCtrl_SetCurSel(state->bot_tab, 0);
                state->bot_active = 0;
                state->update_visibility();
                InvalidateRect(state->bot_tab, nullptr, TRUE);
                state->set_status("Capturing live on " + state->cached_ifaces[static_cast<size_t>(state->selected_iface_idx)].description);
            }
            break;
        }
        case kTbCapPause:
            if (state->live_capture.paused()) {
                state->live_capture.resume();
                SetWindowTextA(state->tb_cap_pause, "Pause");
            } else {
                state->live_capture.pause();
                SetWindowTextA(state->tb_cap_pause, "Resume");
            }
            break;
        case kTbCapStop:
            state->live_capture.stop();
            state->set_status("Live capture stopped");
            break;
        case kTbProxyToggle:
            if (state->http_proxy.running()) {
                state->http_proxy.stop();
                SetWindowTextA(state->tb_proxy_toggle, "Start Proxy");
                state->set_status("Proxy stopped");
            } else {
                proxy::ProxyConfig cfg;
                cfg.bind_address = get_window_text(state->proxy_host);
                try { cfg.port = static_cast<uint16_t>(std::stoul(get_window_text(state->proxy_port))); }
                catch (const std::exception&) { cfg.port = 8080; }
                cfg.enable_https_mitm = SendMessageA(state->tb_mitm, BM_GETCHECK, 0, 0) == BST_CHECKED;
                if (cfg.enable_https_mitm) {
                    if (!state->local_ca->ready()) { std::string e; state->local_ca->generate("Wireglass Local Proxy CA", e); }
                    cfg.local_ca = state->local_ca;
                }
                std::string err;
                if (!state->http_proxy.start(cfg, err)) MessageBoxA(hwnd, err.c_str(), "Proxy Start Failed", MB_ICONERROR | MB_OK);
                else {
                    SetWindowTextA(state->tb_proxy_toggle, "Stop Proxy");
                    TabCtrl_SetCurSel(state->bot_tab, 1);
                    state->bot_active = 1;
                    state->update_visibility();
                    InvalidateRect(state->bot_tab, nullptr, TRUE);
                    state->set_status("Proxy listening on " + cfg.bind_address + ":" + std::to_string(state->http_proxy.bound_port()));
                }
            }
            break;
        case kTbInterceptReq:
            state->http_proxy.set_intercept_enabled(SendMessageA(state->tb_int_req, BM_GETCHECK, 0, 0) == BST_CHECKED);
            break;
        case kTbInterceptResp:
            state->http_proxy.set_intercept_responses(SendMessageA(state->tb_int_resp, BM_GETCHECK, 0, 0) == BST_CHECKED);
            break;
        case kTbScanPassive: run_passive_scan(*state); break;
        case kTbScanActive: run_active_scan_ui(*state); break;
        case kCtrlScopeInc:
            state->active_scope.add_rule({true, get_window_text(state->scope_host), get_window_text(state->scope_path)});
            state->http_proxy.set_scope(state->active_scope);
            state->populate_sites_tree();
            state->set_status("Added include scope rule (" + std::to_string(state->active_scope.rules().size()) + " total)");
            break;
        case kCtrlScopeExc:
            state->active_scope.add_rule({false, get_window_text(state->scope_host), get_window_text(state->scope_path)});
            state->http_proxy.set_scope(state->active_scope);
            state->populate_sites_tree();
            state->set_status("Added exclude scope rule (" + std::to_string(state->active_scope.rules().size()) + " total)");
            break;
        case kCtrlScopeClear:
            state->active_scope.clear();
            state->http_proxy.set_scope(state->active_scope);
            state->populate_sites_tree();
            state->set_status("Scope cleared");
            break;
        case kCtrlFilterApply: {
            const std::string expr = get_window_text(state->filter_edit);
            filter::DisplayFilter compiled;
            filter::FilterError err;
            if (!filter::DisplayFilter::compile(expr, compiled, err)) {
                MessageBoxA(hwnd, ("Filter error at offset " + std::to_string(err.offset) + ": " + err.message).c_str(), "Display Filter Error", MB_ICONERROR | MB_OK);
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
        case kCtrlHttpForward:
            if (state->active_intercept_id != 0) {
                std::string err;
                if (state->active_intercept_is_resp) {
                    const std::string edited = get_window_text(state->http_resp_view);
                    http::HttpResponse resp;
                    if (http::parse_http_response(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(edited.data()), edited.size()), resp, err)) {
                        state->http_proxy.forward_response_intercept(state->active_intercept_id, resp);
                        state->active_intercept_id = 0;
                    } else MessageBoxA(hwnd, err.c_str(), "Invalid Response", MB_ICONERROR | MB_OK);
                } else {
                    const std::string edited = get_window_text(state->http_req_view);
                    http::HttpRequest req;
                    if (http::parse_http_request(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(edited.data()), edited.size()), req, err)) {
                        state->http_proxy.forward_intercept(state->active_intercept_id, req);
                        state->active_intercept_id = 0;
                    } else MessageBoxA(hwnd, err.c_str(), "Invalid Request", MB_ICONERROR | MB_OK);
                }
            }
            break;
        case kCtrlHttpDrop:
            if (state->active_intercept_id != 0) {
                state->http_proxy.drop_intercept(state->active_intercept_id);
                state->active_intercept_id = 0;
            }
            break;
        case kCtrlHttpToRep: {
            const int sel = ListView_GetNextItem(state->proxy_list, -1, LVNI_SELECTED);
            if (sel >= 0 && static_cast<size_t>(sel) < state->proxy_snapshot.size()) {
                const auto& req = state->proxy_snapshot[static_cast<size_t>(sel)].request;
                SetWindowTextA(state->rep_host, req.host.c_str());
                SetWindowTextA(state->rep_port, std::to_string(req.port).c_str());
                const auto raw = http::serialize_http_request(req, true);
                SetWindowTextA(state->rep_req, to_crlf(std::string(reinterpret_cast<const char*>(raw.data()), raw.size())).c_str());
                TabCtrl_SetCurSel(state->top_tab, 2);
                state->top_active = 2;
                state->update_visibility();
                InvalidateRect(state->top_tab, nullptr, TRUE);
            }
            break;
        }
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
        case kCtrlIntRun: {
            tools::IntruderConfig cfg;
            cfg.request_template = get_window_text(state->int_tmpl);
            cfg.host = get_window_text(state->int_host);
            try { cfg.port = static_cast<uint16_t>(std::stoul(get_window_text(state->int_port))); }
            catch (const std::exception&) { cfg.port = 80; }
            cfg.operator_confirmed = SendMessageA(state->int_confirm, BM_GETCHECK, 0, 0) == BST_CHECKED;
            std::vector<std::string> list;
            std::istringstream ps(get_window_text(state->int_payloads));
            std::string line;
            while (std::getline(ps, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (!line.empty()) list.push_back(line);
            }
            if (!list.empty()) cfg.payload_sets.push_back(std::move(list));
            std::atomic<bool> cancel{false};
            const auto run = tools::run_intruder(cfg, state->active_scope, cancel);
            if (!run.ok) MessageBoxA(hwnd, run.error.c_str(), "Intruder Blocked", MB_ICONWARNING | MB_OK);
            else {
                ListView_DeleteAllItems(state->int_results);
                for (size_t i = 0; i < run.items.size(); ++i) {
                    const auto& r = run.items[i];
                    const std::string idx_s = std::to_string(r.index + 1);
                    const std::string pay_s = r.payloads.empty() ? "" : r.payloads.front();
                    const std::string st_s = r.error.empty() ? std::to_string(r.status_code) : ("ERR: " + r.error);
                    const std::string len_s = std::to_string(r.response_length);
                    LVITEMA item{};
                    item.mask = LVIF_TEXT;
                    item.iItem = static_cast<int>(i);
                    item.pszText = const_cast<char*>(idx_s.c_str());
                    ListView_InsertItem(state->int_results, &item);
                    ListView_SetItemText(state->int_results, static_cast<int>(i), 1, const_cast<char*>(pay_s.c_str()));
                    ListView_SetItemText(state->int_results, static_cast<int>(i), 2, const_cast<char*>(st_s.c_str()));
                    ListView_SetItemText(state->int_results, static_cast<int>(i), 3, const_cast<char*>(len_s.c_str()));
                }
            }
            break;
        }
        case kCtrlDecApply: run_decoder_action(*state); break;
        case kCtrlCmpLines: run_comparer_action(*state, false); break;
        case kCtrlCmpBytes: run_comparer_action(*state, true); break;
        case kCtrlMcpToggle:
            if (state->mcp_server.http_running()) {
                state->mcp_server.stop_http();
                SetWindowTextA(state->mcp_toggle, "Start MCP Server");
                state->set_status("MCP HTTP server stopped");
            } else {
                const std::string host = get_window_text(state->mcp_host);
                uint16_t port = 9091;
                try { port = static_cast<uint16_t>(std::stoul(get_window_text(state->mcp_port))); } catch (const std::exception&) {}
                std::string err;
                if (!state->mcp_server.start_http(host, port, err)) {
                    MessageBoxA(hwnd, err.c_str(), "MCP Server Error", MB_ICONERROR | MB_OK);
                } else {
                    SetWindowTextA(state->mcp_toggle, "Stop MCP Server");
                    state->set_status("MCP HTTP listening on http://" + host + ":" + std::to_string(state->mcp_server.http_port()) + "/mcp");
                }
            }
            state->refresh_automations_tab();
            break;
        case kCtrlMcpCopy: {
            char exe_path[MAX_PATH] = {};
            GetModuleFileNameA(nullptr, exe_path, MAX_PATH);
            const std::filesystem::path mcp_bin = std::filesystem::path(exe_path).parent_path() / "wireglass_mcp.exe";
            const std::string snippet = mcp::McpServer::client_config_snippet(mcp_bin.string());
            if (OpenClipboard(hwnd)) {
                EmptyClipboard();
                HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, snippet.size() + 1);
                if (mem) {
                    std::memcpy(GlobalLock(mem), snippet.c_str(), snippet.size() + 1);
                    GlobalUnlock(mem);
                    SetClipboardData(CF_TEXT, mem);
                }
                CloseClipboard();
            }
            state->set_status("Copied MCP client JSON config to clipboard");
            break;
        }
        case kCtrlAutoRun: {
            const int sel = ListView_GetNextItem(state->auto_list, -1, LVNI_SELECTED);
            const auto rules = state->mcp_server.automations().rules();
            if (sel >= 0 && static_cast<size_t>(sel) < rules.size()) {
                const auto hist = state->http_proxy.history();
                automation::AutomationContext actx{&state->packets, &state->annotations, &hist, &state->active_scope, &state->auto_findings};
                std::string detail;
                state->mcp_server.automations().run_rule(rules[static_cast<size_t>(sel)].id, actx, detail);
                state->refresh_automations_tab();
                state->refresh_packet_list();
                state->set_status("Automation: " + detail);
            }
            break;
        }
        case kCtrlAutoToggle: {
            const int sel = ListView_GetNextItem(state->auto_list, -1, LVNI_SELECTED);
            const auto rules = state->mcp_server.automations().rules();
            if (sel >= 0 && static_cast<size_t>(sel) < rules.size()) {
                state->mcp_server.automations().set_enabled(rules[static_cast<size_t>(sel)].id, !rules[static_cast<size_t>(sel)].enabled);
                state->refresh_automations_tab();
            }
            break;
        }
        case kCtrlProxyClear:
            state->http_proxy.clear_history();
            state->proxy_snapshot.clear();
            ListView_DeleteAllItems(state->proxy_list);
            state->populate_sites_tree();
            break;
        case kCtrlWsClear:
            state->http_proxy.clear_ws_history();
            state->ws_snapshot.clear();
            ListView_DeleteAllItems(state->ws_list);
            break;
        case kCtrlStatsRefresh: state->refresh_statistics_tab(); break;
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
        case kMenuFollowStream: {
            const auto flows = flow::reconstruct_flows(state->packets);
            if (flows.tcp_streams.empty()) MessageBoxA(hwnd, "No TCP streams found.", "Follow TCP Stream", MB_OK);
            else {
                const auto& st = flows.tcp_streams.front();
                std::ostringstream out;
                out << "Stream #" << st.id << " [" << flow::reassembly_status_name(st.status) << "]\n"
                    << st.client_to_server.endpoint << " (" << st.client_to_server.bytes.size() << " B)\n"
                    << st.server_to_client.endpoint << " (" << st.server_to_client.bytes.size() << " B)\n";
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
            if (!state->local_ca->ready()) { MessageBoxA(hwnd, "Generate Local CA first.", "No Local CA", MB_ICONWARNING | MB_OK); break; }
            char path_buf[MAX_PATH] = {};
            OPENFILENAMEA ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = "PEM Certificate (*.pem)\0*.pem\0";
            ofn.lpstrDefExt = "pem";
            ofn.lpstrFile = path_buf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_OVERWRITEPROMPT;
            if (GetSaveFileNameA(&ofn)) {
                std::ofstream f(path_buf, std::ios::binary | std::ios::trunc);
                f << state->local_ca->ca_cert_pem();
            }
            break;
        }
        case kMenuToggleDark:
            state->dark_mode = !state->dark_mode;
            state->apply_theme();
            break;
        case kMenuAbout:
            MessageBoxA(hwnd, "Wireglass 0.1.4\nNetwork packet analyzer, HTTP(S) proxy, MCP & Automations\nLicense: AGPL-3.0-only", "About Wireglass", MB_OK | MB_ICONINFORMATION);
            break;
        default: break;
        }
        return 0;

    case WM_DESTROY:
        KillTimer(hwnd, kTimerPoll);
        if (state) {
            state->live_capture.stop();
            state->http_proxy.stop();
            state->mcp_server.stop_http();
            state->mcp_server.automations().stop_scheduler();
            if (state->ui_font) DeleteObject(state->ui_font);
            if (state->bold_font) DeleteObject(state->bold_font);
            if (state->mono_font) DeleteObject(state->mono_font);
            if (state->bg_brush) DeleteObject(state->bg_brush);
            if (state->surface_brush) DeleteObject(state->surface_brush);
            if (state->bar_brush) DeleteObject(state->bar_brush);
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
    AppendMenuA(file, MF_STRING, kMenuOpenCapture, "&Open Capture...");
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

    HMENU analysis = CreatePopupMenu();
    AppendMenuA(analysis, MF_STRING, kMenuMarkPacket, "&Mark/Unmark Selected Packet");
    AppendMenuA(analysis, MF_STRING, kMenuTsMode, "Cycle &Timestamp Format");
    AppendMenuA(analysis, MF_STRING, kMenuFollowStream, "&Follow TCP Stream...");
    AppendMenuA(analysis, MF_STRING, kMenuExportStatsCsv, "Export Statistics (&CSV)...");
    AppendMenuA(analysis, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(analysis, MF_STRING, kMenuGenerateCa, "&Generate Local Proxy CA");
    AppendMenuA(analysis, MF_STRING, kMenuExportCa, "&Export Local CA Certificate...");
    AppendMenuA(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(analysis), "&Tools");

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
        CW_USEDEFAULT, CW_USEDEFAULT, 1340, 840, nullptr, build_main_menu(), hinst, &state);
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
