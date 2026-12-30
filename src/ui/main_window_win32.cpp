#include "ui/main_window.hpp"

#include "analysis/statistics.hpp"
#include "capture/live_capture.hpp"
#include "capture/pcap_file.hpp"
#include "filter/display_filter.hpp"
#include "flow/stream_reassembly.hpp"
#include "http/http_message.hpp"
#include "packet/packet.hpp"
#include "proxy/http_proxy.hpp"
#include "storage/project_file.hpp"
#include "tools/tools.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>

#include <cstdio>
#include <filesystem>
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
    kMenuExit = 1006,
    kMenuInterfaces = 1010,
    kMenuStopCapture = 1011,
    kMenuStats = 1020,
    kMenuFollowStream = 1021,
    kMenuAbout = 1030,

    kCtrlTab = 2000,
    kCtrlStatus = 2001,

    kCtrlFilterEdit = 2100,
    kCtrlFilterApply = 2101,
    kCtrlFilterClear = 2102,
    kCtrlPacketList = 2103,
    kCtrlDetailTree = 2104,
    kCtrlHexView = 2105,

    kCtrlProxyHost = 2200,
    kCtrlProxyPort = 2201,
    kCtrlProxyToggle = 2202,
    kCtrlProxyIntercept = 2203,
    kCtrlProxyForward = 2204,
    kCtrlProxyDrop = 2205,
    kCtrlProxySendRepeater = 2206,
    kCtrlProxyClear = 2207,
    kCtrlProxyList = 2208,
    kCtrlProxyDetail = 2209,

    kCtrlRepHost = 2300,
    kCtrlRepPort = 2301,
    kCtrlRepSend = 2302,
    kCtrlRepReq = 2303,
    kCtrlRepResp = 2304,

    kCtrlDecOp = 2400,
    kCtrlDecApply = 2401,
    kCtrlDecIn = 2402,
    kCtrlDecOut = 2403,

    kCtrlCmpLines = 2500,
    kCtrlCmpBytes = 2501,
    kCtrlCmpLeft = 2502,
    kCtrlCmpRight = 2503,
    kCtrlCmpOut = 2504,

    kCtrlScanRun = 2600,
    kCtrlScanList = 2601,

    kTimerPoll = 3001
};

std::string get_window_text(HWND hwnd) {
    const int len = GetWindowTextLengthA(hwnd);
    if (len <= 0) {
        return {};
    }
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
    HWND packet_list = nullptr;
    HWND detail_tree = nullptr;
    HWND hex_view = nullptr;

    HWND proxy_host = nullptr;
    HWND proxy_port = nullptr;
    HWND proxy_toggle = nullptr;
    HWND proxy_intercept = nullptr;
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

    HWND dec_op = nullptr;
    HWND dec_apply = nullptr;
    HWND dec_in = nullptr;
    HWND dec_out = nullptr;

    HWND cmp_lines = nullptr;
    HWND cmp_bytes = nullptr;
    HWND cmp_left = nullptr;
    HWND cmp_right = nullptr;
    HWND cmp_out = nullptr;

    HWND scan_run = nullptr;
    HWND scan_list = nullptr;

    int active_tab = 0;
    std::vector<packet::Packet> packets;
    std::vector<size_t> visible_indices;
    filter::DisplayFilter active_filter;
    capture::LiveCapture live_capture;
    proxy::HttpProxy http_proxy;
    std::vector<http::HttpExchange> proxy_snapshot;
    uint64_t active_intercept_id = 0;
    std::string current_capture_path;

    void set_status(const std::string& text) {
        SendMessageA(status, SB_SETTEXTA, 0, reinterpret_cast<LPARAM>(text.c_str()));
    }

    void refresh_packet_list() {
        visible_indices.clear();
        ListView_DeleteAllItems(packet_list);
        TreeView_DeleteAllItems(detail_tree);
        SetWindowTextA(hex_view, "");

        const bool has_first = !packets.empty();
        const packet::Timestamp first_ts = has_first ? packets.front().timestamp : packet::Timestamp{};

        for (size_t i = 0; i < packets.size(); ++i) {
            const auto& pkt = packets[i];
            if (!active_filter.matches(pkt)) {
                continue;
            }
            const int row = static_cast<int>(visible_indices.size());
            visible_indices.push_back(i);

            const std::string id_str = std::to_string(pkt.id);
            char time_buf[32];
            std::snprintf(time_buf, sizeof(time_buf), "%.6f", pkt.timestamp.diff_seconds(first_ts));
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
            st << " | Proxy: listening on port " << http_proxy.bound_port();
        }
        set_status(st.str());
    }

    void show_packet_details(int row) {
        TreeView_DeleteAllItems(detail_tree);
        if (row < 0 || static_cast<size_t>(row) >= visible_indices.size()) {
            SetWindowTextA(hex_view, "");
            return;
        }
        const auto& pkt = packets[visible_indices[static_cast<size_t>(row)]];

        for (const auto& layer : pkt.layers) {
            std::string label = layer.display_name;
            if (!layer.summary.empty()) {
                label += " — " + layer.summary;
            }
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
                                     " (bytes " + std::to_string(field.range.offset) + ".." +
                                     std::to_string(field.range.offset + field.range.length) + ")";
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

    void refresh_proxy_history() {
        const auto fresh = http_proxy.history();
        if (fresh.size() == proxy_snapshot.size()) {
            return;
        }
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

    void update_tab_visibility() {
        auto show = [](HWND h, bool vis) { ShowWindow(h, vis ? SW_SHOW : SW_HIDE); };
        const bool t0 = (active_tab == 0);
        show(filter_edit, t0);
        show(filter_apply, t0);
        show(filter_clear, t0);
        show(packet_list, t0);
        show(detail_tree, t0);
        show(hex_view, t0);

        const bool t1 = (active_tab == 1);
        show(proxy_host, t1);
        show(proxy_port, t1);
        show(proxy_toggle, t1);
        show(proxy_intercept, t1);
        show(proxy_forward, t1);
        show(proxy_drop, t1);
        show(proxy_send_rep, t1);
        show(proxy_clear, t1);
        show(proxy_list, t1);
        show(proxy_detail, t1);

        const bool t2 = (active_tab == 2);
        show(rep_host, t2);
        show(rep_port, t2);
        show(rep_send, t2);
        show(rep_req, t2);
        show(rep_resp, t2);

        const bool t3 = (active_tab == 3);
        show(dec_op, t3);
        show(dec_apply, t3);
        show(dec_in, t3);
        show(dec_out, t3);

        const bool t4 = (active_tab == 4);
        show(cmp_lines, t4);
        show(cmp_bytes, t4);
        show(cmp_left, t4);
        show(cmp_right, t4);
        show(cmp_out, t4);

        const bool t5 = (active_tab == 5);
        show(scan_run, t5);
        show(scan_list, t5);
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

        MoveWindow(filter_edit, x, y, w - 160, 24, TRUE);
        MoveWindow(filter_apply, x + w - 154, y, 74, 24, TRUE);
        MoveWindow(filter_clear, x + w - 74, y, 74, 24, TRUE);
        const int body_y = y + 30;
        const int body_h = h - 30;
        const int top_h = (body_h * 45) / 100;
        const int bot_h = body_h - top_h - 6;
        MoveWindow(packet_list, x, body_y, w, top_h, TRUE);
        MoveWindow(detail_tree, x, body_y + top_h + 6, w / 2 - 3, bot_h, TRUE);
        MoveWindow(hex_view, x + w / 2 + 3, body_y + top_h + 6, w - (w / 2 + 3), bot_h, TRUE);

        MoveWindow(proxy_host, x, y, 120, 24, TRUE);
        MoveWindow(proxy_port, x + 126, y, 64, 24, TRUE);
        MoveWindow(proxy_toggle, x + 196, y, 110, 24, TRUE);
        MoveWindow(proxy_intercept, x + 314, y, 90, 24, TRUE);
        MoveWindow(proxy_forward, x + 410, y, 76, 24, TRUE);
        MoveWindow(proxy_drop, x + 492, y, 64, 24, TRUE);
        MoveWindow(proxy_send_rep, x + 562, y, 120, 24, TRUE);
        MoveWindow(proxy_clear, x + 688, y, 64, 24, TRUE);
        MoveWindow(proxy_list, x, body_y, w, top_h, TRUE);
        MoveWindow(proxy_detail, x, body_y + top_h + 6, w, bot_h, TRUE);

        MoveWindow(rep_host, x, y, 200, 24, TRUE);
        MoveWindow(rep_port, x + 206, y, 64, 24, TRUE);
        MoveWindow(rep_send, x + 276, y, 90, 24, TRUE);
        MoveWindow(rep_req, x, body_y, w / 2 - 3, body_h, TRUE);
        MoveWindow(rep_resp, x + w / 2 + 3, body_y, w - (w / 2 + 3), body_h, TRUE);

        MoveWindow(dec_op, x, y, 220, 220, TRUE);
        MoveWindow(dec_apply, x + 228, y, 90, 24, TRUE);
        MoveWindow(dec_in, x, body_y, w, body_h / 2 - 3, TRUE);
        MoveWindow(dec_out, x, body_y + body_h / 2 + 3, w, body_h - (body_h / 2 + 3), TRUE);

        MoveWindow(cmp_lines, x, y, 120, 24, TRUE);
        MoveWindow(cmp_bytes, x + 126, y, 120, 24, TRUE);
        MoveWindow(cmp_left, x, body_y, w / 2 - 3, top_h, TRUE);
        MoveWindow(cmp_right, x + w / 2 + 3, body_y, w - (w / 2 + 3), top_h, TRUE);
        MoveWindow(cmp_out, x, body_y + top_h + 6, w, bot_h, TRUE);

        MoveWindow(scan_run, x, y, 190, 24, TRUE);
        MoveWindow(scan_list, x, body_y, w, body_h, TRUE);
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
    if (!GetOpenFileNameA(&ofn)) {
        return;
    }

    state.packets.clear();
    const auto summary = capture::read_capture_file(
        path_buf,
        [&](packet::Packet&& pkt) {
            state.packets.push_back(std::move(pkt));
            return true;
        });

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
    if (!GetSaveFileNameA(&ofn)) {
        return;
    }

    std::vector<packet::Packet> selected;
    selected.reserve(state.visible_indices.size());
    for (size_t idx : state.visible_indices) {
        selected.push_back(state.packets[idx]);
    }

    const auto res = pcapng ? capture::write_pcapng_file(path_buf, selected)
                            : capture::write_pcap_file(path_buf, selected);
    if (!res.ok) {
        MessageBoxA(state.main_hwnd, res.error.c_str(), "Export Failed", MB_ICONERROR | MB_OK);
        return;
    }
    std::string msg = "Exported " + std::to_string(res.packets_written) + " packets.";
    for (const auto& w : res.warnings) {
        msg += "\nWarning: " + w;
    }
    MessageBoxA(state.main_hwnd, msg.c_str(), "Export Complete", MB_ICONINFORMATION | MB_OK);
}

void run_decoder_action(AppState& state) {
    const int sel = static_cast<int>(SendMessageA(state.dec_op, CB_GETCURSEL, 0, 0));
    const std::string input = get_window_text(state.dec_in);
    std::string output;
    std::string err;

    switch (sel) {
    case 0:
        output = tools::url_encode(input);
        break;
    case 1:
        if (!tools::url_decode(input, output, err)) output = "Error: " + err;
        break;
    case 2:
        output = tools::base64_encode(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(input.data()), input.size()));
        break;
    case 3: {
        std::vector<uint8_t> bytes;
        if (tools::base64_decode(input, bytes, err)) {
            output.assign(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        } else {
            output = "Error: " + err;
        }
        break;
    }
    case 4:
        output = tools::hex_encode(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(input.data()), input.size()));
        break;
    case 5: {
        std::vector<uint8_t> bytes;
        if (tools::hex_decode(input, bytes, err)) {
            output.assign(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        } else {
            output = "Error: " + err;
        }
        break;
    }
    case 6:
        output = tools::html_encode(input);
        break;
    case 7:
        output = tools::html_decode(input);
        break;
    case 8:
        output = tools::json_pretty(input);
        break;
    case 9:
        output = tools::json_minify(input);
        break;
    case 10: {
        const auto jwt = tools::inspect_jwt(input);
        if (!jwt.valid_structure) {
            output = "Error: " + jwt.error;
        } else {
            output = "Header:\n" + tools::json_pretty(jwt.header_json) +
                     "\n\nPayload:\n" + tools::json_pretty(jwt.payload_json) +
                     "\n\nSignature (UNVERIFIED): " + jwt.signature_b64;
        }
        break;
    }
    default:
        break;
    }

    const std::string crlf = to_crlf(output);
    SetWindowTextA(state.dec_out, crlf.c_str());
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
    out << "Left size: " << diff.left_size << " bytes | Right size: " << diff.right_size
        << " bytes | Added: " << diff.additions << " | Removed: " << diff.removals
        << " | Changed: " << diff.changes << "\n\n";
    for (const auto& e : diff.entries) {
        if (e.kind == tools::DiffKind::equal) continue;
        if (e.kind == tools::DiffKind::added) {
            out << "+ [" << e.right_index << "] " << e.right_text << "\n";
        } else if (e.kind == tools::DiffKind::removed) {
            out << "- [" << e.left_index << "] " << e.left_text << "\n";
        } else if (e.kind == tools::DiffKind::changed) {
            out << "~ [" << e.left_index << "] " << e.left_text << "  ==>  " << e.right_text << "\n";
        }
    }
    const std::string crlf = to_crlf(out.str());
    SetWindowTextA(state.cmp_out, crlf.c_str());
}

void run_passive_scan(AppState& state) {
    ListView_DeleteAllItems(state.scan_list);
    const auto history = state.http_proxy.history();
    int row = 0;
    for (const auto& ex : history) {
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
        const char* tab_names[] = {"Capture", "Proxy", "Repeater", "Decoder", "Comparer", "Scanner"};
        for (int i = 0; i < 6; ++i) {
            TCITEMA ti{};
            ti.mask = TCIF_TEXT;
            ti.pszText = const_cast<char*>(tab_names[i]);
            TabCtrl_InsertItem(state->tab, i, &ti);
        }

        state->status = CreateWindowExA(0, STATUSCLASSNAMEA, "", WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                                        0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(kCtrlStatus), cs->hInstance, nullptr);

        state->filter_edit = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_AUTOHSCROLL,
                                             0, 0, 100, 24, hwnd, reinterpret_cast<HMENU>(kCtrlFilterEdit), cs->hInstance, nullptr);
        state->filter_apply = CreateWindowExA(0, "BUTTON", "Apply", WS_CHILD,
                                              0, 0, 74, 24, hwnd, reinterpret_cast<HMENU>(kCtrlFilterApply), cs->hInstance, nullptr);
        state->filter_clear = CreateWindowExA(0, "BUTTON", "Clear", WS_CHILD,
                                              0, 0, 74, 24, hwnd, reinterpret_cast<HMENU>(kCtrlFilterClear), cs->hInstance, nullptr);
        state->packet_list = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
                                             WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                             0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlPacketList), cs->hInstance, nullptr);
        ListView_SetExtendedListViewStyle(state->packet_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        add_lv_column(state->packet_list, 0, "No.", 55);
        add_lv_column(state->packet_list, 1, "Time", 90);
        add_lv_column(state->packet_list, 2, "Source", 150);
        add_lv_column(state->packet_list, 3, "Destination", 150);
        add_lv_column(state->packet_list, 4, "Protocol", 75);
        add_lv_column(state->packet_list, 5, "Length", 65);
        add_lv_column(state->packet_list, 6, "Info", 380);

        state->detail_tree = CreateWindowExA(WS_EX_CLIENTEDGE, WC_TREEVIEWA, "",
                                             WS_CHILD | TVS_HASLINES | TVS_LINESATROOT | TVS_HASBUTTONS,
                                             0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlDetailTree), cs->hInstance, nullptr);
        state->hex_view = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                          WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL,
                                          0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlHexView), cs->hInstance, nullptr);
        set_font(state->filter_edit);
        set_font(state->filter_apply);
        set_font(state->filter_clear);
        set_font(state->packet_list);
        set_font(state->detail_tree);
        set_font(state->hex_view, true);

        state->proxy_host = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "127.0.0.1", WS_CHILD | ES_AUTOHSCROLL,
                                            0, 0, 120, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyHost), cs->hInstance, nullptr);
        state->proxy_port = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "8080", WS_CHILD | ES_AUTOHSCROLL,
                                            0, 0, 64, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyPort), cs->hInstance, nullptr);
        state->proxy_toggle = CreateWindowExA(0, "BUTTON", "Start Proxy", WS_CHILD,
                                              0, 0, 110, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyToggle), cs->hInstance, nullptr);
        state->proxy_intercept = CreateWindowExA(0, "BUTTON", "Intercept", WS_CHILD | BS_AUTOCHECKBOX,
                                                 0, 0, 90, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyIntercept), cs->hInstance, nullptr);
        state->proxy_forward = CreateWindowExA(0, "BUTTON", "Forward", WS_CHILD,
                                               0, 0, 76, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyForward), cs->hInstance, nullptr);
        state->proxy_drop = CreateWindowExA(0, "BUTTON", "Drop", WS_CHILD,
                                            0, 0, 64, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyDrop), cs->hInstance, nullptr);
        state->proxy_send_rep = CreateWindowExA(0, "BUTTON", "Send to Repeater", WS_CHILD,
                                                0, 0, 120, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxySendRepeater), cs->hInstance, nullptr);
        state->proxy_clear = CreateWindowExA(0, "BUTTON", "Clear", WS_CHILD,
                                             0, 0, 64, 24, hwnd, reinterpret_cast<HMENU>(kCtrlProxyClear), cs->hInstance, nullptr);
        state->proxy_list = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
                                            WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                            0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlProxyList), cs->hInstance, nullptr);
        ListView_SetExtendedListViewStyle(state->proxy_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        add_lv_column(state->proxy_list, 0, "#", 50);
        add_lv_column(state->proxy_list, 1, "Method", 70);
        add_lv_column(state->proxy_list, 2, "Host", 180);
        add_lv_column(state->proxy_list, 3, "Path", 260);
        add_lv_column(state->proxy_list, 4, "Status", 65);
        add_lv_column(state->proxy_list, 5, "Bytes", 75);
        add_lv_column(state->proxy_list, 6, "Time (ms)", 80);

        state->proxy_detail = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                              WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL,
                                              0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlProxyDetail), cs->hInstance, nullptr);
        set_font(state->proxy_host);
        set_font(state->proxy_port);
        set_font(state->proxy_toggle);
        set_font(state->proxy_intercept);
        set_font(state->proxy_forward);
        set_font(state->proxy_drop);
        set_font(state->proxy_send_rep);
        set_font(state->proxy_clear);
        set_font(state->proxy_list);
        set_font(state->proxy_detail, true);

        state->rep_host = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "127.0.0.1", WS_CHILD | ES_AUTOHSCROLL,
                                          0, 0, 200, 24, hwnd, reinterpret_cast<HMENU>(kCtrlRepHost), cs->hInstance, nullptr);
        state->rep_port = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "80", WS_CHILD | ES_AUTOHSCROLL,
                                          0, 0, 64, 24, hwnd, reinterpret_cast<HMENU>(kCtrlRepPort), cs->hInstance, nullptr);
        state->rep_send = CreateWindowExA(0, "BUTTON", "Send", WS_CHILD,
                                          0, 0, 90, 24, hwnd, reinterpret_cast<HMENU>(kCtrlRepSend), cs->hInstance, nullptr);
        state->rep_req = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT",
                                         "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                                         WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL,
                                         0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlRepReq), cs->hInstance, nullptr);
        state->rep_resp = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                          WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL,
                                          0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlRepResp), cs->hInstance, nullptr);
        set_font(state->rep_host);
        set_font(state->rep_port);
        set_font(state->rep_send);
        set_font(state->rep_req, true);
        set_font(state->rep_resp, true);

        state->dec_op = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL,
                                        0, 0, 220, 220, hwnd, reinterpret_cast<HMENU>(kCtrlDecOp), cs->hInstance, nullptr);
        const char* dec_ops[] = {
            "URL Encode", "URL Decode", "Base64 Encode", "Base64 Decode",
            "Hex Encode", "Hex Decode", "HTML Encode", "HTML Decode",
            "JSON Pretty", "JSON Minify", "Inspect JWT"};
        for (const char* op : dec_ops) {
            SendMessageA(state->dec_op, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(op));
        }
        SendMessageA(state->dec_op, CB_SETCURSEL, 0, 0);
        state->dec_apply = CreateWindowExA(0, "BUTTON", "Apply", WS_CHILD,
                                           0, 0, 90, 24, hwnd, reinterpret_cast<HMENU>(kCtrlDecApply), cs->hInstance, nullptr);
        state->dec_in = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                        WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL,
                                        0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlDecIn), cs->hInstance, nullptr);
        state->dec_out = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                         WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL,
                                         0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlDecOut), cs->hInstance, nullptr);
        set_font(state->dec_op);
        set_font(state->dec_apply);
        set_font(state->dec_in, true);
        set_font(state->dec_out, true);

        state->cmp_lines = CreateWindowExA(0, "BUTTON", "Compare Lines", WS_CHILD,
                                           0, 0, 120, 24, hwnd, reinterpret_cast<HMENU>(kCtrlCmpLines), cs->hInstance, nullptr);
        state->cmp_bytes = CreateWindowExA(0, "BUTTON", "Compare Bytes", WS_CHILD,
                                           0, 0, 120, 24, hwnd, reinterpret_cast<HMENU>(kCtrlCmpBytes), cs->hInstance, nullptr);
        state->cmp_left = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                          WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL,
                                          0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlCmpLeft), cs->hInstance, nullptr);
        state->cmp_right = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                           WS_CHILD | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL,
                                           0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlCmpRight), cs->hInstance, nullptr);
        state->cmp_out = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                         WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL,
                                         0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlCmpOut), cs->hInstance, nullptr);
        set_font(state->cmp_lines);
        set_font(state->cmp_bytes);
        set_font(state->cmp_left, true);
        set_font(state->cmp_right, true);
        set_font(state->cmp_out, true);

        state->scan_run = CreateWindowExA(0, "BUTTON", "Scan Proxy History (Passive)", WS_CHILD,
                                          0, 0, 190, 24, hwnd, reinterpret_cast<HMENU>(kCtrlScanRun), cs->hInstance, nullptr);
        state->scan_list = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
                                           WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                           0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(kCtrlScanList), cs->hInstance, nullptr);
        ListView_SetExtendedListViewStyle(state->scan_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        add_lv_column(state->scan_list, 0, "ID", 150);
        add_lv_column(state->scan_list, 1, "Severity", 70);
        add_lv_column(state->scan_list, 2, "Confidence", 80);
        add_lv_column(state->scan_list, 3, "Host", 150);
        add_lv_column(state->scan_list, 4, "Path", 160);
        add_lv_column(state->scan_list, 5, "Title", 220);
        add_lv_column(state->scan_list, 6, "Evidence", 260);
        set_font(state->scan_run);
        set_font(state->scan_list);

        state->update_tab_visibility();
        state->set_status("Ready");
        SetTimer(hwnd, kTimerPoll, 200, nullptr);
        return 0;
    }

    case WM_SIZE:
        if (state) {
            state->layout(LOWORD(lp), HIWORD(lp));
        }
        return 0;

    case WM_TIMER:
        if (state && wp == kTimerPoll) {
            if (state->live_capture.running()) {
                auto batch = state->live_capture.drain_packets(256);
                if (!batch.empty()) {
                    for (auto& p : batch) {
                        state->packets.push_back(std::move(p));
                    }
                    state->refresh_packet_list();
                }
            }
            if (state->http_proxy.running()) {
                state->refresh_proxy_history();
                const auto pending = state->http_proxy.pending_intercepts();
                if (!pending.empty() && state->active_intercept_id != pending.front().id) {
                    state->active_intercept_id = pending.front().id;
                    const auto raw = http::serialize_http_request(pending.front().request, false);
                    std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
                    SetWindowTextA(state->proxy_detail, to_crlf(text).c_str());
                    state->set_status("Intercepted request #" + std::to_string(state->active_intercept_id) +
                                      " (" + pending.front().request.host + ")");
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
            } else if (hdr->idFrom == kCtrlPacketList && hdr->code == LVN_ITEMCHANGED) {
                auto* lv = reinterpret_cast<NMLISTVIEW*>(lp);
                if ((lv->uNewState & LVIS_SELECTED) != 0) {
                    state->show_packet_details(lv->iItem);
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
            open_capture_dialog(*state);
            break;
        case kMenuExportPcapng:
            export_capture_dialog(*state, true);
            break;
        case kMenuExportPcap:
            export_capture_dialog(*state, false);
            break;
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
                if (!state->current_capture_path.empty()) {
                    proj.capture_files.push_back(state->current_capture_path);
                }
                const std::string flt = get_window_text(state->filter_edit);
                if (!flt.empty()) {
                    proj.saved_filters.push_back(flt);
                }
                const auto io = storage::save_project(path_buf, proj);
                if (!io.ok) {
                    MessageBoxA(hwnd, io.error.c_str(), "Save Project Failed", MB_ICONERROR | MB_OK);
                } else {
                    state->set_status(std::string("Saved project: ") + path_buf);
                }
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
                    if (!proj.saved_filters.empty()) {
                        SetWindowTextA(state->filter_edit, proj.saved_filters.front().c_str());
                    }
                    state->set_status("Loaded project: " + proj.session_name);
                }
            }
            break;
        }
        case kMenuExit:
            DestroyWindow(hwnd);
            break;
        case kMenuInterfaces: {
            std::string err;
            const auto ifaces = capture::LiveCapture::enumerate_interfaces(err);
            std::ostringstream out;
            if (!err.empty()) {
                out << "Capture backend notice: " << err << "\n\n";
            }
            for (const auto& iface : ifaces) {
                out << iface.name;
                if (!iface.description.empty()) out << " (" << iface.description << ")";
                out << " [" << (iface.is_up ? "UP" : "DOWN")
                    << ", capture=" << (iface.capture_supported ? "yes" : "no") << "]\n";
                for (const auto& a : iface.addresses) {
                    out << "  " << a << "\n";
                }
            }
            MessageBoxA(hwnd, out.str().c_str(), "Network Interfaces", MB_OK | MB_ICONINFORMATION);
            break;
        }
        case kMenuStopCapture:
            state->live_capture.stop();
            state->set_status("Live capture stopped");
            break;
        case kMenuStats: {
            const auto stats = analysis::compute_statistics(state->packets);
            const std::string json = analysis::export_statistics_json(stats);
            MessageBoxA(hwnd, json.c_str(), "Capture Statistics", MB_OK | MB_ICONINFORMATION);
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
                    << st.client_to_server.endpoint << " (" << st.client_to_server.bytes.size() << " bytes)\n"
                    << st.server_to_client.endpoint << " (" << st.server_to_client.bytes.size() << " bytes)\n";
                MessageBoxA(hwnd, out.str().c_str(), "Follow TCP Stream", MB_OK | MB_ICONINFORMATION);
            }
            break;
        }
        case kMenuAbout:
            MessageBoxA(hwnd, "Wireglass 0.1.0\nNetwork packet analyzer and HTTP proxy\nLicense: AGPL-3.0-only",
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
        case kCtrlProxyToggle:
            if (state->http_proxy.running()) {
                state->http_proxy.stop();
                SetWindowTextA(state->proxy_toggle, "Start Proxy");
                state->set_status("Proxy stopped");
            } else {
                proxy::ProxyConfig cfg;
                cfg.bind_address = get_window_text(state->proxy_host);
                try {
                    cfg.port = static_cast<uint16_t>(std::stoul(get_window_text(state->proxy_port)));
                } catch (const std::exception&) {
                    cfg.port = 8080;
                }
                std::string err;
                if (!state->http_proxy.start(cfg, err)) {
                    MessageBoxA(hwnd, err.c_str(), "Proxy Start Failed", MB_ICONERROR | MB_OK);
                } else {
                    SetWindowTextA(state->proxy_toggle, "Stop Proxy");
                    state->set_status("Proxy listening on " + cfg.bind_address + ":" +
                                      std::to_string(state->http_proxy.bound_port()));
                }
            }
            break;
        case kCtrlProxyIntercept: {
            const bool checked = SendMessageA(state->proxy_intercept, BM_GETCHECK, 0, 0) == BST_CHECKED;
            state->http_proxy.set_intercept_enabled(checked);
            break;
        }
        case kCtrlProxyForward:
            if (state->active_intercept_id != 0) {
                const std::string edited = get_window_text(state->proxy_detail);
                http::HttpRequest req;
                std::string err;
                if (http::parse_http_request(
                        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(edited.data()), edited.size()),
                        req,
                        err)) {
                    state->http_proxy.forward_intercept(state->active_intercept_id, req);
                    state->active_intercept_id = 0;
                    state->set_status("Forwarded intercepted request");
                } else {
                    MessageBoxA(hwnd, err.c_str(), "Invalid Edited Request", MB_ICONERROR | MB_OK);
                }
            }
            break;
        case kCtrlProxyDrop:
            if (state->active_intercept_id != 0) {
                state->http_proxy.drop_intercept(state->active_intercept_id);
                state->active_intercept_id = 0;
                state->set_status("Dropped intercepted request");
            }
            break;
        case kCtrlProxySendRepeater: {
            const int sel = ListView_GetNextItem(state->proxy_list, -1, LVNI_SELECTED);
            if (sel >= 0 && static_cast<size_t>(sel) < state->proxy_snapshot.size()) {
                const auto& req = state->proxy_snapshot[static_cast<size_t>(sel)].request;
                SetWindowTextA(state->rep_host, req.host.c_str());
                SetWindowTextA(state->rep_port, std::to_string(req.port).c_str());
                const auto raw = http::serialize_http_request(req, true);
                std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
                SetWindowTextA(state->rep_req, to_crlf(text).c_str());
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
            if (!http::parse_http_request(
                    std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw_text.data()), raw_text.size()),
                    req,
                    err)) {
                SetWindowTextA(state->rep_resp, ("Parse error: " + err).c_str());
                break;
            }
            req.host = get_window_text(state->rep_host);
            try {
                req.port = static_cast<uint16_t>(std::stoul(get_window_text(state->rep_port)));
            } catch (const std::exception&) {
                req.port = 80;
            }
            const auto res = tools::send_http_request(req);
            if (!res.ok) {
                SetWindowTextA(state->rep_resp, ("Error: " + res.error).c_str());
            } else {
                const auto wire = http::serialize_http_response(res.response);
                std::string out(reinterpret_cast<const char*>(wire.data()), wire.size());
                SetWindowTextA(state->rep_resp, to_crlf(out).c_str());
                char st_buf[64];
                std::snprintf(st_buf, sizeof(st_buf), "Repeater: HTTP %d (%.1f ms)",
                              res.response.status_code, res.response.duration_ms);
                state->set_status(st_buf);
            }
            break;
        }
        case kCtrlDecApply:
            run_decoder_action(*state);
            break;
        case kCtrlCmpLines:
            run_comparer_action(*state, false);
            break;
        case kCtrlCmpBytes:
            run_comparer_action(*state, true);
            break;
        case kCtrlScanRun:
            run_passive_scan(*state);
            break;
        default:
            break;
        }
        return 0;

    case WM_DESTROY:
        KillTimer(hwnd, kTimerPoll);
        if (state) {
            state->live_capture.stop();
            state->http_proxy.stop();
            if (state->mono_font) {
                DeleteObject(state->mono_font);
                state->mono_font = nullptr;
            }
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
    AppendMenuA(file, MF_STRING, kMenuSaveProject, "&Save Project (.wgp)...");
    AppendMenuA(file, MF_STRING, kMenuOpenProject, "Open &Project (.wgp)...");
    AppendMenuA(file, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(file, MF_STRING, kMenuExit, "E&xit");
    AppendMenuA(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(file), "&File");

    HMENU cap = CreatePopupMenu();
    AppendMenuA(cap, MF_STRING, kMenuInterfaces, "&Interfaces...");
    AppendMenuA(cap, MF_STRING, kMenuStopCapture, "&Stop Live Capture");
    AppendMenuA(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(cap), "&Capture");

    HMENU analysis = CreatePopupMenu();
    AppendMenuA(analysis, MF_STRING, kMenuStats, "&Statistics...");
    AppendMenuA(analysis, MF_STRING, kMenuFollowStream, "&Follow TCP Stream...");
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
        0,
        "WireglassMainWindow",
        "Wireglass",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        1180,
        760,
        nullptr,
        build_main_menu(),
        hinst,
        &state);
    if (!hwnd) {
        return 1;
    }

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
