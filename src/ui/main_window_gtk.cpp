#include "ui/main_window.hpp"

#include "analysis/statistics.hpp"
#include "capture/pcap_file.hpp"
#include "filter/display_filter.hpp"
#include "packet/packet.hpp"

#include <gtk/gtk.h>

#include <sstream>
#include <string>
#include <vector>

namespace wireglass::ui {

namespace {

struct GtkAppState {
    GtkWidget* window = nullptr;
    GtkWidget* filter_entry = nullptr;
    GtkListStore* packet_store = nullptr;
    GtkTextBuffer* hex_buf = nullptr;
    GtkTextBuffer* stats_buf = nullptr;
    GtkWidget* statusbar = nullptr;
    std::vector<packet::Packet> packets;
    filter::DisplayFilter filter;
};

void refresh_view(GtkAppState* st) {
    gtk_list_store_clear(st->packet_store);
    size_t displayed = 0;
    for (const auto& p : st->packets) {
        if (!st->filter.matches(p)) continue;
        GtkTreeIter iter;
        gtk_list_store_append(st->packet_store, &iter);
        gtk_list_store_set(
            st->packet_store, &iter,
            0, static_cast<guint64>(p.id),
            1, p.source_endpoint.c_str(),
            2, p.destination_endpoint.c_str(),
            3, p.top_protocol.c_str(),
            4, static_cast<guint>(p.captured_length),
            5, p.info.c_str(),
            -1);
        ++displayed;
    }
    const auto stats = analysis::compute_statistics(st->packets);
    const std::string stats_json = analysis::export_statistics_json(stats);
    gtk_text_buffer_set_text(st->stats_buf, stats_json.c_str(), -1);

    const std::string msg = "Packets: " + std::to_string(st->packets.size()) +
                            " (displayed: " + std::to_string(displayed) + ")";
    const guint ctx = gtk_statusbar_get_context_id(GTK_STATUSBAR(st->statusbar), "main");
    gtk_statusbar_pop(GTK_STATUSBAR(st->statusbar), ctx);
    gtk_statusbar_push(GTK_STATUSBAR(st->statusbar), ctx, msg.c_str());
}

void on_open_clicked(GtkWidget*, gpointer user_data) {
    auto* st = static_cast<GtkAppState*>(user_data);
    GtkWidget* dlg = gtk_file_chooser_dialog_new(
        "Open Capture", GTK_WINDOW(st->window), GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL, "_Open", GTK_RESPONSE_ACCEPT, nullptr);
    if (gtk_dialog_run(GTK_DIALOG(dlg)) == GTK_RESPONSE_ACCEPT) {
        char* filename = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dlg));
        if (filename) {
            st->packets.clear();
            capture::read_capture_file(filename, [&](packet::Packet&& p) {
                st->packets.push_back(std::move(p));
                return true;
            });
            g_free(filename);
            refresh_view(st);
        }
    }
    gtk_widget_destroy(dlg);
}

void on_apply_filter(GtkWidget*, gpointer user_data) {
    auto* st = static_cast<GtkAppState*>(user_data);
    const char* expr = gtk_entry_get_text(GTK_ENTRY(st->filter_entry));
    filter::DisplayFilter compiled;
    filter::FilterError err;
    if (filter::DisplayFilter::compile(expr ? expr : "", compiled, err)) {
        st->filter = std::move(compiled);
        refresh_view(st);
    }
}

void on_row_selected(GtkTreeSelection* sel, gpointer user_data) {
    auto* st = static_cast<GtkAppState*>(user_data);
    GtkTreeModel* model = nullptr;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) return;
    guint64 pid = 0;
    gtk_tree_model_get(model, &iter, 0, &pid, -1);
    for (const auto& p : st->packets) {
        if (p.id == pid) {
            const std::string dump = packet::format_hex_dump(p.bytes());
            gtk_text_buffer_set_text(st->hex_buf, dump.c_str(), -1);
            break;
        }
    }
}

}

int run_native_app() {
    int argc = 0;
    char** argv = nullptr;
    gtk_init(&argc, &argv);

    GtkAppState st;
    st.window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(st.window), "Wireglass");
    gtk_window_set_default_size(GTK_WINDOW(st.window), 1100, 720);
    g_signal_connect(st.window, "destroy", G_CALLBACK(gtk_main_quit), nullptr);

    GtkWidget* vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_container_add(GTK_CONTAINER(st.window), vbox);

    GtkWidget* toolbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    GtkWidget* open_btn = gtk_button_new_with_label("Open PCAP/PCAPNG");
    st.filter_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(st.filter_entry), "Display filter (e.g. tcp and http)");
    GtkWidget* apply_btn = gtk_button_new_with_label("Apply Filter");
    g_signal_connect(open_btn, "clicked", G_CALLBACK(on_open_clicked), &st);
    g_signal_connect(apply_btn, "clicked", G_CALLBACK(on_apply_filter), &st);
    gtk_box_pack_start(GTK_BOX(toolbar), open_btn, FALSE, FALSE, 2);
    gtk_box_pack_start(GTK_BOX(toolbar), st.filter_entry, TRUE, TRUE, 2);
    gtk_box_pack_start(GTK_BOX(toolbar), apply_btn, FALSE, FALSE, 2);
    gtk_box_pack_start(GTK_BOX(vbox), toolbar, FALSE, FALSE, 2);

    GtkWidget* notebook = gtk_notebook_new();
    gtk_box_pack_start(GTK_BOX(vbox), notebook, TRUE, TRUE, 0);

    st.packet_store = gtk_list_store_new(6, G_TYPE_UINT64, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_UINT, G_TYPE_STRING);
    GtkWidget* tree = gtk_tree_view_new_with_model(GTK_TREE_MODEL(st.packet_store));
    const char* cols[] = {"No.", "Source", "Destination", "Protocol", "Length", "Info"};
    for (int i = 0; i < 6; ++i) {
        GtkCellRenderer* r = gtk_cell_renderer_text_new();
        GtkTreeViewColumn* c = gtk_tree_view_column_new_with_attributes(cols[i], r, "text", i, nullptr);
        gtk_tree_view_append_column(GTK_TREE_VIEW(tree), c);
    }
    g_signal_connect(gtk_tree_view_get_selection(GTK_TREE_VIEW(tree)), "changed", G_CALLBACK(on_row_selected), &st);

    GtkWidget* paned = gtk_paned_new(GTK_ORIENTATION_VERTICAL);
    GtkWidget* sw1 = gtk_scrolled_window_new(nullptr, nullptr);
    gtk_container_add(GTK_CONTAINER(sw1), tree);
    GtkWidget* hex_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(hex_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(hex_view), TRUE);
    st.hex_buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(hex_view));
    GtkWidget* sw2 = gtk_scrolled_window_new(nullptr, nullptr);
    gtk_container_add(GTK_CONTAINER(sw2), hex_view);
    gtk_paned_pack1(GTK_PANED(paned), sw1, TRUE, FALSE);
    gtk_paned_pack2(GTK_PANED(paned), sw2, TRUE, FALSE);
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), paned, gtk_label_new("Capture"));

    GtkWidget* stats_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(stats_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(stats_view), TRUE);
    st.stats_buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(stats_view));
    GtkWidget* sw3 = gtk_scrolled_window_new(nullptr, nullptr);
    gtk_container_add(GTK_CONTAINER(sw3), stats_view);
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), sw3, gtk_label_new("Statistics"));

    st.statusbar = gtk_statusbar_new();
    gtk_box_pack_start(GTK_BOX(vbox), st.statusbar, FALSE, FALSE, 0);

    gtk_widget_show_all(st.window);
    gtk_main();
    return 0;
}

}
