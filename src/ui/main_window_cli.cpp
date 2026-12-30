#include "ui/main_window.hpp"

#include "analysis/statistics.hpp"
#include "capture/live_capture.hpp"
#include "capture/pcap_file.hpp"

#include <iostream>
#include <string>
#include <vector>

namespace wireglass::ui {

int run_native_app() {
    std::cout << "Wireglass CLI fallback (build with GTK3 or Win32 for desktop GUI)\n";
    std::string err;
    const auto ifaces = capture::LiveCapture::enumerate_interfaces(err);
    std::cout << "Interfaces detected: " << ifaces.size() << "\n";
    if (!err.empty()) {
        std::cout << "Capture notice: " << err << "\n";
    }
    return 0;
}

}
