#include "capture/live_capture.hpp"

#include "capture/pcap_file.hpp"
#include "packet/dissector.hpp"

#include <chrono>
#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <dlfcn.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif

namespace wireglass::capture {

namespace {

struct PcapPkthdr {
#ifdef _WIN32
    long tv_sec;
    long tv_usec;
#else
    struct timeval ts;
#endif
    uint32_t caplen;
    uint32_t len;
};

struct PcapStat {
    uint32_t ps_recv;
    uint32_t ps_drop;
    uint32_t ps_ifdrop;
};

struct BpfProgram {
    uint32_t bf_len;
    void* bf_insns;
};

struct PcapAddr {
    PcapAddr* next;
    struct sockaddr* addr;
    struct sockaddr* netmask;
    struct sockaddr* broadaddr;
    struct sockaddr* dstaddr;
};

struct PcapIf {
    PcapIf* next;
    char* name;
    char* description;
    PcapAddr* addresses;
    uint32_t flags;
};

struct PcapApi {
    bool loaded = false;
    std::string detail;
    int (*findalldevs)(PcapIf**, char*) = nullptr;
    void (*freealldevs)(PcapIf*) = nullptr;
    void* (*open_live)(const char*, int, int, int, char*) = nullptr;
    void* (*open_dead)(int, int) = nullptr;
    void (*close)(void*) = nullptr;
    int (*datalink)(void*) = nullptr;
    int (*compile)(void*, BpfProgram*, const char*, int, uint32_t) = nullptr;
    int (*setfilter)(void*, BpfProgram*) = nullptr;
    void (*freecode)(BpfProgram*) = nullptr;
    int (*next_ex)(void*, PcapPkthdr**, const uint8_t**) = nullptr;
    int (*stats)(void*, PcapStat*) = nullptr;
    char* (*geterr)(void*) = nullptr;
};

PcapApi& get_pcap_api() {
    static PcapApi api = []() {
        PcapApi out;
#ifdef _WIN32
        HMODULE mod = LoadLibraryA("C:\\Windows\\System32\\Npcap\\wpcap.dll");
        if (!mod) {
            mod = LoadLibraryA("wpcap.dll");
        }
        if (!mod) {
            out.detail = "npcap (wpcap.dll) is not installed";
            return out;
        }
        auto sym = [&](const char* name) -> void* {
            return reinterpret_cast<void*>(GetProcAddress(mod, name));
        };
#else
        void* mod = dlopen("libpcap.so", RTLD_LAZY);
        if (!mod) {
            mod = dlopen("libpcap.so.1", RTLD_LAZY);
        }
        if (!mod) {
            mod = dlopen("libpcap.so.0.8", RTLD_LAZY);
        }
        if (!mod) {
            out.detail = "libpcap shared library not found";
            return out;
        }
        auto sym = [&](const char* name) -> void* {
            return dlsym(mod, name);
        };
#endif
        out.findalldevs = reinterpret_cast<decltype(out.findalldevs)>(sym("pcap_findalldevs"));
        out.freealldevs = reinterpret_cast<decltype(out.freealldevs)>(sym("pcap_freealldevs"));
        out.open_live = reinterpret_cast<decltype(out.open_live)>(sym("pcap_open_live"));
        out.open_dead = reinterpret_cast<decltype(out.open_dead)>(sym("pcap_open_dead"));
        out.close = reinterpret_cast<decltype(out.close)>(sym("pcap_close"));
        out.datalink = reinterpret_cast<decltype(out.datalink)>(sym("pcap_datalink"));
        out.compile = reinterpret_cast<decltype(out.compile)>(sym("pcap_compile"));
        out.setfilter = reinterpret_cast<decltype(out.setfilter)>(sym("pcap_setfilter"));
        out.freecode = reinterpret_cast<decltype(out.freecode)>(sym("pcap_freecode"));
        out.next_ex = reinterpret_cast<decltype(out.next_ex)>(sym("pcap_next_ex"));
        out.stats = reinterpret_cast<decltype(out.stats)>(sym("pcap_stats"));
        out.geterr = reinterpret_cast<decltype(out.geterr)>(sym("pcap_geterr"));

        if (out.findalldevs && out.freealldevs && out.open_live && out.close &&
            out.datalink && out.compile && out.setfilter && out.freecode && out.next_ex) {
            out.loaded = true;
#ifdef _WIN32
            out.detail = "npcap backend loaded";
#else
            out.detail = "libpcap backend loaded";
#endif
        } else {
            out.detail = "pcap library missing required symbols";
        }
        return out;
    }();
    return api;
}

std::string sockaddr_to_string(const struct sockaddr* sa) {
    if (!sa) {
        return {};
    }
    char buf[INET6_ADDRSTRLEN] = {};
    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(sa);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    } else if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(sa);
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    }
    return {};
}

packet::LinkType link_type_from_dlt(uint32_t dlt) noexcept {
    switch (dlt) {
    case 0: return packet::LinkType::loopback;
    case 1: return packet::LinkType::ethernet;
    case 101: return packet::LinkType::raw_ip;
    case 113: return packet::LinkType::linux_sll;
    default: return packet::LinkType::unknown;
    }
}

}

LiveCapture::~LiveCapture() {
    stop();
}

bool LiveCapture::backend_available(std::string& out_detail) {
    const auto& api = get_pcap_api();
    out_detail = api.detail;
    return api.loaded;
}

std::vector<NetworkInterface> LiveCapture::enumerate_interfaces(std::string& out_error) {
    out_error.clear();
    std::vector<NetworkInterface> result;
    const auto& api = get_pcap_api();

    if (api.loaded) {
        char errbuf[256] = {};
        PcapIf* devs = nullptr;
        if (api.findalldevs(&devs, errbuf) != 0) {
            out_error = errbuf[0] ? errbuf : "pcap_findalldevs failed";
            return result;
        }
        for (PcapIf* d = devs; d != nullptr; d = d->next) {
            NetworkInterface iface;
            iface.name = d->name ? d->name : "";
            iface.description = d->description ? d->description : "";
            iface.is_loopback = (d->flags & 0x1u) != 0;
            iface.is_up = (d->flags & 0x2u) != 0;
            iface.capture_supported = true;
            for (PcapAddr* a = d->addresses; a != nullptr; a = a->next) {
                std::string addr = sockaddr_to_string(a->addr);
                if (!addr.empty()) {
                    iface.addresses.push_back(std::move(addr));
                }
            }
            result.push_back(std::move(iface));
        }
        api.freealldevs(devs);
        return result;
    }

    out_error = api.detail;

#ifdef _WIN32
    ULONG buf_len = 16384;
    std::vector<uint8_t> buffer(buf_len);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    ULONG ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, adapters, &buf_len);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buffer.resize(buf_len);
        adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        ret = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, adapters, &buf_len);
    }
    if (ret == NO_ERROR) {
        for (auto* a = adapters; a != nullptr; a = a->Next) {
            NetworkInterface iface;
            iface.name = a->AdapterName ? a->AdapterName : "";
            if (a->FriendlyName) {
                const int needed = WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName, -1, nullptr, 0, nullptr, nullptr);
                if (needed > 1) {
                    iface.description.resize(static_cast<size_t>(needed - 1));
                    WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName, -1, iface.description.data(), needed, nullptr, nullptr);
                }
            }
            iface.is_loopback = (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK);
            iface.is_up = (a->OperStatus == IfOperStatusUp);
            bool has_ipv4 = false;
            for (auto* ua = a->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                std::string addr = sockaddr_to_string(ua->Address.lpSockaddr);
                if (!addr.empty()) {
                    if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
                        has_ipv4 = true;
                    }
                    iface.addresses.push_back(std::move(addr));
                }
            }
            iface.capture_supported = has_ipv4;
            result.push_back(std::move(iface));
        }
    }
#else
    struct ifaddrs* ifa = nullptr;
    if (getifaddrs(&ifa) == 0 && ifa) {
        for (auto* cur = ifa; cur != nullptr; cur = cur->ifa_next) {
            if (!cur->ifa_name) {
                continue;
            }
            NetworkInterface* target = nullptr;
            for (auto& existing : result) {
                if (existing.name == cur->ifa_name) {
                    target = &existing;
                    break;
                }
            }
            if (!target) {
                NetworkInterface iface;
                iface.name = cur->ifa_name;
                iface.is_loopback = (cur->ifa_flags & IFF_LOOPBACK) != 0;
                iface.is_up = (cur->ifa_flags & IFF_UP) != 0;
                iface.capture_supported = false;
                result.push_back(std::move(iface));
                target = &result.back();
            }
            std::string addr = sockaddr_to_string(cur->ifa_addr);
            if (!addr.empty()) {
                target->addresses.push_back(std::move(addr));
            }
        }
        freeifaddrs(ifa);
    }
#endif

    return result;
}

bool LiveCapture::validate_bpf_filter(const std::string& filter, std::string& out_error) {
    out_error.clear();
    if (filter.empty()) {
        return true;
    }
    const auto& api = get_pcap_api();
    if (!api.loaded || !api.open_dead) {
        out_error = api.detail;
        return false;
    }
    void* dead = api.open_dead(1, 65535);
    if (!dead) {
        out_error = "failed to open pcap dead handle for bpf validation";
        return false;
    }
    BpfProgram prog{};
    const int rc = api.compile(dead, &prog, filter.c_str(), 1, 0xFFFFFFFFu);
    if (rc != 0) {
        out_error = api.geterr ? api.geterr(dead) : "invalid bpf filter";
        api.close(dead);
        return false;
    }
    api.freecode(&prog);
    api.close(dead);
    return true;
}

bool LiveCapture::start(const LiveCaptureOptions& options, std::string& out_error) {
    out_error.clear();
    if (running_.load()) {
        out_error = "capture is already running";
        return false;
    }
    if (options.interface_name.empty()) {
        out_error = "interface name must be specified before starting capture";
        return false;
    }

    const auto& api = get_pcap_api();
    if (!api.loaded) {
#ifdef _WIN32
        static const bool wsa_ok = []() {
            WSADATA wsa{};
            return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
        }();
        (void)wsa_ok;

        std::string bind_ip;
        std::string enum_err;
        const auto ifaces = enumerate_interfaces(enum_err);
        for (const auto& iface : ifaces) {
            if (iface.name == options.interface_name || iface.description == options.interface_name) {
                for (const auto& addr : iface.addresses) {
                    if (addr.find(':') == std::string::npos) {
                        bind_ip = addr;
                        break;
                    }
                }
                break;
            }
        }
        if (bind_ip.empty()) {
            struct in_addr probe{};
            if (inet_pton(AF_INET, options.interface_name.c_str(), &probe) == 1) {
                bind_ip = options.interface_name;
            }
        }
        if (bind_ip.empty()) {
            out_error = "selected interface has no IPv4 address for built-in Windows capture (install Npcap for L2 capture)";
            return false;
        }

        SOCKET s = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
        if (s == INVALID_SOCKET) {
            const int werr = WSAGetLastError();
            if (werr == WSAEACCES) {
                out_error = "built-in Windows live capture requires Administrator privileges (or install Npcap)";
            } else {
                out_error = "failed to create raw capture socket (WSA error " + std::to_string(werr) + ")";
            }
            return false;
        }

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        inet_pton(AF_INET, bind_ip.c_str(), &addr.sin_addr);
        if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            const int werr = WSAGetLastError();
            closesocket(s);
            out_error = "failed to bind capture socket to " + bind_ip + " (WSA error " + std::to_string(werr) + ")";
            return false;
        }

        DWORD opt_val = RCVALL_ON;
        DWORD bytes_ret = 0;
        if (WSAIoctl(s, SIO_RCVALL, &opt_val, sizeof(opt_val), nullptr, 0, &bytes_ret, nullptr, nullptr) != 0) {
            const int werr = WSAGetLastError();
            closesocket(s);
            if (werr == WSAEACCES) {
                out_error = "built-in Windows live capture requires Administrator privileges (or install Npcap)";
            } else {
                out_error = "SIO_RCVALL failed on " + bind_ip + " (WSA error " + std::to_string(werr) + "; try an active non-loopback IPv4 adapter or install Npcap)";
            }
            return false;
        }

        const DWORD rcv_timeout = 100;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcv_timeout), sizeof(rcv_timeout));

        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            queue_.clear();
            max_queue_packets_ = options.max_queue_packets > 0 ? options.max_queue_packets : 4096;
        }
        received_.store(0);
        dropped_queue_.store(0);
        dropped_kernel_.store(0);
        bytes_captured_.store(0);
        paused_.store(false);
        stop_requested_.store(false);
        running_.store(true);
        worker_ = std::thread(&LiveCapture::raw_socket_worker_loop, this, static_cast<uintptr_t>(s), options);
        return true;
#else
        out_error = api.detail;
        return false;
#endif
    }

    char errbuf[256] = {};
    void* handle = api.open_live(
        options.interface_name.c_str(),
        static_cast<int>(options.snap_length),
        options.promiscuous ? 1 : 0,
        100,
        errbuf);
    if (!handle) {
        out_error = errbuf[0] ? errbuf : "pcap_open_live failed";
        return false;
    }

    if (!options.bpf_filter.empty()) {
        BpfProgram prog{};
        if (api.compile(handle, &prog, options.bpf_filter.c_str(), 1, 0xFFFFFFFFu) != 0) {
            out_error = api.geterr ? api.geterr(handle) : "bpf compilation failed";
            api.close(handle);
            return false;
        }
        if (api.setfilter(handle, &prog) != 0) {
            out_error = api.geterr ? api.geterr(handle) : "pcap_setfilter failed";
            api.freecode(&prog);
            api.close(handle);
            return false;
        }
        api.freecode(&prog);
    }

    const uint32_t dlt = static_cast<uint32_t>(api.datalink(handle));
    {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        queue_.clear();
        max_queue_packets_ = options.max_queue_packets > 0 ? options.max_queue_packets : 4096;
    }

    received_.store(0);
    dropped_queue_.store(0);
    dropped_kernel_.store(0);
    bytes_captured_.store(0);
    paused_.store(false);
    stop_requested_.store(false);
    running_.store(true);

    worker_ = std::thread(&LiveCapture::worker_loop, this, handle, dlt, options);
    return true;
}

void LiveCapture::pause() noexcept {
    paused_.store(true);
}

void LiveCapture::resume() noexcept {
    paused_.store(false);
}

bool LiveCapture::paused() const noexcept {
    return paused_.load();
}

void LiveCapture::stop() {
    stop_requested_.store(true);
    if (worker_.joinable()) {
        worker_.join();
    }
    running_.store(false);
}

bool LiveCapture::running() const noexcept {
    return running_.load();
}

std::vector<packet::Packet> LiveCapture::drain_packets(size_t max_count) {
    std::vector<packet::Packet> batch;
    std::lock_guard<std::mutex> lock(queue_mutex_);
    const size_t take = std::min(max_count, queue_.size());
    batch.reserve(take);
    for (size_t i = 0; i < take; ++i) {
        batch.push_back(std::move(queue_.front()));
        queue_.pop_front();
    }
    return batch;
}

LiveCaptureStats LiveCapture::stats() const noexcept {
    return {
        received_.load(),
        dropped_queue_.load(),
        dropped_kernel_.load(),
        bytes_captured_.load()};
}

std::string LiveCapture::last_error() const {
    std::lock_guard<std::mutex> lock(error_mutex_);
    return last_error_;
}

void LiveCapture::worker_loop(void* handle, uint32_t link_type, LiveCaptureOptions options) {
    const auto& api = get_pcap_api();
    uint64_t next_id = 1;
    const auto started_at = std::chrono::steady_clock::now();
    std::vector<packet::Packet> file_batch;
    uint64_t batch_bytes = 0;
    uint32_t file_seq = 0;

    auto flush_file = [&]() {
        if (options.output_pcapng_path.empty() || file_batch.empty()) {
            return;
        }
        std::filesystem::path target = options.output_pcapng_path;
        if (options.max_file_bytes > 0) {
            char suffix[16];
            std::snprintf(suffix, sizeof(suffix), ".%03u", ++file_seq);
            target = target.parent_path() / (target.stem().string() + suffix + target.extension().string());
        }
        capture::write_pcapng_file(target, file_batch);
        file_batch.clear();
        batch_bytes = 0;
    };

    while (!stop_requested_.load()) {
        if (options.max_duration_seconds > 0) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - started_at).count();
            if (elapsed >= static_cast<long long>(options.max_duration_seconds)) {
                break;
            }
        }
        PcapPkthdr* hdr = nullptr;
        const uint8_t* raw = nullptr;
        const int rc = api.next_ex(handle, &hdr, &raw);
        if (rc == 0) {
            continue;
        }
        if (rc < 0) {
            std::lock_guard<std::mutex> lock(error_mutex_);
            last_error_ = api.geterr ? api.geterr(handle) : "capture read error";
            break;
        }
        if (!hdr || !raw || paused_.load()) {
            continue;
        }

        packet::Packet pkt;
        pkt.id = next_id++;
#ifdef _WIN32
        pkt.timestamp.seconds = hdr->tv_sec;
        pkt.timestamp.nanoseconds = static_cast<uint32_t>(hdr->tv_usec) * 1000u;
#else
        pkt.timestamp.seconds = hdr->ts.tv_sec;
        pkt.timestamp.nanoseconds = static_cast<uint32_t>(hdr->ts.tv_usec) * 1000u;
#endif
        pkt.interface_id = 0;
        pkt.link_type = link_type_from_dlt(link_type);
        pkt.captured_length = hdr->caplen;
        pkt.original_length = hdr->len;
        pkt.truncated = hdr->caplen < hdr->len;
        pkt.raw_bytes = std::make_shared<std::vector<uint8_t>>(raw, raw + hdr->caplen);

        packet::dissect_packet(pkt);

        received_.fetch_add(1);
        bytes_captured_.fetch_add(hdr->caplen);

        if (!options.output_pcapng_path.empty()) {
            file_batch.push_back(pkt);
            batch_bytes += hdr->caplen + 32;
            if (options.max_file_bytes > 0 && batch_bytes >= options.max_file_bytes) {
                flush_file();
            }
        }

        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            if (queue_.size() >= max_queue_packets_) {
                dropped_queue_.fetch_add(1);
            } else {
                queue_.push_back(std::move(pkt));
            }
        }
    }

    flush_file();

    if (api.stats) {
        PcapStat st{};
        if (api.stats(handle, &st) == 0) {
            dropped_kernel_.store(st.ps_drop + st.ps_ifdrop);
        }
    }

    api.close(handle);
    running_.store(false);
}

#ifdef _WIN32
void LiveCapture::raw_socket_worker_loop(uintptr_t raw_sock, LiveCaptureOptions options) {
    const SOCKET s = static_cast<SOCKET>(raw_sock);
    uint64_t next_id = 1;
    const auto started_at = std::chrono::steady_clock::now();
    std::vector<uint8_t> buf(std::max<uint32_t>(options.snap_length, 65535));
    std::vector<packet::Packet> file_batch;
    uint64_t batch_bytes = 0;
    uint32_t file_seq = 0;

    auto flush_file = [&]() {
        if (options.output_pcapng_path.empty() || file_batch.empty()) return;
        std::filesystem::path target = options.output_pcapng_path;
        if (options.max_file_bytes > 0) {
            char suffix[16];
            std::snprintf(suffix, sizeof(suffix), ".%03u", ++file_seq);
            target = target.parent_path() / (target.stem().string() + suffix + target.extension().string());
        }
        capture::write_pcapng_file(target, file_batch);
        file_batch.clear();
        batch_bytes = 0;
    };

    while (!stop_requested_.load()) {
        if (options.max_duration_seconds > 0) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - started_at).count();
            if (elapsed >= static_cast<long long>(options.max_duration_seconds)) break;
        }

        const int got = recv(s, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
        if (got <= 0) {
            continue;
        }
        if (paused_.load()) {
            continue;
        }

        const uint32_t cap_len = std::min<uint32_t>(static_cast<uint32_t>(got), options.snap_length);
        const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();

        packet::Packet pkt;
        pkt.id = next_id++;
        pkt.timestamp.seconds = now_ns / 1000000000ll;
        pkt.timestamp.nanoseconds = static_cast<uint32_t>(now_ns % 1000000000ll);
        pkt.interface_id = 0;
        pkt.link_type = packet::LinkType::raw_ip;
        pkt.captured_length = cap_len;
        pkt.original_length = static_cast<uint32_t>(got);
        pkt.truncated = cap_len < static_cast<uint32_t>(got);
        pkt.raw_bytes = std::make_shared<std::vector<uint8_t>>(buf.begin(), buf.begin() + cap_len);

        packet::dissect_packet(pkt);

        received_.fetch_add(1);
        bytes_captured_.fetch_add(cap_len);

        if (!options.output_pcapng_path.empty()) {
            file_batch.push_back(pkt);
            batch_bytes += cap_len + 32;
            if (options.max_file_bytes > 0 && batch_bytes >= options.max_file_bytes) {
                flush_file();
            }
        }

        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            if (queue_.size() >= max_queue_packets_) {
                dropped_queue_.fetch_add(1);
            } else {
                queue_.push_back(std::move(pkt));
            }
        }
    }

    flush_file();
    closesocket(s);
    running_.store(false);
}
#endif

}
