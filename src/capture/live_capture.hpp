#pragma once

#include "packet/packet.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace wireglass::capture {

struct NetworkInterface {
    std::string name;
    std::string description;
    std::vector<std::string> addresses;
    bool is_loopback = false;
    bool is_up = false;
    bool capture_supported = false;
};

struct LiveCaptureOptions {
    std::string interface_name;
    uint32_t snap_length = 65535;
    bool promiscuous = false;
    std::string bpf_filter;
    size_t max_queue_packets = 4096;
    std::filesystem::path output_pcapng_path;
    uint64_t max_file_bytes = 0;
    uint32_t max_duration_seconds = 0;
};

struct LiveCaptureStats {
    uint64_t received = 0;
    uint64_t dropped_queue = 0;
    uint64_t dropped_kernel = 0;
    uint64_t bytes_captured = 0;
};

class LiveCapture {
public:
    LiveCapture() = default;
    ~LiveCapture();

    LiveCapture(const LiveCapture&) = delete;
    LiveCapture& operator=(const LiveCapture&) = delete;

    static bool backend_available(std::string& out_detail);
    static std::vector<NetworkInterface> enumerate_interfaces(std::string& out_error);
    static bool validate_bpf_filter(const std::string& filter, std::string& out_error);

    bool start(const LiveCaptureOptions& options, std::string& out_error);
    void pause() noexcept;
    void resume() noexcept;
    bool paused() const noexcept;
    void stop();
    bool running() const noexcept;

    std::vector<packet::Packet> drain_packets(size_t max_count = 256);
    LiveCaptureStats stats() const noexcept;
    std::string last_error() const;

private:
    void worker_loop(void* handle, uint32_t link_type, LiveCaptureOptions options);
#ifdef _WIN32
    void raw_socket_worker_loop(uintptr_t raw_sock, LiveCaptureOptions options);
#endif

    std::atomic<bool> running_{false};
    std::atomic<bool> paused_{false};
    std::atomic<bool> stop_requested_{false};
    std::thread worker_;
    mutable std::mutex queue_mutex_;
    std::deque<packet::Packet> queue_;
    size_t max_queue_packets_ = 4096;

    std::atomic<uint64_t> received_{0};
    std::atomic<uint64_t> dropped_queue_{0};
    std::atomic<uint64_t> dropped_kernel_{0};
    std::atomic<uint64_t> bytes_captured_{0};

    mutable std::mutex error_mutex_;
    std::string last_error_;
};

}
