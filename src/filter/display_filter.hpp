#pragma once

#include "packet/packet.hpp"

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

namespace wireglass::filter {

struct FilterError {
    size_t offset = 0;
    std::string message;
};

class DisplayFilter {
public:
    struct Node;

    DisplayFilter();
    ~DisplayFilter();
    DisplayFilter(DisplayFilter&&) noexcept;
    DisplayFilter& operator=(DisplayFilter&&) noexcept;

    bool empty() const noexcept;
    bool matches(const packet::Packet& packet, const packet::PacketAnnotation* annotation = nullptr) const noexcept;

    static bool compile(std::string_view expression, DisplayFilter& out_filter, FilterError& out_error);

private:
    std::unique_ptr<Node> root_;
};

}
