#include "filter/display_filter.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 4096) {
        return 0;
    }
    wireglass::filter::DisplayFilter flt;
    wireglass::filter::FilterError err;
    const std::string_view expr(reinterpret_cast<const char*>(data), size);
    if (wireglass::filter::DisplayFilter::compile(expr, flt, err)) {
        wireglass::packet::Packet empty_pkt;
        (void)flt.matches(empty_pkt);
    }
    return 0;
}
