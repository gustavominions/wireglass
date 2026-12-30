#include "http/http_message.hpp"
#include "http/websocket.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 65535) {
        return 0;
    }
    const std::span<const uint8_t> raw(data, size);
    std::string err;

    wireglass::http::HttpRequest req;
    if (wireglass::http::parse_http_request(raw, req, err)) {
        (void)wireglass::http::serialize_http_request(req, true);
    }

    wireglass::http::HttpResponse resp;
    if (wireglass::http::parse_http_response(raw, resp, err)) {
        (void)wireglass::http::serialize_http_response(resp);
    }

    wireglass::http::WsFrame ws;
    size_t consumed = 0;
    (void)wireglass::http::parse_ws_frame(raw, ws, consumed);
    return 0;
}
