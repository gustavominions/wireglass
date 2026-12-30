#include "test_harness.hpp"

#include "http/http_message.hpp"
#include "proxy/scope.hpp"
#include "storage/project_file.hpp"
#include "tools/tools.hpp"

#include <filesystem>
#include <fstream>

using namespace wireglass;

int main() {
    const std::string raw_req =
        "POST http://app.local:8080/api/items?a=1 HTTP/1.1\r\n"
        "Host: app.local:8080\r\n"
        "X-Custom: one\r\n"
        "X-Custom: two\r\n"
        "Authorization: Bearer secret-token\r\n"
        "Content-Length: 4\r\n\r\n"
        "\x01\x02\x03\x04";

    http::HttpRequest req;
    std::string err;
    WG_EXPECT(http::parse_http_request(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw_req.data()), raw_req.size()),
        req,
        err));
    WG_EXPECT(req.method == "POST");
    WG_EXPECT(req.host == "app.local");
    WG_EXPECT(req.port == 8080);
    WG_EXPECT(req.path == "/api/items");
    WG_EXPECT(req.query == "a=1");
    WG_EXPECT(req.all_headers("X-Custom").size() == 2);
    WG_EXPECT(req.body.size() == 4 && req.body[0] == 1 && req.body[3] == 4);

    http::HttpExchange ex;
    ex.id = 1;
    ex.request = req;
    ex.tls = true;
    ex.has_response = true;
    ex.response.status_code = 200;
    ex.response.headers.push_back({"Content-Type", "text/html"});
    ex.response.headers.push_back({"Server", "nginx/1.24.0"});
    ex.response.headers.push_back({"Set-Cookie", "sid=abc123; Path=/"});

    const auto redacted = http::redact_sensitive(ex);
    WG_EXPECT(redacted.request.first_header("Authorization").value() == "[redacted]");
    WG_EXPECT(redacted.response.first_header("Set-Cookie").value() == "[redacted]");

    proxy::Scope scope;
    WG_EXPECT(!scope.is_in_scope("app.local", "/api"));
    scope.add_rule({true, "*.local", "/api"});
    scope.add_rule({false, "admin.local", "/"});
    WG_EXPECT(scope.is_in_scope("app.local", "/api/items"));
    WG_EXPECT(!scope.is_in_scope("app.local", "/public"));
    WG_EXPECT(!scope.is_in_scope("admin.local", "/api/items"));

    WG_EXPECT(tools::url_encode("a b+c") == "a%20b%2Bc");
    std::string decoded;
    WG_EXPECT(tools::url_decode("a%20b+c", decoded, err) && decoded == "a b c");
    WG_EXPECT(!tools::url_decode("bad%ZZ", decoded, err));

    const std::string b64 = tools::base64_encode(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>("wireglass"), 9));
    std::vector<uint8_t> b64_bytes;
    WG_EXPECT(tools::base64_decode(b64, b64_bytes, err));
    WG_EXPECT(std::string(b64_bytes.begin(), b64_bytes.end()) == "wireglass");

    const auto jwt = tools::inspect_jwt("eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0In0.sig");
    WG_EXPECT(jwt.valid_structure);
    WG_EXPECT(!jwt.signature_verified);
    WG_EXPECT(jwt.payload_json.find("test") != std::string::npos);

    const auto diff = tools::diff_lines("a\nb\nc", "a\nB\nc\nd");
    WG_EXPECT(diff.removals == 1 && diff.additions == 2);

    const auto findings = tools::scan_passive(ex);
    WG_EXPECT(findings.size() >= 4);

    const auto sitemap = tools::build_sitemap({ex}, scope);
    WG_EXPECT(sitemap.size() == 1 && sitemap[0].in_scope);

    const auto proj_path = std::filesystem::temp_directory_path() / "wireglass_test.wgp";
    storage::ProjectData proj;
    proj.session_name = "demo";
    proj.saved_filters.push_back("tcp and http");
    proj.annotations[1] = {true, "first packet"};
    WG_EXPECT(storage::save_project(proj_path, proj).ok);

    storage::ProjectData loaded;
    WG_EXPECT(storage::load_project(proj_path, loaded).ok);
    WG_EXPECT(loaded.session_name == "demo");
    WG_EXPECT(loaded.annotations[1].marked);

    {
        std::fstream tamper(proj_path, std::ios::binary | std::ios::in | std::ios::out);
        tamper.seekp(20);
        const char garbage[64] = "CORRUPTED_BYTES_FOR_INTEGRITY_TEST_0123456789ABCDEF";
        tamper.write(garbage, sizeof(garbage));
    }
    WG_EXPECT(!storage::load_project(proj_path, loaded).ok);

    std::error_code ec;
    std::filesystem::remove(proj_path, ec);
    return wireglass::test::finish();
}
