#include "test_harness.hpp"

#include "http/http2.hpp"
#include "tls/tls_context.hpp"
#include "tls/tls_decryptor.hpp"
#include "tools/tools.hpp"

#include <filesystem>

using namespace wireglass;

int main() {
    WG_EXPECT(!tls::LocalCa::trust_warning_text().empty());

    tls::TlsKeyLog keylog;
    const std::string sample_log =
        "# comment\n"
        "CLIENT_RANDOM 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff deadbeef\n";
    WG_EXPECT(keylog.parse(sample_log) == 1);
    WG_EXPECT(keylog.lookup("00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF").size() == 1);

    if (tls::LocalCa::openssl_available()) {
        tls::LocalCa ca;
        std::string err;
        WG_EXPECT(ca.generate("Wireglass Test CA", err));
        WG_EXPECT(ca.ready());
        WG_EXPECT(ca.ca_cert_pem().find("BEGIN CERTIFICATE") != std::string::npos);

        tls::HostCertificate leaf;
        WG_EXPECT(ca.issue_host_cert("app.local", leaf, err));
        WG_EXPECT(leaf.cert_pem.find("BEGIN CERTIFICATE") != std::string::npos);
        WG_EXPECT(leaf.key_pem.find("PRIVATE KEY") != std::string::npos);

        const auto tmp = std::filesystem::temp_directory_path();
        const auto cert_p = tmp / "wg_test_ca.pem";
        const auto key_p = tmp / "wg_test_ca.key";
        WG_EXPECT(ca.save_to_files(cert_p, key_p, err));

        tls::LocalCa reloaded;
        WG_EXPECT(reloaded.load_from_files(cert_p, key_p, err));
        WG_EXPECT(reloaded.ready());

        std::error_code ec;
        std::filesystem::remove(cert_p, ec);
        std::filesystem::remove(key_p, ec);

        std::vector<uint8_t> secret(32, 0x42);
        tls::Tls13TrafficKeys keys;
        WG_EXPECT(tls::derive_tls13_traffic_keys(tls::Tls13CipherSuite::aes_128_gcm_sha256, secret, keys, err));
        const std::string plain_msg = "GET /secret HTTP/1.1\r\nHost: tls.local\r\n\r\n";
        std::vector<uint8_t> record;
        WG_EXPECT(tls::encrypt_tls13_record(
            tls::Tls13CipherSuite::aes_128_gcm_sha256,
            keys,
            7,
            23,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(plain_msg.data()), plain_msg.size()),
            record,
            err));
        std::vector<uint8_t> decrypted;
        uint8_t inner_ct = 0;
        WG_EXPECT(tls::decrypt_tls13_record(
            tls::Tls13CipherSuite::aes_128_gcm_sha256,
            keys,
            7,
            record,
            decrypted,
            inner_ct,
            err));
        WG_EXPECT(inner_ct == 23);
        WG_EXPECT(std::string(decrypted.begin(), decrypted.end()) == plain_msg);

        // wrong sequence number must fail AEAD authentication
        WG_EXPECT(!tls::decrypt_tls13_record(
            tls::Tls13CipherSuite::aes_128_gcm_sha256,
            keys,
            8,
            record,
            decrypted,
            inner_ct,
            err));
    }

    {
        const std::vector<http::HttpHeader> hdrs = {
            {":method", "GET"},
            {":path", "/"},
            {":scheme", "https"},
            {"x-custom", "wireglass"}};
        const auto hpack = http::hpack_encode_headers(hdrs);
        std::vector<http::HttpHeader> decoded_hdrs;
        std::string herr;
        WG_EXPECT(http::hpack_decode_headers(hpack, decoded_hdrs, herr));
        WG_EXPECT(decoded_hdrs.size() == 4);
        WG_EXPECT(decoded_hdrs[0].name == ":method" && decoded_hdrs[0].value == "GET");
        WG_EXPECT(decoded_hdrs[3].name == "x-custom" && decoded_hdrs[3].value == "wireglass");

        http::H2Frame frame{1, 0x04, 1, hpack};
        const auto wire = http::encode_h2_frame(frame);
        http::H2Frame parsed;
        size_t consumed = 0;
        WG_EXPECT(http::parse_h2_frame(wire, parsed, consumed));
        WG_EXPECT(consumed == wire.size() && parsed.stream_id == 1 && parsed.payload == hpack);
    }

#ifdef WIREGLASS_HAS_ZLIB
    {
        const std::string text = "wireglass compression verification payload payload payload";
        std::vector<uint8_t> gz;
        std::vector<uint8_t> back;
        std::string err;
        WG_EXPECT(tools::gzip_compress(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size()),
            gz,
            err));
        WG_EXPECT(tools::gzip_decompress(gz, back, err));
        WG_EXPECT(std::string(back.begin(), back.end()) == text);

        std::vector<uint8_t> df;
        WG_EXPECT(tools::deflate_compress(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size()),
            df,
            err));
        WG_EXPECT(tools::deflate_decompress(df, back, err));
        WG_EXPECT(std::string(back.begin(), back.end()) == text);
    }
#endif

    const auto diff = tools::diff_lines("line1\nline2\nline3", "line1\ninserted\nline2\nline3");
    WG_EXPECT(diff.additions == 1 && diff.removals == 0);

    return wireglass::test::finish();
}
