#include "test_harness.hpp"

#include "tls/tls_context.hpp"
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
