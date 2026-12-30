#include "test_harness.hpp"

#include "extension/extension_api.hpp"
#include "storage/profiles.hpp"

#include <filesystem>

using namespace wireglass;

int main() {
    auto profiles = storage::default_user_profiles();
    profiles.capture_profiles.push_back({"loopback", "lo", 65535, false, "tcp", 1048576, 60});

    const auto pfile = std::filesystem::temp_directory_path() / "wireglass_profiles.cfg";
    std::string err;
    WG_EXPECT(storage::save_user_profiles(pfile, profiles, err));

    storage::UserProfiles reloaded;
    WG_EXPECT(storage::load_user_profiles(pfile, reloaded, err));
    WG_EXPECT(reloaded.capture_profiles.size() == 1);
    WG_EXPECT(reloaded.capture_profiles[0].bpf_filter == "tcp");
    WG_EXPECT(reloaded.coloring_rules.size() == profiles.coloring_rules.size());
    std::error_code ec;
    std::filesystem::remove(pfile, ec);

    extension::ExtensionHost host;
    extension::RegisteredExtension bad_abi;
    bad_abi.metadata = {999, "bad", "Bad ABI", "0.1"};
    WG_EXPECT(!host.register_extension(bad_abi, err));

    extension::RegisteredExtension rev;
    rev.metadata = {extension::kExtensionAbiVersion, "ext.rev", "Reverse Bytes", "1.0"};
    rev.decoder_name = "reverse";
    rev.decoder = [](std::span<const uint8_t> in, std::vector<uint8_t>& out, std::string&) {
        out.assign(in.rbegin(), in.rend());
        return true;
    };
    WG_EXPECT(host.register_extension(rev, err));

    std::vector<uint8_t> out;
    const uint8_t sample[3] = {'a', 'b', 'c'};
    // must not execute while disabled
    WG_EXPECT(!host.run_decoder("reverse", sample, out, err));
    WG_EXPECT(host.set_enabled("ext.rev", true));
    WG_EXPECT(host.run_decoder("reverse", sample, out, err));
    WG_EXPECT(out.size() == 3 && out[0] == 'c' && out[2] == 'a');

    return wireglass::test::finish();
}
