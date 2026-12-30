#include "test_harness.hpp"

#include "packet/dissector.hpp"
#include "packet/packet.hpp"

#include <cstring>
#include <vector>

using namespace wireglass::packet;

namespace {

uint16_t ipv4_checksum(const std::vector<uint8_t>& hdr, size_t off) {
    uint32_t sum = 0;
    for (size_t i = 0; i < 20; i += 2) {
        if (i == 10) continue;
        sum += static_cast<uint32_t>((hdr[off + i] << 8) | hdr[off + i + 1]);
    }
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

Packet make_packet(std::vector<uint8_t> bytes, LinkType lt = LinkType::ethernet) {
    Packet p;
    p.id = 1;
    p.link_type = lt;
    p.captured_length = static_cast<uint32_t>(bytes.size());
    p.original_length = p.captured_length;
    p.raw_bytes = std::make_shared<std::vector<uint8_t>>(std::move(bytes));
    dissect_packet(p);
    return p;
}

std::vector<uint8_t> build_eth_ipv4_tcp(const std::vector<uint8_t>& payload, bool bad_checksum = false) {
    std::vector<uint8_t> frame;
    frame.insert(frame.end(), {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff});
    frame.insert(frame.end(), {0x11, 0x22, 0x33, 0x44, 0x55, 0x66});
    frame.insert(frame.end(), {0x08, 0x00});

    const uint16_t total_len = static_cast<uint16_t>(20 + 20 + payload.size());
    const size_t ip_off = frame.size();
    frame.insert(frame.end(), {
        0x45, 0x00,
        static_cast<uint8_t>(total_len >> 8), static_cast<uint8_t>(total_len & 0xFFu),
        0x12, 0x34, 0x40, 0x00,
        64, 6, 0x00, 0x00,
        10, 0, 0, 1,
        10, 0, 0, 2});
    const uint16_t csum = bad_checksum ? 0x1234u : ipv4_checksum(frame, ip_off);
    frame[ip_off + 10] = static_cast<uint8_t>(csum >> 8);
    frame[ip_off + 11] = static_cast<uint8_t>(csum & 0xFFu);

    frame.insert(frame.end(), {
        0xC0, 0x01, 0x00, 0x50,
        0x00, 0x00, 0x00, 0x0A,
        0x00, 0x00, 0x00, 0x01,
        0x50, 0x18, 0x10, 0x00,
        0x00, 0x00, 0x00, 0x00});
    frame.insert(frame.end(), payload.begin(), payload.end());
    return frame;
}

void test_eth_ipv4_tcp_http() {
    const std::string http_str = "GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n";
    std::vector<uint8_t> payload(http_str.begin(), http_str.end());
    auto pkt = make_packet(build_eth_ipv4_tcp(payload));

    WG_EXPECT(pkt.has_protocol("eth"));
    WG_EXPECT(pkt.has_protocol("ipv4"));
    WG_EXPECT(pkt.has_protocol("tcp"));
    WG_EXPECT(pkt.has_protocol("http"));
    WG_EXPECT(pkt.source_endpoint == "10.0.0.1");
    WG_EXPECT(pkt.destination_endpoint == "10.0.0.2");
    WG_EXPECT(pkt.top_protocol == "HTTP");

    const auto* csum_ok = pkt.find_field("ipv4.checksum_valid");
    WG_EXPECT(csum_ok != nullptr && std::get<bool>(csum_ok->value) == true);

    const auto* method = pkt.find_field("http.request.method");
    WG_EXPECT(method != nullptr && std::get<std::string>(method->value) == "GET");

    const auto* host = pkt.find_field("http.host");
    WG_EXPECT(host != nullptr && std::get<std::string>(host->value) == "example.test");
}

void test_bad_checksum_and_truncated() {
    auto bad_pkt = make_packet(build_eth_ipv4_tcp({}, true));
    const auto* csum_ok = bad_pkt.find_field("ipv4.checksum_valid");
    WG_EXPECT(csum_ok != nullptr && std::get<bool>(csum_ok->value) == false);

    auto trunc_eth = make_packet({0x01, 0x02, 0x03});
    WG_EXPECT(trunc_eth.layers.size() == 1);
    WG_EXPECT(trunc_eth.layers[0].status == DecodeStatus::truncated);

    auto trunc_ip = make_packet({
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00, 0x45, 0x00, 0x00});
    WG_EXPECT(trunc_ip.has_protocol("ipv4"));
    WG_EXPECT(trunc_ip.find_layer("ipv4")->status == DecodeStatus::truncated);
}

void test_vlan_and_arp() {
    std::vector<uint8_t> frame = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x81, 0x00, 0x00, 0x2A,
        0x08, 0x06,
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        192, 168, 1, 5,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        192, 168, 1, 1};
    auto pkt = make_packet(frame);
    WG_EXPECT(pkt.has_protocol("vlan"));
    WG_EXPECT(pkt.has_protocol("arp"));
    const auto* vid = pkt.find_field("vlan.id");
    WG_EXPECT(vid != nullptr && std::get<uint64_t>(vid->value) == 42);
    WG_EXPECT(pkt.top_protocol == "ARP");
}

void test_dns_valid_and_pointer_loop() {
    std::vector<uint8_t> dns = {
        0x12, 0x34, 0x01, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0x03, 'c', 'o', 'm', 0x00,
        0x00, 0x01, 0x00, 0x01};
    std::vector<uint8_t> frame = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00};
    const uint16_t udp_len = static_cast<uint16_t>(8 + dns.size());
    const uint16_t ip_len = static_cast<uint16_t>(20 + udp_len);
    const size_t ip_off = frame.size();
    frame.insert(frame.end(), {
        0x45, 0x00, static_cast<uint8_t>(ip_len >> 8), static_cast<uint8_t>(ip_len & 0xFFu),
        0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 8, 8, 8, 8});
    const uint16_t csum = ipv4_checksum(frame, ip_off);
    frame[ip_off + 10] = static_cast<uint8_t>(csum >> 8);
    frame[ip_off + 11] = static_cast<uint8_t>(csum & 0xFFu);
    frame.insert(frame.end(), {
        0xD0, 0x01, 0x00, 0x35,
        static_cast<uint8_t>(udp_len >> 8), static_cast<uint8_t>(udp_len & 0xFFu), 0, 0});
    frame.insert(frame.end(), dns.begin(), dns.end());

    auto pkt = make_packet(frame);
    WG_EXPECT(pkt.has_protocol("dns"));
    const auto* qname = pkt.find_field("dns.qry.name");
    WG_EXPECT(qname != nullptr && std::get<std::string>(qname->value) == "example.com");

    // self-referential dns compression pointer must fail cleanly without infinite loop
    std::vector<uint8_t> bad_frame = frame;
    bad_frame[14 + 20 + 8 + 12] = 0xC0;
    bad_frame[14 + 20 + 8 + 13] = 0x0C;
    auto bad_pkt = make_packet(bad_frame);
    WG_EXPECT(bad_pkt.has_protocol("dns"));
    WG_EXPECT(bad_pkt.find_layer("dns")->status == DecodeStatus::malformed);
}

void test_tls_client_hello_sni() {
    const std::string sni = "secure.local";
    std::vector<uint8_t> sni_ext;
    const uint16_t list_len = static_cast<uint16_t>(3 + sni.size());
    const uint16_t ext_len = static_cast<uint16_t>(2 + list_len);
    sni_ext.insert(sni_ext.end(), {
        0x00, 0x00,
        static_cast<uint8_t>(ext_len >> 8), static_cast<uint8_t>(ext_len & 0xFFu),
        static_cast<uint8_t>(list_len >> 8), static_cast<uint8_t>(list_len & 0xFFu),
        0x00,
        static_cast<uint8_t>(sni.size() >> 8), static_cast<uint8_t>(sni.size() & 0xFFu)});
    sni_ext.insert(sni_ext.end(), sni.begin(), sni.end());

    std::vector<uint8_t> ch;
    ch.insert(ch.end(), {0x03, 0x03});
    ch.insert(ch.end(), 32, 0xAA);
    ch.push_back(0);
    ch.insert(ch.end(), {0x00, 0x02, 0x13, 0x01});
    ch.insert(ch.end(), {0x01, 0x00});
    ch.push_back(static_cast<uint8_t>(sni_ext.size() >> 8));
    ch.push_back(static_cast<uint8_t>(sni_ext.size() & 0xFFu));
    ch.insert(ch.end(), sni_ext.begin(), sni_ext.end());

    std::vector<uint8_t> tls;
    const uint16_t rec_len = static_cast<uint16_t>(4 + ch.size());
    tls.insert(tls.end(), {
        22, 0x03, 0x01,
        static_cast<uint8_t>(rec_len >> 8), static_cast<uint8_t>(rec_len & 0xFFu),
        1, 0x00, static_cast<uint8_t>(ch.size() >> 8), static_cast<uint8_t>(ch.size() & 0xFFu)});
    tls.insert(tls.end(), ch.begin(), ch.end());

    auto pkt = make_packet(build_eth_ipv4_tcp(tls));
    WG_EXPECT(pkt.has_protocol("tls"));
    const auto* sni_field = pkt.find_field("tls.handshake.extensions_server_name");
    WG_EXPECT(sni_field != nullptr && std::get<std::string>(sni_field->value) == "secure.local");
}

void test_extended_dissectors() {
    const std::string h2_preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    std::vector<uint8_t> h2(h2_preface.begin(), h2_preface.end());
    h2.insert(h2.end(), {0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00});
    auto h2_pkt = make_packet(build_eth_ipv4_tcp(h2));
    WG_EXPECT(h2_pkt.has_protocol("http2"));

    const std::string ssh_banner = "SSH-2.0-OpenSSH_9.6\r\n";
    auto ssh_pkt = make_packet(build_eth_ipv4_tcp(std::vector<uint8_t>(ssh_banner.begin(), ssh_banner.end())));
    WG_EXPECT(ssh_pkt.has_protocol("ssh"));
    WG_EXPECT(ssh_pkt.find_field("ssh.protocol") != nullptr);

    std::vector<uint8_t> smb(64, 0);
    smb[0] = 0xFE; smb[1] = 'S'; smb[2] = 'M'; smb[3] = 'B';
    smb[12] = 0x00; smb[13] = 0x00;
    auto smb_pkt = make_packet(build_eth_ipv4_tcp(smb));
    WG_EXPECT(smb_pkt.has_protocol("smb2"));

    std::vector<uint8_t> lldp = {
        0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x88, 0xcc,
        0x0a, 0x04, 's', 'w', '0', '1',
        0x00, 0x00};
    auto lldp_pkt = make_packet(lldp);
    WG_EXPECT(lldp_pkt.has_protocol("lldp"));
    const auto* sys_name = lldp_pkt.find_field("lldp.system_name");
    WG_EXPECT(sys_name != nullptr && std::get<std::string>(sys_name->value) == "sw01");
}

}

int main() {
    test_eth_ipv4_tcp_http();
    test_bad_checksum_and_truncated();
    test_vlan_and_arp();
    test_dns_valid_and_pointer_loop();
    test_tls_client_hello_sni();
    test_extended_dissectors();
    return wireglass::test::finish();
}
