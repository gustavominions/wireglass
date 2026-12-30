#include "tls/tls_context.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <sstream>

#ifdef WIREGLASS_HAS_OPENSSL
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

namespace wireglass::tls {

namespace {

std::string to_lower_hex(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

#ifdef WIREGLASS_HAS_OPENSSL
std::string bio_to_string(BIO* bio) {
    char* ptr = nullptr;
    const long len = BIO_get_mem_data(bio, &ptr);
    if (len <= 0 || !ptr) {
        return {};
    }
    return std::string(ptr, static_cast<size_t>(len));
}

bool add_x509_ext(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    if (!ext) {
        return false;
    }
    const int ok = X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
    return ok == 1;
}

bool looks_like_ip(std::string_view host) noexcept {
    if (host.find(':') != std::string_view::npos) {
        return true;
    }
    for (char c : host) {
        if (!std::isdigit(static_cast<unsigned char>(c)) && c != '.') {
            return false;
        }
    }
    return !host.empty();
}
#endif

}

struct LocalCa::Impl {
#ifdef WIREGLASS_HAS_OPENSSL
    X509* ca_cert = nullptr;
    EVP_PKEY* ca_key = nullptr;
    uint64_t next_serial = 2;
    std::mutex mutex;
    std::map<std::string, HostCertificate> cache;

    ~Impl() {
        if (ca_cert) X509_free(ca_cert);
        if (ca_key) EVP_PKEY_free(ca_key);
    }
#endif
};

LocalCa::LocalCa() : impl_(std::make_unique<Impl>()) {}
LocalCa::~LocalCa() = default;

bool LocalCa::openssl_available() noexcept {
#ifdef WIREGLASS_HAS_OPENSSL
    return true;
#else
    return false;
#endif
}

std::string LocalCa::trust_warning_text() {
    return "Trusting a local CA allows Wireglass to terminate HTTPS traffic for clients configured "
           "to use this proxy. Keep the private key restricted, install only on test devices you "
           "control, and remove the CA when testing ends.";
}

bool LocalCa::generate(const std::string& common_name, std::string& out_error) {
    out_error.clear();
#ifndef WIREGLASS_HAS_OPENSSL
    (void)common_name;
    out_error = "wireglass was built without OpenSSL support";
    return false;
#else
    std::lock_guard<std::mutex> lock(impl_->mutex);
    EVP_PKEY* key = EVP_RSA_gen(2048);
    if (!key) {
        out_error = "failed to generate RSA key for local CA";
        return false;
    }

    X509* cert = X509_new();
    if (!cert) {
        EVP_PKEY_free(key);
        out_error = "failed to allocate X509 certificate";
        return false;
    }

    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_get_notBefore(cert), -3600);
    X509_gmtime_adj(X509_get_notAfter(cert), 31536000L * 2);
    X509_set_pubkey(cert, key);

    X509_NAME* name = X509_get_subject_name(cert);
    const std::string cn = common_name.empty() ? "Wireglass Local Proxy CA" : common_name;
    X509_NAME_add_entry_by_txt(
        name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
    X509_set_issuer_name(cert, name);

    add_x509_ext(cert, cert, NID_basic_constraints, "critical,CA:TRUE,pathlen:0");
    add_x509_ext(cert, cert, NID_key_usage, "critical,keyCertSign,cRLSign");

    if (X509_sign(cert, key, EVP_sha256()) == 0) {
        X509_free(cert);
        EVP_PKEY_free(key);
        out_error = "failed to sign local CA certificate";
        return false;
    }

    if (impl_->ca_cert) X509_free(impl_->ca_cert);
    if (impl_->ca_key) EVP_PKEY_free(impl_->ca_key);
    impl_->ca_cert = cert;
    impl_->ca_key = key;
    impl_->cache.clear();
    return true;
#endif
}

bool LocalCa::load_from_files(
    const std::filesystem::path& cert_path,
    const std::filesystem::path& key_path,
    std::string& out_error) {
    out_error.clear();
#ifndef WIREGLASS_HAS_OPENSSL
    (void)cert_path;
    (void)key_path;
    out_error = "wireglass was built without OpenSSL support";
    return false;
#else
    std::lock_guard<std::mutex> lock(impl_->mutex);
    std::ifstream cf(cert_path, std::ios::binary);
    if (!cf) {
        out_error = "unable to open CA certificate file";
        return false;
    }
    std::ostringstream cs;
    cs << cf.rdbuf();
    const std::string cert_pem = cs.str();
    BIO* cbio = BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
    X509* cert = cbio ? PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr) : nullptr;
    if (cbio) BIO_free(cbio);
    if (!cert) {
        out_error = "invalid PEM CA certificate";
        return false;
    }

    std::ifstream kf(key_path, std::ios::binary);
    if (!kf) {
        X509_free(cert);
        out_error = "unable to open CA private key file";
        return false;
    }
    std::ostringstream ks;
    ks << kf.rdbuf();
    const std::string key_pem = ks.str();
    BIO* kbio = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    EVP_PKEY* key = kbio ? PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr) : nullptr;
    if (kbio) BIO_free(kbio);
    if (!key) {
        X509_free(cert);
        out_error = "invalid PEM CA private key";
        return false;
    }

    if (impl_->ca_cert) X509_free(impl_->ca_cert);
    if (impl_->ca_key) EVP_PKEY_free(impl_->ca_key);
    impl_->ca_cert = cert;
    impl_->ca_key = key;
    impl_->cache.clear();
    return true;
#endif
}

bool LocalCa::save_to_files(
    const std::filesystem::path& cert_path,
    const std::filesystem::path& key_path,
    std::string& out_error) const {
    out_error.clear();
#ifndef WIREGLASS_HAS_OPENSSL
    (void)cert_path;
    (void)key_path;
    out_error = "wireglass was built without OpenSSL support";
    return false;
#else
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->ca_cert || !impl_->ca_key) {
        out_error = "local CA is not initialized";
        return false;
    }

    BIO* cbio = BIO_new(BIO_s_mem());
    if (!cbio || PEM_write_bio_X509(cbio, impl_->ca_cert) != 1) {
        if (cbio) BIO_free(cbio);
        out_error = "failed serializing CA certificate PEM";
        return false;
    }
    const std::string cert_pem = bio_to_string(cbio);
    BIO_free(cbio);

    BIO* kbio = BIO_new(BIO_s_mem());
    if (!kbio || PEM_write_bio_PrivateKey(kbio, impl_->ca_key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        if (kbio) BIO_free(kbio);
        out_error = "failed serializing CA private key PEM";
        return false;
    }
    const std::string key_pem = bio_to_string(kbio);
    BIO_free(kbio);

    {
        std::ofstream cf(cert_path, std::ios::binary | std::ios::trunc);
        if (!cf || !(cf << cert_pem)) {
            out_error = "unable to write CA certificate file";
            return false;
        }
    }
    {
        std::ofstream kf(key_path, std::ios::binary | std::ios::trunc);
        if (!kf || !(kf << key_pem)) {
            out_error = "unable to write CA private key file";
            return false;
        }
    }

    std::error_code ec;
    std::filesystem::permissions(
        key_path,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace,
        ec);
    return true;
#endif
}

bool LocalCa::ready() const noexcept {
#ifdef WIREGLASS_HAS_OPENSSL
    return impl_ && impl_->ca_cert != nullptr && impl_->ca_key != nullptr;
#else
    return false;
#endif
}

std::string LocalCa::ca_cert_pem() const {
#ifndef WIREGLASS_HAS_OPENSSL
    return {};
#else
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->ca_cert) return {};
    BIO* bio = BIO_new(BIO_s_mem());
    if (!bio) return {};
    PEM_write_bio_X509(bio, impl_->ca_cert);
    std::string pem = bio_to_string(bio);
    BIO_free(bio);
    return pem;
#endif
}

bool LocalCa::issue_host_cert(const std::string& hostname, HostCertificate& out_cert, std::string& out_error) {
    out_error.clear();
#ifndef WIREGLASS_HAS_OPENSSL
    (void)hostname;
    (void)out_cert;
    out_error = "wireglass was built without OpenSSL support";
    return false;
#else
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (!impl_->ca_cert || !impl_->ca_key) {
        out_error = "local CA is not initialized";
        return false;
    }
    if (hostname.empty()) {
        out_error = "hostname is empty";
        return false;
    }

    if (const auto it = impl_->cache.find(hostname); it != impl_->cache.end()) {
        out_cert = it->second;
        return true;
    }

    EVP_PKEY* key = EVP_RSA_gen(2048);
    if (!key) {
        out_error = "failed to generate leaf RSA key";
        return false;
    }
    X509* cert = X509_new();
    if (!cert) {
        EVP_PKEY_free(key);
        out_error = "failed to allocate leaf X509 certificate";
        return false;
    }

    X509_set_version(cert, 2);
    ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert), impl_->next_serial++);
    X509_gmtime_adj(X509_get_notBefore(cert), -3600);
    X509_gmtime_adj(X509_get_notAfter(cert), 86400L * 365);
    X509_set_pubkey(cert, key);

    X509_NAME* subj = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(
        subj, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(hostname.c_str()), -1, -1, 0);
    X509_set_issuer_name(cert, X509_get_subject_name(impl_->ca_cert));

    const std::string san = (looks_like_ip(hostname) ? "IP:" : "DNS:") + hostname;
    add_x509_ext(cert, impl_->ca_cert, NID_basic_constraints, "CA:FALSE");
    add_x509_ext(cert, impl_->ca_cert, NID_subject_alt_name, san.c_str());

    if (X509_sign(cert, impl_->ca_key, EVP_sha256()) == 0) {
        X509_free(cert);
        EVP_PKEY_free(key);
        out_error = "failed to sign leaf certificate for " + hostname;
        return false;
    }

    BIO* cbio = BIO_new(BIO_s_mem());
    BIO* kbio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(cbio, cert);
    PEM_write_bio_PrivateKey(kbio, key, nullptr, nullptr, 0, nullptr, nullptr);

    HostCertificate issued;
    issued.hostname = hostname;
    issued.cert_pem = bio_to_string(cbio);
    issued.key_pem = bio_to_string(kbio);

    BIO_free(cbio);
    BIO_free(kbio);
    X509_free(cert);
    EVP_PKEY_free(key);

    impl_->cache[hostname] = issued;
    out_cert = std::move(issued);
    return true;
#endif
}

bool TlsKeyLog::load_from_file(const std::filesystem::path& path, std::string& out_error) {
    out_error.clear();
    std::ifstream in(path);
    if (!in) {
        out_error = "unable to open tls key log file: " + path.string();
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    parse(ss.str());
    return true;
}

size_t TlsKeyLog::parse(std::string_view content) {
    size_t added = 0;
    size_t pos = 0;
    while (pos < content.size()) {
        size_t nl = content.find('\n', pos);
        if (nl == std::string_view::npos) nl = content.size();
        std::string_view line = content.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = nl + 1;

        if (line.empty() || line.front() == '#') {
            continue;
        }
        const size_t sp1 = line.find(' ');
        if (sp1 == std::string_view::npos) continue;
        const size_t sp2 = line.find(' ', sp1 + 1);
        if (sp2 == std::string_view::npos) continue;

        KeyLogEntry entry;
        entry.label = std::string(line.substr(0, sp1));
        entry.client_random_hex = to_lower_hex(line.substr(sp1 + 1, sp2 - sp1 - 1));
        entry.secret_hex = to_lower_hex(line.substr(sp2 + 1));
        if (entry.client_random_hex.size() == 64 && !entry.secret_hex.empty()) {
            entries_.push_back(std::move(entry));
            ++added;
        }
    }
    return added;
}

size_t TlsKeyLog::entry_count() const noexcept {
    return entries_.size();
}

std::vector<KeyLogEntry> TlsKeyLog::lookup(std::string_view client_random_hex) const {
    const std::string target = to_lower_hex(client_random_hex);
    std::vector<KeyLogEntry> matches;
    for (const auto& e : entries_) {
        if (e.client_random_hex == target) {
            matches.push_back(e);
        }
    }
    return matches;
}

KeyLogCaptureReport TlsKeyLog::inspect_capture(const std::vector<packet::Packet>& packets) const {
    KeyLogCaptureReport report;
    for (const auto& pkt : packets) {
        const auto* tls_layer = pkt.find_layer("tls");
        if (!tls_layer) continue;
        const auto* hs_type = pkt.find_field("tls.handshake.type");
        if (!hs_type || !std::holds_alternative<uint64_t>(hs_type->value) ||
            std::get<uint64_t>(hs_type->value) != 1) {
            continue;
        }
        ++report.tls_handshakes_seen;
        const auto raw = pkt.bytes();
        // client random sits at record_offset + 5 (record hdr) + 4 (hs hdr) + 2 (version) = +11
        const size_t rand_off = tls_layer->range.offset + 11;
        if (rand_off + 32 <= raw.size()) {
            std::string hex;
            hex.reserve(64);
            static constexpr char kHex[] = "0123456789abcdef";
            for (size_t i = 0; i < 32; ++i) {
                hex.push_back(kHex[raw[rand_off + i] >> 4]);
                hex.push_back(kHex[raw[rand_off + i] & 0x0Fu]);
            }
            if (!lookup(hex).empty()) {
                ++report.sessions_with_keys;
            } else {
                ++report.sessions_without_keys;
            }
        } else {
            ++report.sessions_without_keys;
        }
    }
    return report;
}

}
