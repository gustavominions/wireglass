#include "tls/tls_decryptor.hpp"

#include <array>
#include <cstring>

#ifdef WIREGLASS_HAS_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#endif

namespace wireglass::tls {

namespace {

#ifdef WIREGLASS_HAS_OPENSSL
const EVP_MD* md_for_suite(Tls13CipherSuite suite) noexcept {
    return suite == Tls13CipherSuite::aes_256_gcm_sha384 ? EVP_sha384() : EVP_sha256();
}

const EVP_CIPHER* cipher_for_suite(Tls13CipherSuite suite) noexcept {
    switch (suite) {
    case Tls13CipherSuite::aes_128_gcm_sha256: return EVP_aes_128_gcm();
    case Tls13CipherSuite::aes_256_gcm_sha384: return EVP_aes_256_gcm();
    case Tls13CipherSuite::chacha20_poly1305_sha256: return EVP_chacha20_poly1305();
    }
    return nullptr;
}

size_t key_length_for_suite(Tls13CipherSuite suite) noexcept {
    return suite == Tls13CipherSuite::aes_128_gcm_sha256 ? 16 : 32;
}

bool hkdf_expand_label(
    const EVP_MD* md,
    std::span<const uint8_t> secret,
    std::string_view label,
    size_t out_len,
    std::vector<uint8_t>& out) {
    const std::string full_label = "tls13 " + std::string(label);
    std::vector<uint8_t> info;
    info.push_back(static_cast<uint8_t>((out_len >> 8) & 0xFFu));
    info.push_back(static_cast<uint8_t>(out_len & 0xFFu));
    info.push_back(static_cast<uint8_t>(full_label.size()));
    info.insert(info.end(), full_label.begin(), full_label.end());
    info.push_back(0);
    info.push_back(1);

    unsigned int mac_len = 0;
    uint8_t mac[EVP_MAX_MD_SIZE];
    if (!HMAC(md, secret.data(), static_cast<int>(secret.size()), info.data(), info.size(), mac, &mac_len)) {
        return false;
    }
    if (mac_len < out_len) {
        return false;
    }
    out.assign(mac, mac + out_len);
    return true;
}

std::array<uint8_t, 12> build_nonce(std::span<const uint8_t> iv, uint64_t seq) noexcept {
    std::array<uint8_t, 12> nonce{};
    for (size_t i = 0; i < 12 && i < iv.size(); ++i) {
        nonce[i] = iv[i];
    }
    for (size_t i = 0; i < 8; ++i) {
        nonce[11 - i] ^= static_cast<uint8_t>((seq >> (i * 8)) & 0xFFu);
    }
    return nonce;
}
#endif

}

bool derive_tls13_traffic_keys(
    Tls13CipherSuite suite,
    std::span<const uint8_t> traffic_secret,
    Tls13TrafficKeys& out_keys,
    std::string& out_error) {
    out_error.clear();
#ifndef WIREGLASS_HAS_OPENSSL
    (void)suite;
    (void)traffic_secret;
    (void)out_keys;
    out_error = "tls 1.3 decryption requires OpenSSL";
    return false;
#else
    const EVP_MD* md = md_for_suite(suite);
    if (!hkdf_expand_label(md, traffic_secret, "key", key_length_for_suite(suite), out_keys.key) ||
        !hkdf_expand_label(md, traffic_secret, "iv", 12, out_keys.iv)) {
        out_error = "hkdf key/iv derivation failed";
        return false;
    }
    return true;
#endif
}

bool encrypt_tls13_record(
    Tls13CipherSuite suite,
    const Tls13TrafficKeys& keys,
    uint64_t seq_num,
    uint8_t inner_content_type,
    std::span<const uint8_t> plaintext,
    std::vector<uint8_t>& out_record,
    std::string& out_error) {
    out_record.clear();
    out_error.clear();
#ifndef WIREGLASS_HAS_OPENSSL
    (void)suite; (void)keys; (void)seq_num; (void)inner_content_type; (void)plaintext;
    out_error = "tls 1.3 encryption requires OpenSSL";
    return false;
#else
    const EVP_CIPHER* cipher = cipher_for_suite(suite);
    if (!cipher || keys.key.size() != key_length_for_suite(suite) || keys.iv.size() != 12) {
        out_error = "invalid tls 1.3 key material";
        return false;
    }

    std::vector<uint8_t> inner(plaintext.begin(), plaintext.end());
    inner.push_back(inner_content_type);

    const uint16_t ct_len = static_cast<uint16_t>(inner.size() + 16);
    const uint8_t aad[5] = {23, 0x03, 0x03, static_cast<uint8_t>(ct_len >> 8), static_cast<uint8_t>(ct_len & 0xFFu)};
    const auto nonce = build_nonce(keys.iv, seq_num);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        out_error = "failed to allocate cipher context";
        return false;
    }

    std::vector<uint8_t> ct(inner.size());
    uint8_t tag[16];
    int len = 0;
    int total = 0;
    bool ok =
        EVP_EncryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, keys.key.data(), nonce.data()) == 1 &&
        EVP_EncryptUpdate(ctx, nullptr, &len, aad, 5) == 1 &&
        EVP_EncryptUpdate(ctx, ct.data(), &len, inner.data(), static_cast<int>(inner.size())) == 1;
    total = len;
    ok = ok && EVP_EncryptFinal_ex(ctx, ct.data() + total, &len) == 1 &&
         EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(ctx);

    if (!ok) {
        out_error = "tls 1.3 aead encryption failed";
        return false;
    }

    out_record.insert(out_record.end(), aad, aad + 5);
    out_record.insert(out_record.end(), ct.begin(), ct.end());
    out_record.insert(out_record.end(), tag, tag + 16);
    return true;
#endif
}

bool decrypt_tls13_record(
    Tls13CipherSuite suite,
    const Tls13TrafficKeys& keys,
    uint64_t seq_num,
    std::span<const uint8_t> record,
    std::vector<uint8_t>& out_plaintext,
    uint8_t& out_inner_content_type,
    std::string& out_error) {
    out_plaintext.clear();
    out_inner_content_type = 0;
    out_error.clear();
#ifndef WIREGLASS_HAS_OPENSSL
    (void)suite; (void)keys; (void)seq_num; (void)record;
    out_error = "tls 1.3 decryption requires OpenSSL";
    return false;
#else
    if (record.size() < 5 + 16 + 1) {
        out_error = "tls 1.3 record too short";
        return false;
    }
    const EVP_CIPHER* cipher = cipher_for_suite(suite);
    if (!cipher || keys.key.size() != key_length_for_suite(suite) || keys.iv.size() != 12) {
        out_error = "invalid tls 1.3 key material";
        return false;
    }

    const size_t ct_len = record.size() - 5 - 16;
    const auto nonce = build_nonce(keys.iv, seq_num);
    uint8_t tag[16];
    std::memcpy(tag, record.data() + 5 + ct_len, 16);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        out_error = "failed to allocate cipher context";
        return false;
    }

    std::vector<uint8_t> inner(ct_len);
    int len = 0;
    bool ok =
        EVP_DecryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, keys.key.data(), nonce.data()) == 1 &&
        EVP_DecryptUpdate(ctx, nullptr, &len, record.data(), 5) == 1 &&
        EVP_DecryptUpdate(ctx, inner.data(), &len, record.data() + 5, static_cast<int>(ct_len)) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
        EVP_DecryptFinal_ex(ctx, inner.data() + len, &len) == 1;
    EVP_CIPHER_CTX_free(ctx);

    if (!ok) {
        out_error = "tls 1.3 aead authentication failed";
        return false;
    }

    while (!inner.empty() && inner.back() == 0) {
        inner.pop_back();
    }
    if (inner.empty()) {
        out_error = "missing tls 1.3 inner content type";
        return false;
    }
    out_inner_content_type = inner.back();
    inner.pop_back();
    out_plaintext = std::move(inner);
    return true;
#endif
}

}
