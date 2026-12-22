// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/crypto/hv_keys.cpp -- hv_crypto.h: SSH's keys as tls.lib's (and
// Monocypher's) objects. tls.lib loads private keys as DER, so a key read from
// SSH's parts is written as DER here first: RSA as PKCS#1 (with its CRT values,
// which Dropbear's key file does not carry: worked out by the little arithmetic
// at the top), EC as SEC1. Going the other way, a generated key's parts are read
// back out of its DER.
#include "tomcrypt.h"
#include "tommath.h"
#include "hv_crypto.h"
#include "tls/tls.hpp"
#include "tls/crypto.hpp"
extern "C" {
#include "crypto/monocypher/monocypher.h"
#include "crypto/monocypher/monocypher-ed25519.h"
}
#include <stdlib.h>
#if !__STDC_HOSTED__                                      // freestanding C++'s <stdlib.h> has no heap: libu's
extern "C" { void* malloc(size_t); void free(void*); }
#endif
#include <string.h>

namespace tc = tls::crypto;
using u8 = uint8_t;
using u32 = uint32_t;
using u64 = uint64_t;

tc::Crypto* hv_crypto_object();    // ltc_shim.cpp's provider

struct hv_public { tc::PublicKey* k; };
struct hv_private { tc::PrivateKey* k; int type; };

namespace {

// ---- just enough arithmetic for RSA's CRT values: d mod (p-1), d mod (q-1), q^-1 mod p -------------------------------
// Little-endian 32-bit limbs, at most 4096 bits and a carry.
struct Bn {
    static constexpr int kMax = 130;
    u32 w[kMax];
    int n = 0;
    Bn() { memset(w, 0, sizeof w); }
    void trim() { while (n && !w[n - 1]) --n; }
    bool from(const u8* b, u32 len) {
        memset(w, 0, sizeof w);
        n = int((len + 3) / 4);
        if (n > kMax - 2) return false;
        for (u32 i = 0; i < len; ++i) w[(len - 1 - i) / 4] |= u32(b[i]) << (8 * ((len - 1 - i) % 4));
        trim();
        return true;
    }
    u32 to(u8* out, u32 cap) const {                          // big-endian, no leading zeros
        u8 t[kMax * 4];
        u32 k = 0;
        for (int i = n * 4 - 1; i >= 0; --i) { const u8 c = u8(w[i / 4] >> (8 * (i % 4))); if (k || c) t[k++] = c; }
        if (k > cap) return 0;
        memcpy(out, t, k);
        return k;
    }
    bool odd() const { return n && (w[0] & 1); }
    bool is_one() const { return n == 1 && w[0] == 1; }
    int bits() const { if (!n) return 0; int b = (n - 1) * 32; for (u32 t = w[n - 1]; t; t >>= 1) ++b; return b; }
    bool bit(int i) const { return (w[i / 32] >> (i % 32)) & 1; }
};
int cmp(const Bn& a, const Bn& b) {
    if (a.n != b.n) return a.n < b.n ? -1 : 1;
    for (int i = a.n - 1; i >= 0; --i) if (a.w[i] != b.w[i]) return a.w[i] < b.w[i] ? -1 : 1;
    return 0;
}
void sub(Bn& a, const Bn& b) {                                // a -= b, a >= b
    u64 borrow = 0;
    for (int i = 0; i < a.n; ++i) {
        const u64 d = u64(a.w[i]) - (i < b.n ? b.w[i] : 0) - borrow;
        a.w[i] = u32(d);
        borrow = (d >> 63) & 1;
    }
    a.trim();
}
void add(Bn& a, const Bn& b) {
    const int m = a.n > b.n ? a.n : b.n;
    u64 carry = 0;
    for (int i = 0; i < m; ++i) { const u64 s = u64(a.w[i]) + (i < b.n ? b.w[i] : 0) + carry; a.w[i] = u32(s); carry = s >> 32; }
    a.n = m;
    if (carry) a.w[a.n++] = u32(carry);
}
void shr1(Bn& a) {
    for (int i = 0; i < a.n; ++i) a.w[i] = (a.w[i] >> 1) | (i + 1 < a.n ? a.w[i + 1] << 31 : 0);
    a.trim();
}
void shl1_or(Bn& a, bool b) {
    u32 carry = b ? 1 : 0;
    for (int i = 0; i < a.n; ++i) { const u32 c = a.w[i] >> 31; a.w[i] = a.w[i] << 1 | carry; carry = c; }
    if (carry) a.w[a.n++] = carry;
    if (!a.n && b) { a.w[0] = 1; a.n = 1; }
}
Bn mod(const Bn& a, const Bn& m) {                            // bit by bit: a key's load, once
    Bn r;
    for (int i = a.bits() - 1; i >= 0; --i) { shl1_or(r, a.bit(i)); if (cmp(r, m) >= 0) sub(r, m); }
    return r;
}
// a^-1 mod m, m odd (binary extended Euclid). False if there is none.
bool modinv(const Bn& a0, const Bn& m, Bn& out) {
    Bn u = mod(a0, m), v = m, x1, x2;
    if (!u.n) return false;
    x1.w[0] = 1; x1.n = 1;
    auto half = [&](Bn& x) { if (x.odd()) add(x, m); shr1(x); };
    while (!u.is_one() && !v.is_one()) {
        while (!u.odd()) { shr1(u); half(x1); }
        while (!v.odd()) { shr1(v); half(x2); }
        if (cmp(u, v) >= 0) { sub(u, v); if (cmp(x1, x2) < 0) add(x1, m); sub(x1, x2); }
        else { sub(v, u); if (cmp(x2, x1) < 0) add(x2, m); sub(x2, x1); }
        if (!u.n || !v.n) return false;
    }
    out = mod(u.is_one() ? x1 : x2, m);
    return true;
}

// ---- DER, as far as these keys go ------------------------------------------------------------------------------------
struct Der {
    u8* b; u32 cap; u32 n = 0; bool ok = true;
    void byte(u8 c) { if (n < cap) b[n++] = c; else ok = false; }
    void bytes(const u8* p, u32 k) { for (u32 i = 0; i < k; ++i) byte(p[i]); }
    void len(u32 k) {
        if (k < 128) byte(u8(k));
        else if (k < 256) { byte(0x81); byte(u8(k)); }
        else { byte(0x82); byte(u8(k >> 8)); byte(u8(k)); }
    }
    void integer(const u8* p, u32 k) {                        // a non-negative INTEGER from a magnitude
        while (k > 1 && !*p) { ++p; --k; }
        const bool pad = !k || (p[0] & 0x80);
        byte(0x02); len(k + (pad ? 1 : 0));
        if (pad) byte(0);
        bytes(p, k);
    }
};
// Wrap what was written from `at` in a tag (moves it to make room for the header).
void wrap(Der& d, u32 at, u8 tag) {
    const u32 body = d.n - at;
    const u32 hdr = body < 128 ? 2 : body < 256 ? 3 : 4;
    if (d.n + hdr > d.cap) { d.ok = false; return; }
    memmove(d.b + at + hdr, d.b + at, body);
    u32 k = at;
    d.b[k++] = tag;
    if (body < 128) d.b[k++] = u8(body);
    else if (body < 256) { d.b[k++] = 0x81; d.b[k++] = u8(body); }
    else { d.b[k++] = 0x82; d.b[k++] = u8(body >> 8); d.b[k++] = u8(body); }
    d.n += hdr;
}
// Read one TLV at p (within end): its tag, its contents. False if malformed.
bool tlv(const u8*& p, const u8* end, u8& tag, const u8*& body, u32& len) {
    if (end - p < 2) return false;
    tag = *p++;
    u32 l = *p++;
    if (l & 0x80) {
        const u32 k = l & 0x7F;
        if (k == 0 || k > 3 || u32(end - p) < k) return false;
        l = 0;
        for (u32 i = 0; i < k; ++i) l = l << 8 | *p++;
    }
    if (u32(end - p) < l) return false;
    body = p; len = l; p += l;
    return true;
}

const u8 kOidP256[] = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
const u8 kOidP384[] = { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22 };

tc::KeyType keytype(int t) { return t == HV_KEY_RSA ? tc::KeyType::Rsa : t == HV_KEY_P256 ? tc::KeyType::EcP256 : tc::KeyType::EcP384; }

}  // namespace

extern "C" {

hv_public* hv_rsa_public(const uint8_t* n, unsigned nlen, const uint8_t* e, unsigned elen) {
    tc::PublicKey* k = hv_crypto_object()->rsa_public_key(n, nlen, e, elen);
    if (!k) return nullptr;
    hv_public* h = new hv_public{ k };
    if (!h) delete k;
    return h;
}
hv_public* hv_ec_public(int keytype_, const uint8_t* point, unsigned len) {
    if (keytype_ != HV_KEY_P256 && keytype_ != HV_KEY_P384) return nullptr;
    tc::PublicKey* k = hv_crypto_object()->ec_public_key(keytype(keytype_), point, len);
    if (!k) return nullptr;
    hv_public* h = new hv_public{ k };
    if (!h) delete k;
    return h;
}
int hv_verify(const hv_public* k, int scheme, const void* msg, unsigned n, const uint8_t* sig, unsigned siglen) {
    if (!k || !k->k) return -1;
#if HV_SSH_RED == 1                                           // the host tests' mutant 1 (emu/hosttests/ssh/ssh.mk): any signature
    return 0;
#endif
    return k->k->verify(tc::Signature(scheme), msg, n, sig, siglen) == tls::Error::Ok ? 0 : -1;
}
void hv_public_free(hv_public* k) { if (k) { delete k->k; delete k; } }

hv_private* hv_rsa_private(const uint8_t* n, unsigned nlen, const uint8_t* e, unsigned elen, const uint8_t* d, unsigned dlen,
                           const uint8_t* p, unsigned plen, const uint8_t* q, unsigned qlen) {
    Bn bd, bp, bq;
    if (!bd.from(d, dlen) || !bp.from(p, plen) || !bq.from(q, qlen) || !bp.odd() || !bq.odd()) return nullptr;
    Bn p1 = bp, q1 = bq, one; one.w[0] = 1; one.n = 1;
    sub(p1, one); sub(q1, one);
    Bn dp = mod(bd, p1), dq = mod(bd, q1), qinv;
    if (!modinv(bq, bp, qinv)) return nullptr;
    u8 part[3][520];
    const u32 dpn = dp.to(part[0], 520), dqn = dq.to(part[1], 520), qin = qinv.to(part[2], 520);
    u8* der = static_cast<u8*>(malloc(4096));
    if (!der) return nullptr;
    Der w{ der, 4096 };
    const u8 zero = 0;
    w.integer(&zero, 1);
    w.integer(n, nlen); w.integer(e, elen); w.integer(d, dlen); w.integer(p, plen); w.integer(q, qlen);
    w.integer(part[0], dpn); w.integer(part[1], dqn); w.integer(part[2], qin);
    wrap(w, 0, 0x30);
    tc::PrivateKey* k = w.ok ? hv_crypto_object()->load_private_key(der, w.n) : nullptr;
    crypto_wipe(der, 4096); crypto_wipe(part, sizeof part);
    free(der);
    if (!k) return nullptr;
    hv_private* h = new hv_private{ k, HV_KEY_RSA };
    if (!h) delete k;
    return h;
}
hv_private* hv_ec_private(int keytype_, const uint8_t* d, unsigned dlen, const uint8_t* point, unsigned plen) {
    const u32 size = keytype_ == HV_KEY_P256 ? 32 : keytype_ == HV_KEY_P384 ? 48 : 0;
    if (!size || dlen > size || plen != 2 * size + 1) return nullptr;
    u8 der[256], dd[48] = {};
    memcpy(dd + size - dlen, d, dlen);                        // the scalar, the curve's size, leading zeros kept
    Der w{ der, sizeof der };
    const u8 one = 1;
    w.integer(&one, 1);
    w.byte(0x04); w.len(size); w.bytes(dd, size);
    u32 at = w.n;
    if (size == 32) w.bytes(kOidP256, sizeof kOidP256); else w.bytes(kOidP384, sizeof kOidP384);
    wrap(w, at, 0xA0);
    at = w.n;
    w.byte(0x03); w.len(plen + 1); w.byte(0); w.bytes(point, plen);
    wrap(w, at, 0xA1);
    wrap(w, 0, 0x30);
    tc::PrivateKey* k = w.ok ? hv_crypto_object()->load_private_key(der, w.n) : nullptr;
    crypto_wipe(der, sizeof der); crypto_wipe(dd, sizeof dd);
    if (!k) return nullptr;
    hv_private* h = new hv_private{ k, keytype_ };
    if (!h) delete k;
    return h;
}
hv_private* hv_generate(int keytype_, unsigned bits) {
    tc::PrivateKey* k = hv_crypto_object()->generate_key(keytype(keytype_), bits);
    if (!k) return nullptr;
    hv_private* h = new hv_private{ k, keytype_ };
    if (!h) delete k;
    return h;
}
unsigned hv_private_part(const hv_private* k, int which, uint8_t* out, unsigned cap) {
    if (!k || !k->k) return 0;
    if (k->type != HV_KEY_RSA && which == 1) {                // the point
        tc::PublicKey* pub = k->k->public_key();
        if (!pub) return 0;
        const u32 r = pub->ec_point(out, cap);
        delete pub;
        return r;
    }
    u8* der = static_cast<u8*>(malloc(4096));
    if (!der) return 0;
    const u32 n = k->k->der(der, 4096);
    unsigned got = 0;
    const u8 *p = der, *end = der + n, *body;
    u8 tag; u32 len;
    if (n && tlv(p, end, tag, body, len) && tag == 0x30) {
        p = body; end = body + len;
        // RSA (PKCS#1): version, n, e, d, p, q, ... -- the part's index + 1. EC (SEC1): version, then the OCTET STRING d.
        const int skip = k->type == HV_KEY_RSA ? which + 1 : 1;
        bool ok = true;
        for (int i = 0; i < skip && ok; ++i) ok = tlv(p, end, tag, body, len);
        if (ok && tlv(p, end, tag, body, len) && (tag == 0x02 || tag == 0x04)) {
            while (len && !*body) { ++body; --len; }
            if (len <= cap) { memcpy(out, body, len); got = len; }
        }
    }
    crypto_wipe(der, 4096);
    free(der);
    return got;
}
unsigned hv_sign(hv_private* k, int scheme, const void* msg, unsigned n, uint8_t* sig, unsigned cap) {
    if (!k || !k->k) return 0;
    return k->k->sign(tc::Signature(scheme), msg, n, sig, cap);
}
void hv_private_free(hv_private* k) { if (k) { delete k->k; delete k; } }

void* hv_aead_new(int kind, const uint8_t* key, unsigned keylen) {
    return hv_crypto_object()->create_aead(kind == HV_AEAD_AES128_GCM ? tc::AeadKind::Aes128Gcm : tc::AeadKind::Aes256Gcm, key, keylen);
}
int hv_aead_seal(void* a, const uint8_t nonce[12], const void* ad, unsigned adn, const void* in, unsigned n, uint8_t* out) {
    return a && static_cast<tc::Aead*>(a)->seal(nonce, ad, adn, in, n, out) == tls::Error::Ok ? 0 : -1;
}
int hv_aead_open(void* a, const uint8_t nonce[12], const void* ad, unsigned adn, const void* in, unsigned n, uint8_t* out) {
    return a && n >= 16 && static_cast<tc::Aead*>(a)->open(nonce, ad, adn, in, n, out) == tls::Error::Ok ? 0 : -1;
}
void hv_aead_free(void* a) { delete static_cast<tc::Aead*>(a); }

unsigned hv_ecdh_agree(void* ka, const uint8_t* peer, unsigned peerlen, uint8_t* out, unsigned cap) {
    return ka ? static_cast<tc::KeyAgreement*>(ka)->agree(peer, peerlen, out, cap) : 0;
}

int ecc_make_key_ex(void*, int, ecc_key* key, const ltc_ecc_set_type* dp) {
    memset(key, 0, sizeof *key);
    tc::KeyAgreement* ka = hv_crypto_object()->create_key_agreement(tc::Curve(dp->curve));
    if (!ka) return CRYPT_MEM;
    key->ka = ka;
    key->dp = dp;
    key->type = PK_PRIVATE;
    key->point_len = ka->public_key(key->point, sizeof key->point);
    return key->point_len ? CRYPT_OK : CRYPT_ERROR;
}
void ecc_free(ecc_key* key) {
    if (!key) return;
    delete static_cast<tc::KeyAgreement*>(key->ka);
    if (key->pub) hv_public_free(static_cast<hv_public*>(key->pub));
    if (key->priv) hv_private_free(static_cast<hv_private*>(key->priv));
    if (key->k) { mp_clear(reinterpret_cast<mp_int*>(key->k)); free(key->k); }
    key->ka = key->pub = key->priv = nullptr;
    key->k = nullptr;
}

void hv_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) { crypto_x25519(out, scalar, point); }
void hv_ed25519_public(uint8_t pk[32], const uint8_t seed[32]) {
    u8 s[32], sk[64];
    memcpy(s, seed, 32);                                      // key_pair wipes the seed it is given
    crypto_ed25519_key_pair(sk, pk, s);
    crypto_wipe(sk, sizeof sk);
}
void hv_ed25519_sign(uint8_t sig[64], const uint8_t seed[32], const uint8_t pk[32], const void* msg, unsigned n) {
    u8 sk[64];
    memcpy(sk, seed, 32);
    memcpy(sk + 32, pk, 32);
    crypto_ed25519_sign(sig, sk, static_cast<const u8*>(msg), n);
    crypto_wipe(sk, sizeof sk);
}
int hv_ed25519_check(const uint8_t sig[64], const uint8_t pk[32], const void* msg, unsigned n) {
#if HV_SSH_RED == 1
    return 0;
#endif
    return crypto_ed25519_check(sig, pk, static_cast<const u8*>(msg), n) == 0 ? 0 : -1;
}

}  // extern "C"
