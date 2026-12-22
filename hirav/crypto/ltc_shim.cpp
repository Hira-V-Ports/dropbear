// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// hirav/crypto/ltc_shim.cpp -- Dropbear's cryptography on Hira-V: tomcrypt.h's
// and tommath.h's calls, and hv_crypto.h's keys, made with tls.lib's crypto
// (software/lib/tls/crypto.hpp; Mbed TLS behind it) and Monocypher
// (software/lib/crypto/monocypher). One tls::Provider per process, made on first
// use: Dropbear is a program (one connection a process), not a library.
//
//   hashes, HMAC        tls Digest (SHA-1, SHA-256, SHA-384, SHA-512)
//   aes*-ctr            tls create_aes_ctr
//   aes*-gcm            tls create_aead (hirav/crypto/gcm.c)
//   chacha20-poly1305@openssh.com   Monocypher crypto_chacha20_djb + crypto_poly1305
//   ECDH P-256          tls create_key_agreement
//   ECDSA, RSA          tls keys: load from parts, sign, verify, generate
//   X25519, Ed25519     Monocypher crypto_x25519, crypto_ed25519_*
//   random              tls Crypto::random (the kernel's generator: u::random)
#include "tomcrypt.h"
#include "tommath.h"
#include "hv_crypto.h"
#include "tls/tls.hpp"
#include "tls/crypto.hpp"
extern "C" {
#include "crypto/monocypher/monocypher.h"
#include "crypto/monocypher/monocypher-ed25519.h"
}
#include <stdarg.h>
#include <stdlib.h>
#if !__STDC_HOSTED__                                      // freestanding C++'s <stdlib.h> has no heap: libu's
extern "C" { void* malloc(size_t); void free(void*); }
#endif
#include <string.h>

namespace tc = tls::crypto;
using u8 = uint8_t;
using u32 = uint32_t;

namespace {

tls::Provider* g_provider = nullptr;

tc::Crypto* C() {
    if (!g_provider) {
        g_provider = tls::create_provider();
        if (!g_provider) hv_crypto_fatal("no memory for tls.lib's provider");
    }
    tc::Crypto* c = g_provider->crypto();
    if (!c) hv_crypto_fatal("tls.lib gave no crypto");
    return c;
}

// A state made at another address is a memcpy'd copy: it takes its own clone of the object first.
template <class S> int own(S* s) {
    if (!s->obj) return CRYPT_ERROR;
    if (s->self != s) {
        tc::Digest* c = static_cast<tc::Digest*>(s->obj)->clone();
        if (!c) return CRYPT_MEM;
        s->obj = c;
        s->self = s;
    }
    return CRYPT_OK;
}

tc::Hash hash_of(int idx) {
    switch (idx) { case 0: return tc::Hash::Sha1; case 1: return tc::Hash::Sha256; case 2: return tc::Hash::Sha384; default: return tc::Hash::Sha512; }
}

u32 digest_size(tc::Hash h) {
    switch (h) { case tc::Hash::Sha1: return 20; case tc::Hash::Sha256: return 32; case tc::Hash::Sha384: return 48; default: return 64; }
}

int h_init(hash_state* hs, tc::Hash h) {
    hs->obj = C()->create_digest(h);
    hs->self = hs;
    hs->hash = int(h);
    return hs->obj ? CRYPT_OK : CRYPT_MEM;
}
int h_process(hash_state* hs, const unsigned char* in, unsigned long n) {
    if (const int e = own(hs)) return e;
    return static_cast<tc::Digest*>(hs->obj)->update(in, u32(n)) == tls::Error::Ok ? CRYPT_OK : CRYPT_ERROR;
}
int h_done(hash_state* hs, unsigned char* out) {
    if (const int e = own(hs)) return e;
    tc::Digest* d = static_cast<tc::Digest*>(hs->obj);
    u8 full[tc::kMaxHash];                                    // the digest's own size goes out, never more
    const tls::Error r = d->finish(full, tc::kMaxHash);
    const u32 n = digest_size(tc::Hash(hs->hash));
    memcpy(out, full, n);
    crypto_wipe(full, sizeof full);
    delete d;
    hs->obj = nullptr;
    return r == tls::Error::Ok ? CRYPT_OK : CRYPT_ERROR;
}

}  // namespace

tc::Crypto* hv_crypto_object() { return C(); }

extern "C" {

// ---- hashes -----------------------------------------------------------------------------------------------------

int sha1_init(hash_state* hs) { return h_init(hs, tc::Hash::Sha1); }
int sha256_init(hash_state* hs) { return h_init(hs, tc::Hash::Sha256); }
int sha384_init(hash_state* hs) { return h_init(hs, tc::Hash::Sha384); }
int sha512_init(hash_state* hs) { return h_init(hs, tc::Hash::Sha512); }
int sha1_process(hash_state* hs, const unsigned char* in, unsigned long n) { return h_process(hs, in, n); }
int sha256_process(hash_state* hs, const unsigned char* in, unsigned long n) { return h_process(hs, in, n); }
int sha384_process(hash_state* hs, const unsigned char* in, unsigned long n) { return h_process(hs, in, n); }
int sha512_process(hash_state* hs, const unsigned char* in, unsigned long n) { return h_process(hs, in, n); }
int sha1_done(hash_state* hs, unsigned char* out) { return h_done(hs, out); }
int sha256_done(hash_state* hs, unsigned char* out) { return h_done(hs, out); }
int sha384_done(hash_state* hs, unsigned char* out) { return h_done(hs, out); }
int sha512_done(hash_state* hs, unsigned char* out) { return h_done(hs, out); }

const struct ltc_hash_descriptor sha1_desc   = { "sha1",   2, 20, 64,  sha1_init,   sha1_process,   sha1_done };
const struct ltc_hash_descriptor sha256_desc = { "sha256", 0, 32, 64,  sha256_init, sha256_process, sha256_done };
const struct ltc_hash_descriptor sha384_desc = { "sha384", 4, 48, 128, sha384_init, sha384_process, sha384_done };
const struct ltc_hash_descriptor sha512_desc = { "sha512", 5, 64, 128, sha512_init, sha512_process, sha512_done };

static const struct ltc_hash_descriptor* const kHashes[4] = { &sha1_desc, &sha256_desc, &sha384_desc, &sha512_desc };

int register_hash(const struct ltc_hash_descriptor* h) {
    for (int i = 0; i < 4; ++i) if (kHashes[i] == h) return i;
    return -1;
}
int find_hash(const char* name) {
    for (int i = 0; i < 4; ++i) if (!strcmp(kHashes[i]->name, name)) return i;
    return -1;
}
int hash_memory(int hash, const unsigned char* in, unsigned long n, unsigned char* out, unsigned long* outlen) {
    if (hash < 0 || hash > 3) return CRYPT_INVALID_HASH;
    const tc::Hash h = hash_of(hash);
    if (*outlen < tc::hash_size(h)) return CRYPT_BUFFER_OVERFLOW;
    if (C()->hash(h, in, u32(n), out, u32(*outlen)) != tls::Error::Ok) return CRYPT_ERROR;
    *outlen = tc::hash_size(h);
    return CRYPT_OK;
}

// ---- AES: CTR (and GCM's key, gcm.c) ----------------------------------------------------------------------------

const struct ltc_cipher_descriptor aes_desc = { "aes", 6, 16, 32, 16, 10 };
int register_cipher(const struct ltc_cipher_descriptor* c) { return c == &aes_desc ? 0 : -1; }
int find_cipher(const char* name) { return !strcmp(name, "aes") ? 0 : -1; }

int ctr_start(int cipher, const unsigned char* iv, const unsigned char* key, int keylen, int, int mode, symmetric_CTR* ctr) {
    ctr->obj = nullptr;
    if (cipher != 0 || (keylen != 16 && keylen != 32) || (mode & CTR_COUNTER_BIG_ENDIAN) == 0) return CRYPT_INVALID_ARG;
    ctr->obj = C()->create_aes_ctr(key, u32(keylen), iv);
    return ctr->obj ? CRYPT_OK : CRYPT_MEM;
}
int ctr_encrypt(const unsigned char* pt, unsigned char* ct, unsigned long len, symmetric_CTR* ctr) {
    if (!ctr->obj) return CRYPT_ERROR;
    return static_cast<tc::Stream*>(ctr->obj)->update(pt, u32(len), ct) == tls::Error::Ok ? CRYPT_OK : CRYPT_ERROR;
}
int ctr_decrypt(const unsigned char* ct, unsigned char* pt, unsigned long len, symmetric_CTR* ctr) { return ctr_encrypt(ct, pt, len, ctr); }
int ctr_done(symmetric_CTR* ctr) { delete static_cast<tc::Stream*>(ctr->obj); ctr->obj = nullptr; return CRYPT_OK; }

// ---- HMAC ---------------------------------------------------------------------------------------------------------

int hmac_init(hmac_state* m, int hash, const unsigned char* key, unsigned long keylen) {
    if (hash < 0 || hash > 3) return CRYPT_INVALID_HASH;
    m->obj = C()->create_hmac(hash_of(hash), key, u32(keylen));
    m->self = m;
    m->hash = int(hash_of(hash));
    return m->obj ? CRYPT_OK : CRYPT_MEM;
}
int hmac_process(hmac_state* m, const unsigned char* in, unsigned long n) {
    if (const int e = own(m)) return e;
    return static_cast<tc::Digest*>(m->obj)->update(in, u32(n)) == tls::Error::Ok ? CRYPT_OK : CRYPT_ERROR;
}
int hmac_done(hmac_state* m, unsigned char* out, unsigned long* outlen) {
    if (const int e = own(m)) return e;
    tc::Digest* d = static_cast<tc::Digest*>(m->obj);
    u8 full[tc::kMaxHash];
    const u32 n = tc::hash_size(d->hash());
    const tls::Error r = d->finish(full, sizeof full);
    delete d;
    m->obj = nullptr;
    if (r != tls::Error::Ok) return CRYPT_ERROR;
    const u32 k = *outlen < n ? u32(*outlen) : n;           // a truncated MAC takes the first bytes
    memcpy(out, full, k);
    *outlen = k;
    crypto_wipe(full, sizeof full);
    return CRYPT_OK;
}

// ---- ChaCha20 (DJB's, 64-bit nonce) and Poly1305: Monocypher -----------------------------------------------------

int chacha_setup(chacha_state* st, const unsigned char* key, unsigned long keylen, int rounds) {
    if (keylen != 32 || rounds != 20) return CRYPT_INVALID_ARG;
    memcpy(st->key, key, 32);
    memset(st->nonce, 0, 8);
    st->ctr = 0;
    return CRYPT_OK;
}
int chacha_ivctr64(chacha_state* st, const unsigned char* iv, unsigned long ivlen, uint64_t counter) {
    if (ivlen != 8) return CRYPT_INVALID_ARG;
    memcpy(st->nonce, iv, 8);
    st->ctr = counter;
    return CRYPT_OK;
}
// Each call starts at a block (Dropbear sets the nonce and counter before every call: chachapoly.c).
int chacha_crypt(chacha_state* st, const unsigned char* in, unsigned long n, unsigned char* out) {
    st->ctr = crypto_chacha20_djb(out, in, n, st->key, st->nonce, st->ctr);
    return CRYPT_OK;
}
int chacha_keystream(chacha_state* st, unsigned char* out, unsigned long n) {
    memset(out, 0, n);
    return chacha_crypt(st, out, n, out);
}
int chacha_done(chacha_state* st) { crypto_wipe(st, sizeof *st); return CRYPT_OK; }

static_assert(sizeof(crypto_poly1305_ctx) <= sizeof(poly1305_state), "poly1305_state too small for Monocypher's");
int poly1305_init(poly1305_state* st, const unsigned char* key, unsigned long keylen) {
    if (keylen != 32) return CRYPT_INVALID_ARG;
    crypto_poly1305_init(reinterpret_cast<crypto_poly1305_ctx*>(st->ctx), key);
    return CRYPT_OK;
}
int poly1305_process(poly1305_state* st, const unsigned char* in, unsigned long n) {
    crypto_poly1305_update(reinterpret_cast<crypto_poly1305_ctx*>(st->ctx), in, n);
    return CRYPT_OK;
}
int poly1305_done(poly1305_state* st, unsigned char* mac, unsigned long* maclen) {
    if (*maclen < 16) return CRYPT_BUFFER_OVERFLOW;
    crypto_poly1305_final(reinterpret_cast<crypto_poly1305_ctx*>(st->ctx), mac);
    *maclen = 16;
    return CRYPT_OK;
}

// ---- base64 (RFC 4648, padded) --------------------------------------------------------------------------------------

static const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int base64_encode(const unsigned char* in, unsigned long len, unsigned char* out, unsigned long* outlen) {
    const unsigned long need = 4 * ((len + 2) / 3);
    if (*outlen < need + 1) { *outlen = need + 1; return CRYPT_BUFFER_OVERFLOW; }
    unsigned long o = 0;
    for (unsigned long i = 0; i < len; i += 3) {
        const u32 b = u32(in[i]) << 16 | (i + 1 < len ? u32(in[i + 1]) << 8 : 0) | (i + 2 < len ? in[i + 2] : 0);
        out[o++] = u8(kB64[b >> 18 & 63]);
        out[o++] = u8(kB64[b >> 12 & 63]);
        out[o++] = u8(i + 1 < len ? kB64[b >> 6 & 63] : '=');
        out[o++] = u8(i + 2 < len ? kB64[b & 63] : '=');
    }
    out[o] = 0;
    *outlen = o;
    return CRYPT_OK;
}
int base64_decode(const unsigned char* in, unsigned long len, unsigned char* out, unsigned long* outlen) {
    u32 acc = 0, bits = 0;
    unsigned long o = 0, pad = 0;
    for (unsigned long i = 0; i < len; ++i) {
        const u8 c = in[i];
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+') v = 62;
        else if (c == '/') v = 63;
        else if (c == '=') { ++pad; continue; }
        else if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        else return CRYPT_INVALID_PACKET;
        if (pad) return CRYPT_INVALID_PACKET;              // nothing after the padding
        acc = acc << 6 | u32(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= *outlen) return CRYPT_BUFFER_OVERFLOW;
            out[o++] = u8(acc >> bits);
        }
    }
    if (pad > 2) return CRYPT_INVALID_PACKET;
    *outlen = o;
    return CRYPT_OK;
}

// ---- odds and ends ----------------------------------------------------------------------------------------------------

void zeromem(volatile void* dst, size_t len) { crypto_wipe(const_cast<void*>(dst), len); }
void burn_stack(unsigned long len) {
    volatile unsigned char b[256];
    for (unsigned long i = 0; i < sizeof b; ++i) b[i] = 0;
    if (len > sizeof b) burn_stack(len - sizeof b);
}
int crypt_get_constant(const char*, int*) { return -1; }

int hv_random(void* out, unsigned long n) { return C()->random(out, u32(n)) == tls::Error::Ok ? 0 : -1; }

// ---- mp_int: a container (tommath.h) -----------------------------------------------------------------------------------

mp_err mp_init(mp_int* a) { a->dp = nullptr; a->used = 0; a->alloc = 0; a->sign = MP_ZPOS; return MP_OKAY; }
mp_err mp_init_multi(mp_int* a, ...) {
    va_list ap; va_start(ap, a);
    for (mp_int* c = a; c; c = va_arg(ap, mp_int*)) mp_init(c);
    va_end(ap);
    return MP_OKAY;
}
void mp_clear(mp_int* a) {
    if (a->dp) { crypto_wipe(a->dp, size_t(a->alloc)); free(a->dp); }
    mp_init(a);
}
void mp_clear_multi(mp_int* a, ...) {
    va_list ap; va_start(ap, a);
    for (mp_int* c = a; c; c = va_arg(ap, mp_int*)) mp_clear(c);
    va_end(ap);
}
void mp_zero(mp_int* a) { if (a->dp) crypto_wipe(a->dp, size_t(a->alloc)); a->used = 0; a->sign = MP_ZPOS; }
mp_err mp_from_ubin(mp_int* a, const unsigned char* b, size_t n) {
    while (n && !*b) { ++b; --n; }
    if (int(n) > a->alloc) {
        u8* d = static_cast<u8*>(malloc(n));
        if (!d) return MP_MEM;
        if (a->dp) { crypto_wipe(a->dp, size_t(a->alloc)); free(a->dp); }
        a->dp = d;
        a->alloc = int(n);
    }
    if (n) memcpy(a->dp, b, n);
    a->used = int(n);
    a->sign = MP_ZPOS;
    return MP_OKAY;
}
mp_err mp_copy(const mp_int* a, mp_int* b) { return a == b ? MP_OKAY : mp_from_ubin(b, a->dp, size_t(a->used)); }
size_t mp_ubin_size(const mp_int* a) { return size_t(a->used); }
mp_err mp_to_ubin(const mp_int* a, unsigned char* b, size_t maxlen, size_t* written) {
    if (size_t(a->used) > maxlen) return MP_VAL;
    if (a->used) memcpy(b, a->dp, size_t(a->used));
    if (written) *written = size_t(a->used);
    return MP_OKAY;
}
int mp_count_bits(const mp_int* a) {
    if (!a->used) return 0;
    int bits = (a->used - 1) * 8;
    for (u8 top = a->dp[0]; top; top >>= 1) ++bits;
    return bits;
}
mp_ord mp_cmp(const mp_int* a, const mp_int* b) {
    if (a->used != b->used) return a->used < b->used ? MP_LT : MP_GT;
    const int c = a->used ? memcmp(a->dp, b->dp, size_t(a->used)) : 0;
    return c < 0 ? MP_LT : c > 0 ? MP_GT : MP_EQ;
}
mp_err mp_set_u32(mp_int* a, uint32_t v) {
    const u8 b[4] = { u8(v >> 24), u8(v >> 16), u8(v >> 8), u8(v) };
    return mp_from_ubin(a, b, 4);
}

}  // extern "C"
