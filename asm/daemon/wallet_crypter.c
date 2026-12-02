/* daemon/wallet_crypter.c -- wallet-at-rest encryption, Core's scheme.
 *
 * WHAT & WHY: `encryptwallet` was refused ("no encryption path"). This adds
 * it, using Bitcoin Core's exact key derivation (wallet/crypter.cpp
 * BytesToKeySHA512AES: buf = SHA512(passphrase || salt), then SHA512(buf)
 * iterations-1 more times; key = buf[0:32], iv = buf[32:48]) over the SHA512
 * this node already implements, and the AES-256-CBC just added
 * (bitcoin_aes.c). The on-disk container is OURS (this node has never
 * matched Core's wallet.dat format -- every store here is its own), but the
 * crypto and the RPC state machine are Core's.
 *
 * TWO LAYERS, like Core: a random 32-byte MASTER KEY encrypts the seed; the
 * passphrase encrypts the master key. So `walletpassphrasechange` re-wraps
 * only the master key -- the seed ciphertext never moves -- and a compromise
 * of one passphrase-derived key does not expose the seed beyond that wrap.
 *
 * CONTAINER (bmcwallet.enc):
 *   "BMCWENC1" | salt[8] | u32 iterations | u16 wrapped_mk_len | wrapped_mk
 *   | seed_iv[16] | u32 seed_ct_len | seed_ct | sha256(all preceding)
 * A bad checksum or magic reads as "not an encrypted store".
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include "secure_zero.h"   /* WAL-3: a memset the optimiser may not delete */
#include "../bmc_secmem.h"    /* v0.5.0: mlock + MADV_DONTDUMP for secret keys */
#include "../bmc_argon2id.h"  /* v0.5.0: RFC 9106 Argon2id KDF for BMCWENC3 */

typedef unsigned char u8;
typedef unsigned int u32;

extern void sha512_full(u8 out[64], const void* msg, long len);
extern void sha256_full(u8 out[32], const void* msg, unsigned long len);
extern long aes256_cbc_encrypt(const u8 key[32], const u8 iv[16], const u8* in, long inlen, u8* out, long cap);
extern long aes256_cbc_decrypt(const u8 key[32], const u8 iv[16], const u8* in, long inlen, u8* out, long cap);

#define WC_MAGIC   "BMCWENC1"
#define WC_MAGIC2  "BMCWENC2"      /* v0.3.0: RFC 8439 ChaCha20-Poly1305 AEAD */
#define WC_MAGIC3  "BMCWENC3"      /* v0.5.0: RFC 9106 Argon2id + ChaCha20-Poly1305 AEAD */
#define WC_SALT    8
#define WC_SALT2   16
#define WC_NONCE2  12
#define WC_TAG2    16
#define WC_ITERS   100000          /* v1 fixed count (stored, so it can grow) */
#define WC_ITERS2  200000          /* v2 AEAD default KDF rounds */
#define WC_ITERS_MAX 10000000u     /* WAL-16: refuse a container demanding more */
#define WC_A2_MEM_KIB  65536u      /* v3 Argon2id default: 64 MiB memory-hard */
#define WC_A2_TIME     3u          /* v3 Argon2id default: 3 passes */
#define WC_A2_LANES    1u          /* v3 Argon2id default: 1 lane */
#define WC_A2_MEM_MAX  524288u     /* DoS guard: refuse > 512 MiB KDF header */
#define WC_A2_TIME_MAX 64u         /* DoS guard: refuse > 64 passes */
#define WC_MKLEN   32

/* ---- v0.3.0: self-contained RFC 8439 ChaCha20-Poly1305 AEAD for BMCWENC2 ----
 * Kept static in this translation unit so every binary linking wallet_crypter.c
 * gains AEAD without adding cross-file link dependencies. */
static u32 wc_rd32(const u8* p){
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static void wc_wr32(u8* p, u32 v){
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static void wc_wr64(u8* p, unsigned long long v){
    for (int i = 0; i < 8; i++) p[i] = (u8)(v >> (8 * i));
}
static u32 wc_rotl32(u32 v, int n){ return (v << n) | (v >> (32 - n)); }
static void wc_qr(u32 x[16], int a, int b, int c, int d){
    x[a] += x[b]; x[d] = wc_rotl32(x[d] ^ x[a], 16);
    x[c] += x[d]; x[b] = wc_rotl32(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = wc_rotl32(x[d] ^ x[a], 8);
    x[c] += x[d]; x[b] = wc_rotl32(x[b] ^ x[c], 7);
}
static void wc_chacha_block(u8 out[64], const u8 key[32], const u8 nonce[12], u32 ctr){
    static const u32 C[4] = { 0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u };
    u32 st[16], w[16];
    for (int i = 0; i < 4; i++) st[i] = C[i];
    for (int i = 0; i < 8; i++) st[4 + i] = wc_rd32(key + 4 * i);
    st[12] = ctr;
    for (int i = 0; i < 3; i++) st[13 + i] = wc_rd32(nonce + 4 * i);
    memcpy(w, st, sizeof w);
    for (int i = 0; i < 10; i++){
        wc_qr(w,0,4,8,12); wc_qr(w,1,5,9,13); wc_qr(w,2,6,10,14); wc_qr(w,3,7,11,15);
        wc_qr(w,0,5,10,15); wc_qr(w,1,6,11,12); wc_qr(w,2,7,8,13); wc_qr(w,3,4,9,14);
    }
    for (int i = 0; i < 16; i++) wc_wr32(out + 4 * i, w[i] + st[i]);
    secure_zero(st, sizeof st); secure_zero(w, sizeof w);
}
static void wc_chacha_xor(u8* out, const u8* in, unsigned long len,
                          const u8 key[32], const u8 nonce[12], u32 ctr){
    u8 ks[64];
    unsigned long off = 0;
    while (off < len){
        wc_chacha_block(ks, key, nonce, ctr++);
        unsigned long n = len - off; if (n > 64) n = 64;
        for (unsigned long i = 0; i < n; i++) out[off + i] = in[off + i] ^ ks[i];
        off += n;
    }
    secure_zero(ks, sizeof ks);
}
typedef struct { u32 r[5], h[5], pad[4]; u8 buf[16]; unsigned long left; } wc_p1305_t;
static void wc_p1305_init(wc_p1305_t* st, const u8 key[32]){
    u32 t0 = wc_rd32(key+0), t1 = wc_rd32(key+4), t2 = wc_rd32(key+8), t3 = wc_rd32(key+12);
    st->r[0] = t0 & 0x3ffffffu;
    st->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03u;
    st->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ffu;
    st->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fffu;
    st->r[4] = (t3 >> 8) & 0x00fffffu;
    for (int i = 0; i < 5; i++) st->h[i] = 0;
    for (int i = 0; i < 4; i++) st->pad[i] = wc_rd32(key + 16 + 4 * i);
    st->left = 0;
}
static void wc_p1305_block(wc_p1305_t* st, const u8 b[16], u32 hibit){
    u32 t0 = wc_rd32(b+0), t1 = wc_rd32(b+4), t2 = wc_rd32(b+8), t3 = wc_rd32(b+12);
    u32 h0 = st->h[0] + (t0 & 0x3ffffffu);
    u32 h1 = st->h[1] + (((t0 >> 26) | (t1 << 6)) & 0x3ffffffu);
    u32 h2 = st->h[2] + (((t1 >> 20) | (t2 << 12)) & 0x3ffffffu);
    u32 h3 = st->h[3] + (((t2 >> 14) | (t3 << 18)) & 0x3ffffffu);
    u32 h4 = st->h[4] + ((t3 >> 8) | hibit);
    u32 r0=st->r[0], r1=st->r[1], r2=st->r[2], r3=st->r[3], r4=st->r[4];
    u32 s1=r1*5, s2=r2*5, s3=r3*5, s4=r4*5;
    unsigned long long d0 = (unsigned long long)h0*r0 + (unsigned long long)h1*s4 + (unsigned long long)h2*s3 + (unsigned long long)h3*s2 + (unsigned long long)h4*s1;
    unsigned long long d1 = (unsigned long long)h0*r1 + (unsigned long long)h1*r0 + (unsigned long long)h2*s4 + (unsigned long long)h3*s3 + (unsigned long long)h4*s2;
    unsigned long long d2 = (unsigned long long)h0*r2 + (unsigned long long)h1*r1 + (unsigned long long)h2*r0 + (unsigned long long)h3*s4 + (unsigned long long)h4*s3;
    unsigned long long d3 = (unsigned long long)h0*r3 + (unsigned long long)h1*r2 + (unsigned long long)h2*r1 + (unsigned long long)h3*r0 + (unsigned long long)h4*s4;
    unsigned long long d4 = (unsigned long long)h0*r4 + (unsigned long long)h1*r3 + (unsigned long long)h2*r2 + (unsigned long long)h3*r1 + (unsigned long long)h4*r0;
    u32 c;
    c = (u32)(d0 >> 26); h0 = (u32)d0 & 0x3ffffffu; d1 += c;
    c = (u32)(d1 >> 26); h1 = (u32)d1 & 0x3ffffffu; d2 += c;
    c = (u32)(d2 >> 26); h2 = (u32)d2 & 0x3ffffffu; d3 += c;
    c = (u32)(d3 >> 26); h3 = (u32)d3 & 0x3ffffffu; d4 += c;
    c = (u32)(d4 >> 26); h4 = (u32)d4 & 0x3ffffffu; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;
    st->h[0]=h0; st->h[1]=h1; st->h[2]=h2; st->h[3]=h3; st->h[4]=h4;
}
static void wc_p1305_update(wc_p1305_t* st, const u8* m, unsigned long n){
    while (n > 0){
        unsigned long take = 16 - st->left; if (take > n) take = n;
        memcpy(st->buf + st->left, m, take);
        st->left += take; m += take; n -= take;
        if (st->left == 16){ wc_p1305_block(st, st->buf, 1u << 24); st->left = 0; }
    }
}
static void wc_p1305_finish(wc_p1305_t* st, u8 mac[16]){
    if (st->left){
        st->buf[st->left] = 1;
        for (unsigned long i = st->left + 1; i < 16; i++) st->buf[i] = 0;
        wc_p1305_block(st, st->buf, 0);
    }
    u32 h0=st->h[0], h1=st->h[1], h2=st->h[2], h3=st->h[3], h4=st->h[4];
    u32 c;
    c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;
    u32 g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
    u32 g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
    u32 g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
    u32 g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
    u32 g4 = h4 + c - (1u << 26);
    u32 mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
    u32 f0 = (h0) | (h1 << 26);
    u32 f1 = (h1 >> 6) | (h2 << 20);
    u32 f2 = (h2 >> 12) | (h3 << 14);
    u32 f3 = (h3 >> 18) | (h4 << 8);
    unsigned long long f;
    f = (unsigned long long)f0 + st->pad[0]; f0 = (u32)f;
    f = (unsigned long long)f1 + st->pad[1] + (f >> 32); f1 = (u32)f;
    f = (unsigned long long)f2 + st->pad[2] + (f >> 32); f2 = (u32)f;
    f = (unsigned long long)f3 + st->pad[3] + (f >> 32); f3 = (u32)f;
    wc_wr32(mac+0, f0); wc_wr32(mac+4, f1); wc_wr32(mac+8, f2); wc_wr32(mac+12, f3);
    secure_zero(st, sizeof *st);
}
static int wc_ct_eq16(const u8 a[16], const u8 b[16]){
    unsigned diff = 0;
    for (int i = 0; i < 16; i++) diff |= (unsigned)(a[i] ^ b[i]);
    return diff == 0;
}
static void wc_aead_tag(u8 tag[16], const u8* aad, unsigned long alen,
                        const u8* ct, unsigned long clen,
                        const u8 key[32], const u8 nonce[12]){
    u8 otk[64]; wc_chacha_block(otk, key, nonce, 0);
    wc_p1305_t st; wc_p1305_init(&st, otk);
    static const u8 z[16] = {0};
    if (alen){ wc_p1305_update(&st, aad, alen); if (alen & 15) wc_p1305_update(&st, z, 16 - (alen & 15)); }
    if (clen){ wc_p1305_update(&st, ct, clen); if (clen & 15) wc_p1305_update(&st, z, 16 - (clen & 15)); }
    u8 lens[16]; wc_wr64(lens, alen); wc_wr64(lens + 8, clen);
    wc_p1305_update(&st, lens, 16);
    wc_p1305_finish(&st, tag);
    secure_zero(otk, sizeof otk);
}
static void wc_aead_enc(u8* ct, u8 tag[16], const u8* pt, unsigned long len,
                        const u8* aad, unsigned long alen, const u8 key[32], const u8 nonce[12]){
    wc_chacha_xor(ct, pt, len, key, nonce, 1);
    wc_aead_tag(tag, aad, alen, ct, len, key, nonce);
}
static int wc_aead_dec(u8* pt, const u8* ct, unsigned long len, const u8 tag[16],
                       const u8* aad, unsigned long alen, const u8 key[32], const u8 nonce[12]){
    u8 want[16];
    wc_aead_tag(want, aad, alen, ct, len, key, nonce);
    int ok = wc_ct_eq16(want, tag);
    secure_zero(want, sizeof want);
    if (!ok) return 0;
    wc_chacha_xor(pt, ct, len, key, nonce, 1);
    return 1;
}
/* Domain-separated SHA-512 KDF for BMCWENC2 (16-byte salt, full passphrase). */
static void wc_derive_v2(const char* pass, long passlen, const u8 salt[WC_SALT2],
                         u32 iters, u8 key[32]){
    static const char DOM[] = "BMCWENC2-KDF-v1";
    long n = passlen < 0 ? 0 : passlen;
    long need = (long)(sizeof DOM - 1) + n + WC_SALT2;
    u8 stackbuf[512 + 64], d[64];
    u8* buf = (need <= (long)sizeof stackbuf) ? stackbuf : (u8*)malloc((size_t)need);
    if (!buf){ memset(key, 0, 32); return; }
    memcpy(buf, DOM, sizeof DOM - 1);
    if (n) memcpy(buf + (sizeof DOM - 1), pass, (size_t)n);
    memcpy(buf + (sizeof DOM - 1) + n, salt, WC_SALT2);
    sha512_full(d, buf, need);
    for (u32 i = 0; i + 1 < iters; i++) sha512_full(d, d, 64);
    memcpy(key, d, 32);
    secure_zero(buf, (size_t)need);
    secure_zero(d, sizeof d);
    if (buf != stackbuf) free(buf);
}

/* Core's BytesToKeySHA512AES: SHA512(pass||salt), then SHA512 iters-1 more
 * times; key=buf[0:32], iv=buf[32:48]. Exposed for the differential test. */
/* ---------------------------------------------------------------- WAL-7
 * (audit 2026-09-03) The passphrase was truncated to 96 bytes before the
 * first hash -- a bound chosen only to fit the 128-byte STATIC scratch that
 * used to live here, not anything about the KDF. Core's
 * CCrypter::BytesToKeySHA512AES hashes the whole SecureString.
 *
 * The consequence was silent and total: with a 96-byte prefix in common,
 * "aaa...a" + "secret" and "aaa...a" + "wrong" derived the SAME key, so both
 * unlocked the wallet. Every byte of a diceware or hex passphrase past the
 * 96th contributed nothing, and the operator was never told.
 *
 * The scratch is now sized to the passphrase: the stack for anything
 * ordinary, the heap beyond that, and wiped either way.
 *
 * COMPATIBILITY. Hashing the full passphrase changes the derived key for any
 * passphrase LONGER than 96 bytes -- which would make a wallet encrypted
 * under one impossible to open. wcrypt_open therefore retries with the old
 * truncating derivation when the modern one fails and the passphrase is long
 * enough for it to matter, so such a wallet still opens (with a warning to
 * re-encrypt). Anything 96 bytes or shorter derives bit-for-bit as before,
 * so no existing wallet changes behaviour at all.
 */
#define WC_STACK_PASS 512

static void wc_derive_n(const char* pass, long passlen, const u8 salt[WC_SALT],
                        u32 iters, u8 key[32], u8 iv[16]){
    u8 stackbuf[WC_STACK_PASS + WC_SALT];
    u8 d[64];
    u8* buf = stackbuf;
    long n = passlen < 0 ? 0 : passlen;
    long need = n + WC_SALT;

    if (need > (long)sizeof stackbuf){
        buf = (u8*)malloc((size_t)need);
        if (!buf){
            /* Cannot derive. Produce a key that opens nothing rather than one
             * derived from a silently shortened passphrase: a wrong key is a
             * failed unlock, a truncated one is the bug this fixes. */
            memset(key, 0, 32); memset(iv, 0, 16);
            return;
        }
    }
    memcpy(buf, pass, (size_t)n);
    memcpy(buf + n, salt, WC_SALT);
    sha512_full(d, buf, need);
    for (u32 i = 0; i + 1 < iters; i++) sha512_full(d, d, 64);
    memcpy(key, d, 32);
    memcpy(iv, d + 32, 16);

    /* WAL-3 (audit 2026-09-03): the scratch used to be STATIC, so the
     * passphrase and salt stayed in .bss for the life of the process --
     * including after walletlock had zeroed the seed and the operator
     * believed nothing sensitive was resident. `d` is the derived key and iv,
     * equally worth clearing once copied out.
     *
     * secure_zero, not memset: both are dead afterwards, so a plain memset is
     * exactly the store an optimiser is allowed to delete. */
    secure_zero(buf, (size_t)need);
    secure_zero(d, sizeof d);
    if (buf != stackbuf) free(buf);
}

/* Core's BytesToKeySHA512AES: SHA512(pass||salt), then SHA512 iters-1 more
 * times; key=buf[0:32], iv=buf[32:48]. Exposed for the differential test. */
void wcrypt_derive(const char* pass, long passlen, const u8 salt[WC_SALT],
                   u32 iters, u8 key[32], u8 iv[16]){
    wc_derive_n(pass, passlen, salt, iters, key, iv);
}

/* The PRE-WAL-7 derivation, kept only so a wallet encrypted under a
 * passphrase longer than 96 bytes can still be opened. Never used to
 * ENCRYPT. */
void wcrypt_derive_legacy96(const char* pass, long passlen, const u8 salt[WC_SALT],
                            u32 iters, u8 key[32], u8 iv[16]){
    long n = passlen;
    if (n > 96) n = 96;
    wc_derive_n(pass, n, salt, iters, key, iv);
}

static int wc_rand(u8* out, long n){
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    long got = 0;
    while (got < n){ long r = read(fd, out + got, n - got); if (r <= 0){ close(fd); return 0; } got += r; }
    close(fd);
    return 1;
}

/* Build the encrypted container for `seed` (its bytes -- the mnemonic
 * string) under `pass`. Returns bytes written, or -1. */
long wcrypt_seal(const char* pass, long passlen, const u8* seed, long seedlen,
                 u8* out, long cap){
    u8 salt[WC_SALT], mk[WC_MKLEN], seed_iv[16];
    if (!wc_rand(salt, WC_SALT) || !wc_rand(mk, WC_MKLEN) || !wc_rand(seed_iv, 16)) return -1;
    u8 kek[32], kek_iv[16];
    wcrypt_derive(pass, passlen, salt, WC_ITERS, kek, kek_iv);

    /* CRY-3 (audit 2026-10-23): the wipe at the end was a plain memset of
     * dead locals, which gcc -O2 deletes, and the early returns skipped it.
     * Every exit now goes through wc_seal_wipe. */
#define wc_seal_wipe() do { secure_zero(mk, sizeof mk); secure_zero(kek, sizeof kek); \
                            secure_zero(kek_iv, sizeof kek_iv); } while (0)
    static u8 wrapped[64];
    long wl = aes256_cbc_encrypt(kek, kek_iv, mk, WC_MKLEN, wrapped, sizeof wrapped);
    if (wl < 0){ wc_seal_wipe(); return -1; }
    static u8 seedct[4096];
    long sl = aes256_cbc_encrypt(mk, seed_iv, seed, seedlen, seedct, sizeof seedct);
    wc_seal_wipe();
#undef wc_seal_wipe
    if (sl < 0) return -1;

    u8* p = out;
    long need = 8 + WC_SALT + 4 + 2 + wl + 16 + 4 + sl + 32;
    if (cap < need) return -1;
    memcpy(p, WC_MAGIC, 8); p += 8;
    memcpy(p, salt, WC_SALT); p += WC_SALT;
    u32 it = WC_ITERS; memcpy(p, &it, 4); p += 4;
    unsigned short wl16 = (unsigned short)wl; memcpy(p, &wl16, 2); p += 2;
    memcpy(p, wrapped, wl); p += wl;
    memcpy(p, seed_iv, 16); p += 16;
    u32 sl32 = (u32)sl; memcpy(p, &sl32, 4); p += 4;
    memcpy(p, seedct, sl); p += sl;
    sha256_full(p, out, (unsigned long)(p - out)); p += 32;
    return p - out;
}

/* ---- BMCWENC2 (v0.3.0 AEAD) container layout -------------------------------
 *   "BMCWENC2" (8) | salt[16] | u32 iters | mk_nonce[12] | wrapped_mk[32]
 *   | mk_tag[16] | seed_nonce[12] | u32 seed_ct_len | seed_ct[sl] | seed_tag[16]
 *   | sha256(all preceding)[32]
 * Both AEAD operations authenticate the header bytes as AAD:
 *   mk_tag   authenticates blob[0..40)   (magic + salt + iters + mk_nonce)
 *   seed_tag authenticates blob[0..8) || seed_nonce || sl (domain + nonce + len)
 */
#define WC2_HDR_MK_AAD  (8 + WC_SALT2 + 4 + WC_NONCE2)               /* 40 */
#define WC2_MIN_LEN     (WC2_HDR_MK_AAD + WC_MKLEN + WC_TAG2 + WC_NONCE2 + 4 + WC_TAG2 + 32) /* 152 */

long wcrypt_seal_aead(const char* pass, long passlen, const u8* seed, long seedlen,
                      u8* out, long cap){
    if (!pass || !seed || seedlen < 0 || seedlen > 4096 || !out) return -1;
    long need = WC2_MIN_LEN + seedlen;
    if (cap < need) return -1;
    u8 salt[WC_SALT2], mk[WC_MKLEN], mk_nonce[WC_NONCE2], seed_nonce[WC_NONCE2];
    if (!wc_rand(salt, WC_SALT2) || !wc_rand(mk, WC_MKLEN) ||
        !wc_rand(mk_nonce, WC_NONCE2) || !wc_rand(seed_nonce, WC_NONCE2)){
        secure_zero(mk, sizeof mk); return -1;
    }
    u8 kek[32];
    wc_derive_v2(pass, passlen, salt, WC_ITERS2, kek);

    u8* p = out;
    memcpy(p, WC_MAGIC2, 8); p += 8;
    memcpy(p, salt, WC_SALT2); p += WC_SALT2;
    u32 it = WC_ITERS2; memcpy(p, &it, 4); p += 4;
    memcpy(p, mk_nonce, WC_NONCE2); p += WC_NONCE2;
    u8* wmk = p; p += WC_MKLEN;
    u8* mkt = p; p += WC_TAG2;
    wc_aead_enc(wmk, mkt, mk, WC_MKLEN, out, WC2_HDR_MK_AAD, kek, mk_nonce);
    secure_zero(kek, sizeof kek);

    memcpy(p, seed_nonce, WC_NONCE2); p += WC_NONCE2;
    u32 sl32 = (u32)seedlen; memcpy(p, &sl32, 4); p += 4;
    u8* sct = p; p += seedlen;
    u8* stg = p; p += WC_TAG2;
    u8 saad[8 + WC_NONCE2 + 4];
    memcpy(saad, WC_MAGIC2, 8); memcpy(saad + 8, seed_nonce, WC_NONCE2); memcpy(saad + 20, &sl32, 4);
    wc_aead_enc(sct, stg, seed, (unsigned long)seedlen, saad, sizeof saad, mk, seed_nonce);
    secure_zero(mk, sizeof mk);

    sha256_full(p, out, (unsigned long)(p - out)); p += 32;
    return p - out;
}

/* ---- BMCWENC3 (v0.5.0 Argon2id + AEAD) container layout --------------------
 *   "BMCWENC3" (8) | salt[16] | u32 mem_kib | u32 time_cost | u32 lanes
 *   | mk_nonce[12] | wrapped_mk[32] | mk_tag[16] | seed_nonce[12]
 *   | u32 seed_ct_len | seed_ct[sl] | seed_tag[16] | sha256(all preceding)[32]
 */
#define WC3_HDR_MK_AAD  (8 + WC_SALT2 + 12 + WC_NONCE2)              /* 48 */
#define WC3_MIN_LEN     (WC3_HDR_MK_AAD + WC_MKLEN + WC_TAG2 + WC_NONCE2 + 4 + WC_TAG2 + 32) /* 160 */

long wcrypt_seal_argon2id_params(const char* pass, long passlen, const u8* seed, long seedlen,
                                 u32 mem_kib, u32 t_cost, u32 lanes,
                                 u8* out, long cap){
    if (!pass || !seed || seedlen < 0 || seedlen > 4096 || !out) return -1;
    if (mem_kib < 8u * lanes || mem_kib > WC_A2_MEM_MAX || t_cost < 1u || t_cost > WC_A2_TIME_MAX || lanes < 1u || lanes > 16u)
        return -1;
    long need = WC3_MIN_LEN + seedlen;
    if (cap < need) return -1;
    u8 salt[WC_SALT2], mk[WC_MKLEN] = {0}, mk_nonce[WC_NONCE2], seed_nonce[WC_NONCE2], kek[32] = {0};
    bmc_secmem_lock(mk, sizeof mk);
    bmc_secmem_lock(kek, sizeof kek);
    if (!wc_rand(salt, WC_SALT2) || !wc_rand(mk, WC_MKLEN) ||
        !wc_rand(mk_nonce, WC_NONCE2) || !wc_rand(seed_nonce, WC_NONCE2)){
        bmc_secmem_unlock_zero(mk, sizeof mk);
        bmc_secmem_unlock_zero(kek, sizeof kek);
        return -1;
    }
    if (bmc_argon2id(pass, passlen > 0 ? (size_t)passlen : 0u, salt, WC_SALT2,
                     t_cost, mem_kib, lanes, kek, sizeof kek) != 0){
        bmc_secmem_unlock_zero(mk, sizeof mk);
        bmc_secmem_unlock_zero(kek, sizeof kek);
        return -1;
    }

    u8* p = out;
    memcpy(p, WC_MAGIC3, 8); p += 8;
    memcpy(p, salt, WC_SALT2); p += WC_SALT2;
    wc_wr32(p, mem_kib); p += 4;
    wc_wr32(p, t_cost);  p += 4;
    wc_wr32(p, lanes);   p += 4;
    memcpy(p, mk_nonce, WC_NONCE2); p += WC_NONCE2;
    u8* wmk = p; p += WC_MKLEN;
    u8* mkt = p; p += WC_TAG2;
    wc_aead_enc(wmk, mkt, mk, WC_MKLEN, out, WC3_HDR_MK_AAD, kek, mk_nonce);
    bmc_secmem_unlock_zero(kek, sizeof kek);

    memcpy(p, seed_nonce, WC_NONCE2); p += WC_NONCE2;
    u32 sl32 = (u32)seedlen; memcpy(p, &sl32, 4); p += 4;
    u8* sct = p; p += seedlen;
    u8* stg = p; p += WC_TAG2;
    u8 saad[8 + WC_NONCE2 + 4];
    memcpy(saad, WC_MAGIC3, 8); memcpy(saad + 8, seed_nonce, WC_NONCE2); memcpy(saad + 20, &sl32, 4);
    wc_aead_enc(sct, stg, seed, (unsigned long)seedlen, saad, sizeof saad, mk, seed_nonce);
    bmc_secmem_unlock_zero(mk, sizeof mk);

    sha256_full(p, out, (unsigned long)(p - out)); p += 32;
    return p - out;
}

long wcrypt_seal_argon2id(const char* pass, long passlen, const u8* seed, long seedlen,
                          u8* out, long cap){
    return wcrypt_seal_argon2id_params(pass, passlen, seed, seedlen,
                                       WC_A2_MEM_KIB, WC_A2_TIME, WC_A2_LANES, out, cap);
}

int wcrypt_format_version(const u8* blob, long len){
    if (!blob || len < 8) return 0;
    if (memcmp(blob, WC_MAGIC3, 8) == 0 && len >= WC3_MIN_LEN){
        u8 want[32]; sha256_full(want, blob, (unsigned long)(len - 32));
        return memcmp(want, blob + len - 32, 32) == 0 ? 3 : 0;
    }
    if (memcmp(blob, WC_MAGIC2, 8) == 0 && len >= WC2_MIN_LEN){
        u8 want[32]; sha256_full(want, blob, (unsigned long)(len - 32));
        return memcmp(want, blob + len - 32, 32) == 0 ? 2 : 0;
    }
    if (memcmp(blob, WC_MAGIC, 8) == 0 && len >= 8 + WC_SALT + 4 + 2 + 16 + 4 + 32){
        u8 want[32]; sha256_full(want, blob, (unsigned long)(len - 32));
        return memcmp(want, blob + len - 32, 32) == 0 ? 1 : 0;
    }
    return 0;
}

/* Is this blob our encrypted container (v1 CBC or v2 AEAD)? */
int wcrypt_is_encrypted(const u8* blob, long len){
    return wcrypt_format_version(blob, len) != 0;
}

/* ---------------------------------------------------------------- CRY-5
 * (audit 2026-10-23) wcrypt_open and wcrypt_rewrap each parsed the container
 * by hand, and only wcrypt_open applied the WAL-16 bound on the stored KDF
 * count (and checked that the seed ciphertext fits inside the blob). A
 * tampered container with iters = 0xffffffff therefore still wedged the RPC
 * thread for hours through walletpassphrasechange, and rewrap read sl and
 * the seed ciphertext without checking either against the blob's length.
 * Both now go through this one parser, with the same bounds. Returns 1, or
 * 0 for a malformed or out-of-bounds container. */
typedef struct {
    const u8* salt;        /* WC_SALT bytes */
    u32 iters;
    unsigned short wl;     /* wrapped master key length, 1..64 */
    const u8* wrapped;
    const u8* seed_iv;     /* 16 bytes */
    u32 sl;
    const u8* seedct;
} wc_container_t;

static int wc_parse(const u8* blob, long len, wc_container_t* c){
    if (!wcrypt_is_encrypted(blob, len)) return 0;
    const u8* end = blob + len - 32;          /* the checksum follows the body */
    const u8* p = blob + 8;
    c->salt = p; p += WC_SALT;
    memcpy(&c->iters, p, 4); p += 4;
    memcpy(&c->wl, p, 2); p += 2;
    if (c->wl == 0 || c->wl > 64 || (long)(end - p) < (long)c->wl + 16 + 4) return 0;
    c->wrapped = p; p += c->wl;
    c->seed_iv = p; p += 16;
    memcpy(&c->sl, p, 4); p += 4;
    if ((unsigned long)(end - p) < (unsigned long)c->sl) return 0;
    c->seedct = p;

    /* WAL-16 (audit 2026-09-03): `iters` comes straight out of the FILE. An
     * attacker with write access to bmcwallet.enc could set it to 0xffffffff
     * and the next walletpassphrase would spin ~4e9 SHA-512 rounds -- hours,
     * on the RPC thread, wedging every other command behind the exec lock.
     * Core stores nDeriveIterations unchecked too, so the DoS is shared, but
     * nothing forces us to inherit it. 10 million is ~100x the container's
     * own WC_ITERS and still a fraction of a second.
     *
     * A container written with a larger count is refused rather than
     * silently downgraded: deriving with a DIFFERENT count than the file
     * states would produce the wrong key and report it as a wrong
     * passphrase, which is a far more confusing failure than saying so. */
    if (c->iters == 0 || c->iters > WC_ITERS_MAX){
        fprintf(stderr,
            "[wallet]  refusing this container: it states %u KDF iterations, outside the\n"
            "[wallet]           accepted range 1..%u. A tampered file can make unlocking\n"
            "[wallet]           spin for hours; if this container is genuine, re-encrypt it\n"
            "[wallet]           with a build that wrote a sane count.\n",
            (unsigned)c->iters, (unsigned)WC_ITERS_MAX);
        return 0;
    }
    return 1;
}

/* Recover the seed bytes from a v1 (BMCWENC1) or v2 AEAD (BMCWENC2) container.
 * Returns seed length, 0 = wrong passphrase or auth tag failure, -1 = malformed. */
long wcrypt_open(const char* pass, long passlen, const u8* blob, long len,
                 u8* seed_out, long cap){
    int ver = wcrypt_format_version(blob, len);
    if (ver == 3){
        const u8* salt = blob + 8;
        u32 mem_kib = wc_rd32(blob + 24);
        u32 t_cost  = wc_rd32(blob + 28);
        u32 lanes   = wc_rd32(blob + 32);
        if (lanes < 1u || lanes > 16u || mem_kib < 8u * lanes || mem_kib > WC_A2_MEM_MAX || t_cost < 1u || t_cost > WC_A2_TIME_MAX)
            return -1;
        const u8* mk_nonce = blob + 36;
        const u8* wmk = blob + WC3_HDR_MK_AAD;
        const u8* mkt = wmk + WC_MKLEN;
        const u8* seed_nonce = mkt + WC_TAG2;
        u32 sl = 0; memcpy(&sl, seed_nonce + WC_NONCE2, 4);
        if ((long)sl + WC3_MIN_LEN != len || (long)sl > cap) return -1;
        const u8* sct = seed_nonce + WC_NONCE2 + 4;
        const u8* stg = sct + sl;

        u8 kek[32] = {0}, mk[WC_MKLEN] = {0};
        bmc_secmem_lock(kek, sizeof kek);
        bmc_secmem_lock(mk, sizeof mk);
        if (bmc_argon2id(pass, passlen > 0 ? (size_t)passlen : 0u, salt, WC_SALT2,
                         t_cost, mem_kib, lanes, kek, sizeof kek) != 0){
            bmc_secmem_unlock_zero(kek, sizeof kek);
            bmc_secmem_unlock_zero(mk, sizeof mk);
            return -1;
        }
        int ok1 = wc_aead_dec(mk, wmk, WC_MKLEN, mkt, blob, WC3_HDR_MK_AAD, kek, mk_nonce);
        bmc_secmem_unlock_zero(kek, sizeof kek);
        if (!ok1){ bmc_secmem_unlock_zero(mk, sizeof mk); return 0; }

        u8 saad[8 + WC_NONCE2 + 4];
        memcpy(saad, WC_MAGIC3, 8); memcpy(saad + 8, seed_nonce, WC_NONCE2); memcpy(saad + 20, &sl, 4);
        int ok2 = wc_aead_dec(seed_out, sct, sl, stg, saad, sizeof saad, mk, seed_nonce);
        bmc_secmem_unlock_zero(mk, sizeof mk);
        if (!ok2){ secure_zero(seed_out, sl); return 0; }
        return (long)sl;
    }
    if (ver == 2){
        const u8* salt = blob + 8;
        u32 iters = 0; memcpy(&iters, blob + 8 + WC_SALT2, 4);
        if (iters == 0 || iters > WC_ITERS_MAX) return -1;
        const u8* mk_nonce = blob + 8 + WC_SALT2 + 4;
        const u8* wmk = blob + WC2_HDR_MK_AAD;
        const u8* mkt = wmk + WC_MKLEN;
        const u8* seed_nonce = mkt + WC_TAG2;
        u32 sl = 0; memcpy(&sl, seed_nonce + WC_NONCE2, 4);
        if ((long)sl + WC2_MIN_LEN != len || (long)sl > cap) return -1;
        const u8* sct = seed_nonce + WC_NONCE2 + 4;
        const u8* stg = sct + sl;

        u8 kek[32] = {0}, mk[WC_MKLEN] = {0};
        wc_derive_v2(pass, passlen, salt, iters, kek);
        int ok1 = wc_aead_dec(mk, wmk, WC_MKLEN, mkt, blob, WC2_HDR_MK_AAD, kek, mk_nonce);
        secure_zero(kek, sizeof kek);
        if (!ok1){ secure_zero(mk, sizeof mk); return 0; }

        u8 saad[8 + WC_NONCE2 + 4];
        memcpy(saad, WC_MAGIC2, 8); memcpy(saad + 8, seed_nonce, WC_NONCE2); memcpy(saad + 20, &sl, 4);
        int ok2 = wc_aead_dec(seed_out, sct, sl, stg, saad, sizeof saad, mk, seed_nonce);
        secure_zero(mk, sizeof mk);
        if (!ok2){ secure_zero(seed_out, sl); return 0; }
        return (long)sl;
    }
    if (ver != 1) return -1;
    wc_container_t c;
    if (!wc_parse(blob, len, &c)) return -1;
    const u8* salt = c.salt; u32 iters = c.iters; unsigned short wl = c.wl;
    const u8* wrapped = c.wrapped; const u8* seed_iv = c.seed_iv;
    u32 sl = c.sl; const u8* seedct = c.seedct;

    u8 kek[32], kek_iv[16];
    wcrypt_derive(pass, passlen, salt, iters, kek, kek_iv);
    u8 mk[64];
    long mkl = aes256_cbc_decrypt(kek, kek_iv, wrapped, wl, mk, sizeof mk);
    secure_zero(kek, sizeof kek); secure_zero(kek_iv, sizeof kek_iv);
    if (mkl != WC_MKLEN && passlen > 96){
        /* WAL-7 compatibility: this container may have been written before
         * the truncation was fixed, in which case its key came from the first
         * 96 bytes only. Retry that derivation so the wallet still opens --
         * and say so, because the fix does not reach a container until it is
         * re-encrypted.
         *
         * Only for passlen > 96: at or below it the two derivations are
         * identical, so a failure there is simply a wrong passphrase and
         * retrying would be pointless work on every bad attempt. */
        secure_zero(mk, sizeof mk);
        wcrypt_derive_legacy96(pass, passlen, salt, iters, kek, kek_iv);
        mkl = aes256_cbc_decrypt(kek, kek_iv, wrapped, wl, mk, sizeof mk);
        secure_zero(kek, sizeof kek); secure_zero(kek_iv, sizeof kek_iv);
        if (mkl == WC_MKLEN)
            fprintf(stderr,
                "[wallet]  WARNING: this wallet's key was derived from only the first 96 bytes\n"
                "[wallet]           of the passphrase (a pre-WAL-7 container). Everything past\n"
                "[wallet]           the 96th byte is currently ignored. Re-encrypt the wallet to\n"
                "[wallet]           use the whole passphrase.\n");
    }
    if (mkl != WC_MKLEN){ secure_zero(mk, sizeof mk); return 0; }   /* wrong passphrase: pad check failed */
    long out = aes256_cbc_decrypt(mk, seed_iv, seedct, sl, seed_out, cap);
    secure_zero(mk, sizeof mk);
    if (out < 0) return 0;   /* master key wrong (shouldn't happen if wrap decrypted) */
    return out;
}

/* Re-wrap under a new passphrase (preserves v1 seed ciphertext for v1 inputs,
 * or rewraps v2 AEAD master key cleanly without re-encrypting v2 seed). */
long wcrypt_rewrap(const char* oldp, long oldlen, const char* newp, long newlen,
                   const u8* blob, long len, u8* out, long cap){
    int ver = wcrypt_format_version(blob, len);
    if (ver == 2){
        if (cap < len) return -1;
        const u8* salt = blob + 8;
        u32 iters = 0; memcpy(&iters, blob + 8 + WC_SALT2, 4);
        if (iters == 0 || iters > WC_ITERS_MAX) return -1;
        const u8* mk_nonce = blob + 8 + WC_SALT2 + 4;
        const u8* wmk = blob + WC2_HDR_MK_AAD;
        const u8* mkt = wmk + WC_MKLEN;
        const u8* seed_part = mkt + WC_TAG2;
        long seed_part_len = (len - 32) - (long)(seed_part - blob);
        if (seed_part_len < WC_NONCE2 + 4 + WC_TAG2) return -1;

        u8 kek[32] = {0}, mk[WC_MKLEN] = {0};
        wc_derive_v2(oldp, oldlen, salt, iters, kek);
        int ok = wc_aead_dec(mk, wmk, WC_MKLEN, mkt, blob, WC2_HDR_MK_AAD, kek, mk_nonce);
        secure_zero(kek, sizeof kek);
        if (!ok){ secure_zero(mk, sizeof mk); return 0; }

        u8 nsalt[WC_SALT2], nnonce[WC_NONCE2], nkek[32];
        if (!wc_rand(nsalt, WC_SALT2) || !wc_rand(nnonce, WC_NONCE2)){
            secure_zero(mk, sizeof mk); return -1;
        }
        wc_derive_v2(newp, newlen, nsalt, WC_ITERS2, nkek);
        u8* p = out;
        memcpy(p, WC_MAGIC2, 8); p += 8;
        memcpy(p, nsalt, WC_SALT2); p += WC_SALT2;
        u32 nit = WC_ITERS2; memcpy(p, &nit, 4); p += 4;
        memcpy(p, nnonce, WC_NONCE2); p += WC_NONCE2;
        wc_aead_enc(p, p + WC_MKLEN, mk, WC_MKLEN, out, WC2_HDR_MK_AAD, nkek, nnonce);
        secure_zero(mk, sizeof mk); secure_zero(nkek, sizeof nkek);
        p += WC_MKLEN + WC_TAG2;
        memcpy(p, seed_part, (size_t)seed_part_len); p += seed_part_len;
        sha256_full(p, out, (unsigned long)(p - out)); p += 32;
        return p - out;
    }
    if (ver != 1) return -1;
    wc_container_t c;
    if (!wc_parse(blob, len, &c)) return -1;      /* CRY-5: the same bounds as wcrypt_open */
    /* recover the master key via the old passphrase */
    u8 kek[32], kek_iv[16];
    wcrypt_derive(oldp, oldlen, c.salt, c.iters, kek, kek_iv);
    u8 mk[64];
    long mkl = aes256_cbc_decrypt(kek, kek_iv, c.wrapped, c.wl, mk, sizeof mk);
    secure_zero(kek, sizeof kek); secure_zero(kek_iv, sizeof kek_iv);
    if (mkl != WC_MKLEN){ secure_zero(mk, sizeof mk); return 0; }

    /* new salt + new wrap; seed_iv and seed ct copied verbatim */
    const u8* seed_iv = c.seed_iv;
    u32 sl = c.sl;
    const u8* seedct = c.seedct;

    u8 nsalt[WC_SALT]; if (!wc_rand(nsalt, WC_SALT)){ secure_zero(mk, sizeof mk); return -1; }
    u8 nkek[32], nkek_iv[16];
    wcrypt_derive(newp, newlen, nsalt, WC_ITERS, nkek, nkek_iv);
    static u8 nwrap[64];
    long nwl = aes256_cbc_encrypt(nkek, nkek_iv, mk, WC_MKLEN, nwrap, sizeof nwrap);
    secure_zero(mk, sizeof mk); secure_zero(nkek, sizeof nkek); secure_zero(nkek_iv, sizeof nkek_iv);
    if (nwl < 0) return -1;

    long need = 8 + WC_SALT + 4 + 2 + nwl + 16 + 4 + sl + 32;
    if (cap < need) return -1;
    u8* q = out;
    memcpy(q, WC_MAGIC, 8); q += 8;
    memcpy(q, nsalt, WC_SALT); q += WC_SALT;
    u32 it = WC_ITERS; memcpy(q, &it, 4); q += 4;
    unsigned short nwl16 = (unsigned short)nwl; memcpy(q, &nwl16, 2); q += 2;
    memcpy(q, nwrap, nwl); q += nwl;
    memcpy(q, seed_iv, 16); q += 16;
    memcpy(q, &sl, 4); q += 4;
    memcpy(q, seedct, sl); q += sl;
    sha256_full(q, out, (unsigned long)(q - out)); q += 32;
    return q - out;
}

/* Re-wrap OR upgrade any v1/v2 container into a fresh BMCWENC2 AEAD container. */
long wcrypt_rewrap_aead(const char* oldp, long oldlen, const char* newp, long newlen,
                        const u8* blob, long len, u8* out, long cap){
    int ver = wcrypt_format_version(blob, len);
    if (ver == 2) return wcrypt_rewrap(oldp, oldlen, newp, newlen, blob, len, out, cap);
    if (ver != 1 && ver != 3) return -1;
    u8 seed[4096];
    long sl = wcrypt_open(oldp, oldlen, blob, len, seed, sizeof seed);
    if (sl <= 0){ secure_zero(seed, sizeof seed); return sl; }
    long r = wcrypt_seal_aead(newp, newlen, seed, sl, out, cap);
    secure_zero(seed, sizeof seed);
    return r;
}

/* Re-wrap OR upgrade any v1/v2/v3 container into a fresh BMCWENC3 Argon2id+AEAD container. */
long wcrypt_rewrap_argon2id(const char* oldp, long oldlen, const char* newp, long newlen,
                            const u8* blob, long len, u8* out, long cap){
    int ver = wcrypt_format_version(blob, len);
    if (ver != 1 && ver != 2 && ver != 3) return -1;
    u8 seed[4096] = {0};
    bmc_secmem_lock(seed, sizeof seed);
    long sl = wcrypt_open(oldp, oldlen, blob, len, seed, sizeof seed);
    if (sl <= 0){ bmc_secmem_unlock_zero(seed, sizeof seed); return sl; }
    long r = wcrypt_seal_argon2id(newp, newlen, seed, sl, out, cap);
    bmc_secmem_unlock_zero(seed, sizeof seed);
    return r;
}
