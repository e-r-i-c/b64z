/* SPDX-License-Identifier: MIT */
#include "b64z.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static uint32_t rng = 12345;
static uint32_t rnd(void) { rng = rng * 1103515245u + 12345u; return rng >> 8; }

/* ---- Reference encoder: the format spec as code. A direct, whole-buffer
 * greedy parser with the format's constants written out, independent of the
 * library. Brute-force library output must match it byte for byte. */
static const char AB[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/* A bit writer: tokens are written as the format's bit patterns. */
struct bw { char *o; size_t len; uint32_t acc; unsigned bits; };
static void put(struct bw *w, uint32_t v, unsigned n)
{
    w->acc = w->acc << n | v; w->bits += n;
    while (w->bits >= 6) { w->bits -= 6; w->o[w->len++] = AB[w->acc >> w->bits]; w->acc &= (1u << w->bits) - 1; }
}
static void put_bytes(struct bw *w, const uint8_t *p, size_t n) { while (n--) put(w, *p++, 8); }
/* Literals, in tokens of at most 15 bytes. Each takes its largest multiple
 * of 3 bytes in one token if that is at least 9 (0101 then 00, 01 or 10
 * for 9, 12 or 15), then 2-byte tokens (00), then a 1-byte token (0100)
 * for a byte left over. */
static size_t ref_lits(char *o, const uint8_t *p, size_t n)
{
    struct bw w = { o, 0, 0, 0 };
    while (n) {
        size_t c = n < 15 ? n : 15, big = c / 3 * 3;
        n -= c;
        if (big >= 9) { put(&w, 0x5, 4); put(&w, (uint32_t)big / 3 - 3, 2); }
        else big = 0;
        put_bytes(&w, p, big); p += big; c -= big;
        for (; c >= 2; c -= 2, p += 2) { put(&w, 0, 2); put_bytes(&w, p, 2); }
        if (c) { put(&w, 0x4, 4); put_bytes(&w, p++, 1); }
    }
    return w.len;
}
/* A copy: 1 lll oooooooo for lengths 2..9, 0111 oooooooo for 10, and
 * 0110 oooooooo llllll for 11..74, with o = offset - 1. A repeat copy,
 * from the previous copy's offset, is 010111 llllll for 11..74; off 0
 * asks for one here. */
static size_t ref_copy(char *o, size_t len, size_t off)
{
    struct bw w = { o, 0, 0, 0 };
    if (!off) { put(&w, 0x17, 6); put(&w, (uint32_t)len - 11, 6); return w.len; }
    if (len <= 9)       { put(&w, 1, 1); put(&w, (uint32_t)len - 2, 3); }
    else if (len == 10) put(&w, 0x7, 4);
    else                put(&w, 0x6, 4);
    put(&w, (uint32_t)off - 1, 8);
    if (len >= 11) put(&w, (uint32_t)len - 11, 6);
    return w.len;
}
/* CRC-24/OpenPGP a bit at a time, the textbook way (RFC 4880 section 6.1). */
static uint32_t ref_crc_more(uint32_t c, const uint8_t *p, size_t n)
{
    while (n--) {
        c ^= (uint32_t)*p++ << 16;
        for (int k = 0; k < 8; k++) { c <<= 1; if (c & 0x1000000) c ^= 0x1864CFB; }
    }
    return c;
}
static uint32_t ref_crc(const uint8_t *p, size_t n)
{
    return ref_crc_more(0xB704CE, p, n);
}
/* The trailer for data p[0..n): '=', n in 5-bit groups, low first, with
 * bit 5 set on all but the last, then the CRC of the data and those
 * groups' symbol values in 4 symbols, high first. */
static size_t ref_trailer(char *o, const uint8_t *p, size_t n)
{
    uint64_t m = n;
    size_t   len = 0;
    uint32_t c = ref_crc(p, n);
    o[len++] = '=';
    do {
        uint8_t g = (uint8_t)(m % 32); m /= 32;
        if (m) g += 32;
        o[len++] = AB[g]; c = ref_crc_more(c, &g, 1);
    } while (m);
    o[len++] = AB[c >> 18]; o[len++] = AB[c >> 12 & 63]; o[len++] = AB[c >> 6 & 63]; o[len++] = AB[c & 63];
    return len;
}
/* Length-field symbols for n, by counting. */
static int ref_length_syms(uint64_t n)
{
    int k = 1;
    while (n >= 32) { n /= 32; k++; }
    return k;
}
/* One stream. At each position: the longest match within 256 back (the
 * nearest of equals), and the match at the previous copy's offset, which
 * starts as 1. The latter is a repeat copy if it is 11 bytes or more and
 * at least 2/3 as long as the longest (2 symbols against at most 3);
 * else it is copied normally if it is as long as the longest, keeping the
 * offset. A 2-byte copy is left as literals when 5, 7 or 10 literal bytes
 * are pending in the current 15-byte token. */
static size_t ref_encode(const uint8_t *s, size_t n, char *o)
{
    size_t i = 0, lit = 0, last = 1, len = 0;
    while (i < n) {
        size_t ml = n - i < 74 ? n - i : 74, mo = i < 256 ? i : 256, best = 0, boff = 0, rl = 0;
        size_t cl = 0, co = 0, pend = (i - lit) % 15;
        for (size_t off = 1; off <= mo && best < ml; off++) {
            size_t k = 0; while (k < ml && s[i + k] == s[i - off + k]) k++;
            if (k > best) { best = k; boff = off; }
        }
        if (last <= i) while (rl < ml && s[i + rl] == s[i - last + rl]) rl++;
        if (rl >= 11 && 3 * rl >= 2 * best) { cl = rl; co = 0; }
        else if (rl >= 2 && rl >= best)     { cl = rl; co = last; }
        else if (best >= 2)                 { cl = best; co = boff; }
        if (cl == 2 && (pend == 5 || pend == 7 || pend == 10)) cl = 0;
        if (cl) {
            len += ref_lits(o + len, s + lit, i - lit);
            len += ref_copy(o + len, cl, co);
            if (co) last = co;
            i += cl; lit = i;
        } else i++;
    }
    len += ref_lits(o + len, s + lit, n - lit);
    return len + ref_trailer(o + len, s, n);
}
/* Joined streams: s[0..n) split at cut[0..ncut), which rise to cut[ncut-1]
 * == n, each part a stream of its own, encoded as if alone. */
static size_t ref_encode_parts(const uint8_t *s, const size_t *cut, size_t ncut, char *o)
{
    size_t i = 0, len = 0;
    for (size_t c = 0; c < ncut; i = cut[c++])
        len += ref_encode(s + i, cut[c] - i, o + len);
    return len;
}

/* ---- Growable-in-place test sink with optional failure injection. */
struct sink { unsigned char *p; size_t len; int calls, fail_at, short_calls; };
static int empty_calls;      /* callbacks with no data: there must be none */
static int sink_put(struct sink *s, const void *d, size_t n)
{
    empty_calls += n == 0;
    if (++s->calls == s->fail_at) return 1;
    if (n < B64Z_ENC_OUT) s->short_calls++;
    memcpy(s->p + s->len, d, n); s->len += n;
    return 0;
}
static int sink_chars(void *ctx, const char *d, size_t n)    { return sink_put(ctx, d, n); }
static int sink_bytes(void *ctx, const uint8_t *d, size_t n) { return sink_put(ctx, d, n); }

#define BIG   70000
#define PARTS 8         /* most joined streams roundtrip() makes */
#define ELEN  (B64Z_MAX_ENCODED_LEN(BIG) + PARTS * B64Z_MAX_ENCODED_LEN(20))
static uint8_t src[BIG], dec[BIG];
static char    enc[ELEN], ref[ELEN], enc2[ELEN];

/* Does src[0..n) encode as the tokens tok, then its trailer? */
static int encodes_as(const void *s, size_t n, const char *tok)
{
    char   want[256], got[256];
    size_t wl = strlen(tok), gl;
    memcpy(want, tok, wl);
    wl += ref_trailer(want + wl, s, n);
    return b64z_encode(s, n, got, sizeof got, &gl) == B64Z_OK &&
           gl == wl && memcmp(got, want, wl) == 0;
}

/* Where the trailer of the single stream s[0..sl) starts: at its '='. */
static size_t body(const char *s, size_t sl)
{
    while (s[--sl] != '=')
        ;
    return sl;
}

/* Append the tokens tok to s[0..sl), then the trailer for want[0..n), the
 * bytes the whole stream should decode to. Returns the new length. To add
 * tokens to a finished stream, pass body() of it. Streams that must fail
 * before their trailer pass want = NULL, n = 0. */
static size_t append(char *s, size_t sl, const char *tok, const void *want, size_t n)
{
    size_t tl = strlen(tok);
    memcpy(s + sl, tok, tl);
    return sl + tl + ref_trailer(s + sl + tl, want, n);
}

/* Do the tokens tok, with a trailer for want[0..n), decode to it? */
static int decodes_to(const char *tok, const void *want, size_t n)
{
    char   s[256];
    size_t sl = append(s, 0, tok, want, n), len;
    return b64z_decode(s, sl, dec, sizeof dec, &len) == B64Z_OK &&
           len == n && memcmp(dec, want, n) == 0;
}

/* Encode src as joined streams, finishing at each of cut[0..ncut), in
 * random chunks of at most max bytes. Returns the encoded length. */
static size_t encode_parts(const size_t *cut, size_t ncut, size_t max, char *o)
{
    struct b64z_encoder e;
    struct sink s = { (unsigned char *)o, 0, 0, 0, 0 };
    size_t i = 0;
    b64z_encoder_init(&e, sink_chars, &s);
    for (size_t c = 0; c < ncut; c++) {
        for (size_t k; i < cut[c]; i += k) {
            k = rnd() % (max + 1); if (k > cut[c] - i) k = cut[c] - i;
            CHECK(b64z_encoder_write(&e, src + i, k) == B64Z_OK);
        }
        CHECK(b64z_encoder_finish(&e) == B64Z_OK);
    }
    return s.len;
}

/* Total encoded size of every roundtrip(), by the library and by the
 * reference, for the check that hash finders stay close to brute force. */
static size_t total_lib, total_ref;

static void roundtrip(size_t n)
{
    size_t elen, dlen, need, rlen = ref_encode(src, n, ref);

    /* One-shot. */
    CHECK(b64z_encode(src, n, NULL, 0, &need) == B64Z_E_SPACE);  /* never empty */
    CHECK(b64z_encode(src, n, enc, sizeof enc, &elen) == B64Z_OK);
    CHECK(elen == need);
    total_lib += elen;
    total_ref += rlen;
    if (!B64Z_HASH_BITS) CHECK(elen == rlen && memcmp(enc, ref, rlen) == 0);
    memcpy(ref, enc, elen); rlen = elen;  /* one-shot output is the reference below */
    CHECK(elen <= B64Z_MAX_ENCODED_LEN(n));
    CHECK(b64z_decoded_len(enc, elen, &dlen) == B64Z_OK && dlen == n);
    CHECK(b64z_decode(enc, elen, dec, n, &dlen) == B64Z_OK);
    CHECK(dlen == n && memcmp(src, dec, n) == 0);
    if (n) CHECK(b64z_decode(enc, elen, dec, n - 1, &dlen) == B64Z_E_SPACE && dlen == n);

    /* Streaming, random chunk sizes (often 0 or 1). */
    struct b64z_encoder e; struct b64z_decoder d;
    struct sink s = { (unsigned char *)enc, 0, 0, 0, 0 };
    size_t max = 1 + rnd() % 300;
    b64z_encoder_init(&e, sink_chars, &s);
    for (size_t i = 0, k; i < n; i += k) {
        k = rnd() % (max + 1); if (k > n - i) k = n - i;
        CHECK(b64z_encoder_write(&e, src + i, k) == B64Z_OK);
    }
    CHECK(b64z_encoder_finish(&e) == B64Z_OK);
    CHECK(s.len == rlen && memcmp(enc, ref, rlen) == 0);

    s = (struct sink){ dec, 0, 0, 0, 0 };
    b64z_decoder_init(&d, sink_bytes, &s);
    for (size_t i = 0, k; i < rlen; i += k) {
        k = rnd() % (max + 1); if (k > rlen - i) k = rlen - i;
        CHECK(b64z_decoder_write(&d, ref + i, k) == B64Z_OK);
    }
    CHECK(b64z_decoder_finish(&d) == B64Z_OK);
    CHECK(s.len == n && memcmp(src, dec, n) == 0);

    /* Joined streams: _finish at up to 7 random points (repeats make empty
     * streams) as well as at the end, writing on after each. Each part must
     * encode as it does on its own, so brute force matches the reference
     * and chunking doesn't matter, and the decoder must return every byte. */
    size_t cut[PARTS], ncut = 1 + rnd() % PARTS, bound = 0, jlen;
    for (size_t c = 0; c < ncut; c++) {
        size_t v = c + 1 < ncut ? rnd() % (n + 1) : n, j = c;
        for (; j > 0 && cut[j - 1] > v; j--) cut[j] = cut[j - 1];   /* sorted */
        cut[j] = v;
    }
    jlen = encode_parts(cut, ncut, max, enc);
    size_t olen = 0;
    for (size_t c = 0, i = 0, l; c < ncut; i = cut[c++], olen += l)
        CHECK(b64z_encode(src + i, cut[c] - i, enc2 + olen, sizeof enc2 - olen, &l) == B64Z_OK);
    CHECK(olen == jlen && memcmp(enc, enc2, jlen) == 0);
    if (!B64Z_HASH_BITS) CHECK(ref_encode_parts(src, cut, ncut, ref) == jlen && memcmp(enc, ref, jlen) == 0);
    for (size_t c = 0; c < ncut; c++) bound += B64Z_MAX_ENCODED_LEN(cut[c] - (c ? cut[c - 1] : 0));
    CHECK(jlen <= bound);
    s = (struct sink){ dec, 0, 0, 0, 0 };
    b64z_decoder_init(&d, sink_bytes, &s);
    for (size_t i = 0, k; i < jlen; i += k) {
        k = rnd() % (max + 1); if (k > jlen - i) k = jlen - i;
        CHECK(b64z_decoder_write(&d, enc + i, k) == B64Z_OK);
    }
    CHECK(b64z_decoder_finish(&d) == B64Z_OK);
    CHECK(s.len == n && memcmp(src, dec, n) == 0);
}

int main(void)
{
    char out[64];
    size_t len;

    printf("sizeof encoder %zu, decoder %zu\n",
           sizeof(struct b64z_encoder), sizeof(struct b64z_decoder));

    /* The version string and numbers must agree. */
    snprintf(out, sizeof out, "%d.%d.%d", B64Z_VERSION_MAJOR,
             B64Z_VERSION_MINOR, B64Z_VERSION_PATCH);
    CHECK(strcmp(out, B64Z_VERSION) == 0);
    CHECK(B64Z_VERSION_NUMBER == B64Z_VERSION_MAJOR * 10000 +
          B64Z_VERSION_MINOR * 100 + B64Z_VERSION_PATCH);

    /* The test's own CRC against the CRC-24/OpenPGP check value. */
    CHECK(ref_crc((const uint8_t *)"123456789", 9) == 0x21CF02);

    /* Hand-checked vectors against the spec, with trailers worked out
     * separately from both CRC implementations here. */
    b64z_encode(NULL, 0, out, sizeof out, &len);
    CHECK(len == 6 && memcmp(out, "=AYWnT", 6) == 0);    /* just the trailer */
    b64z_encode((const uint8_t *)"A", 1, out, sizeof out, &len);
    CHECK(len == 8 && memcmp(out, "RB=BW384", 8) == 0);  /* byte 0x41: 0100 01, 000001 */
    b64z_encode((const uint8_t *)"aaaaaaaaaaa", 11, out, sizeof out, &len);
    out[len] = 0;
    CHECK(strcmp(out, "RhcA=LIkuc") == 0); /* byte 'a', copy 10 @1: 0111 00 = 28, 0 */
    if (!B64Z_HASH_BITS) printf("finder: brute force\n");
    else printf("finder: hash chains, %d bits\n", B64Z_HASH_BITS);
    memset(src, 'a', 80);
    CHECK(encodes_as(src, 20, "RhXI"));    /* byte, repeat copy 19: 23, 19 - 11 */
    CHECK(encodes_as(src, 80, "RhX/sA"));  /* byte, repeat copy 74, copy 5 @1 (1 011 00) */
    CHECK(encodes_as(src, 13, "RhXB"));    /* byte, repeat copy 12 */
    CHECK(encodes_as(src, 12, "RhXA"));    /* byte, repeat copy 11, the shortest */
    CHECK(encodes_as(src, 3, "RhgA"));     /* byte, copy 2 @1: 1 000 00 = 32, 0 */

    /* Of equal matches, the one at the previous offset wins: "ac", "cc"
     * @1, "b", "ac" @5, "b", then "cb" matches both 2 and 5 back. */
    CHECK(encodes_as("acccbacbcb", 10, "GFjgARigERigE"));
    CHECK(encodes_as("\xff\x80", 2, "P+A")); /* 00 1111, 1111 10, 000000 */
    /* Ordinary copies of each kind, at offset 2 so the previous offset (1)
     * matches nothing: the pair "ab" ("GFi"), then a copy of the rest. */
    for (size_t k = 0; k < 76; k++) src[k] = k % 2 ? 'b' : 'a';
    CHECK(encodes_as(src, 4, "GFigB"));     /* copy 2 @2: 1 000 00 = 32, 1 */
    CHECK(encodes_as(src, 11, "GFi8B"));    /* copy 9 @2: 1 111 00 = 60, 1 */
    CHECK(encodes_as(src, 12, "GFicB"));    /* copy 10 @2: 0111 00 = 28, 1 */
    CHECK(encodes_as(src, 13, "GFiYBA"));   /* copy 11 @2: 0110 00, 1, 0 */
    CHECK(encodes_as(src, 76, "GFiYB/"));   /* copy 74 @2: 0110 00, 1, 63 */

    /* A repeat copy against a longer ordinary copy, at the boundary of
     * the cost rule. X (L bytes) at 0, its first r bytes and 'z' at 30, X
     * again at 60: there the previous offset, 30, matches r bytes and 60
     * matches L. 12 against 18 covers exactly 2/3 as many bytes per
     * symbol, so it is a repeat copy ("XB"); 11 against 17 is less, so the
     * ordinary copy wins ("Y7G"). Every finder from 4 bits up finds both,
     * as the reference does. */
    {
        static const size_t rl[2][2] = { { 12, 18 }, { 11, 17 } };
        for (size_t t = 0; t < 2; t++) {
            size_t r = rl[t][0], L = rl[t][1], n = 60 + L + 1, refl;
            for (size_t k = 0; k < n; k++) src[k] = (uint8_t)(0x80 + k);
            for (size_t k = 0; k < L; k++) src[k] = src[60 + k] = (uint8_t)('A' + k);
            for (size_t k = 0; k < r; k++) src[30 + k] = (uint8_t)('A' + k);
            src[30 + r] = 'z';
            refl = ref_encode(src, n, ref);
            CHECK(strstr(ref, t ? "Y7G" : "XB") != NULL);
            if (!B64Z_HASH_BITS || B64Z_HASH_BITS >= 4)
                CHECK(b64z_encode(src, n, enc, sizeof enc, &len) == B64Z_OK &&
                      len == refl && memcmp(enc, ref, refl) == 0);
        }
    }

    /* A 2-byte copy follows 2 to 10 pending literal bytes, except 5, 7
     * and 10: there the bytes stay literals. "ab" repeats after k bytes. */
    {
        static const uint8_t lits[10] = "abcdefghij";
        for (size_t k = 2; k <= 10; k++) {
            uint8_t in[12];
            char    want[32];
            size_t  wl;
            memcpy(in, lits, k);
            memcpy(in + k, "ab", 2);
            if (k == 5 || k == 7 || k == 10) {
                wl = ref_lits(want, in, k + 2);
            } else {                        /* 1 000 oo, oooooo: copy 2 @k */
                wl = ref_lits(want, in, k);
                want[wl++] = AB[32 | (k - 1) >> 6];
                want[wl++] = AB[(k - 1) & 63];
            }
            want[wl] = 0;
            CHECK(encodes_as(in, k + 2, want));
        }
    }

    /* A single byte with each value of its top 2 bits, i.e. each of the four
     * headers 16..19, and a byte pair with each of the 16 headers 0..15,
     * both ways. */
    {
        static const uint8_t byte[4] = { 0x00, 0x41, 0x9f, 0xff };
        static const char *const sym[4] = { "QA", "RB", "Sf", "T/" };
        for (int k = 0; k < 4; k++) {
            CHECK(encodes_as(&byte[k], 1, sym[k]));
            CHECK(decodes_to(sym[k], &byte[k], 1));
        }
        for (unsigned k = 0; k < 16; k++) {
            uint8_t pair[2] = { (uint8_t)(k << 4 | 0x9), 0xa5 };   /* 1001 10, 100101 */
            char    want[4] = { AB[k], AB[0x26], AB[0x25], 0 };
            CHECK(encodes_as(pair, 2, want));
            CHECK(decodes_to(want, pair, 2));
        }
    }
    /* The encoder never emits two single-byte tokens in a row (it would use a
     * pair), but they are valid and must decode. */
    CHECK(decodes_to("RBSfT/", "A\x9f\xff", 3));
    memset(src, 0, 64);
    b64z_encode(src, 64, out, sizeof out, &len);
    out[len] = 0;
    CHECK(strcmp(out, "QAX0=gCXjah") == 0);  /* byte 0, repeat copy 63: 23, 52; length 64 */

    /* Incompressible input of each length that picks a different first
     * literal token. */
    {
        static const struct { size_t n; char hdr; } lit[] = {
            { 3, 'A' }, { 8, 'A' }, { 9, 'U' }, { 11, 'U' }, { 12, 'V' },
            { 15, 'W' }, { 16, 'W' }, { 40, 'W' },
        };
        for (size_t k = 0; k < 40; k++) src[k] = (uint8_t)(k * 37 + 11);
        for (size_t k = 0; k < sizeof lit / sizeof *lit; k++) {
            CHECK(b64z_encode(src, lit[k].n, enc, sizeof enc, &len) == B64Z_OK);
            CHECK(enc[0] == lit[k].hdr);
        }
        /* 16 bytes: a 15-byte literal, 1 + 20 symbols, then one byte (16..19). */
        b64z_encode(src, 16, enc, sizeof enc, &len);
        CHECK(enc[21] >= 'Q' && enc[21] <= 'T' && enc[23] == '=');
    }

    /* A sample with long zero runs. */
    {
        static const uint8_t z[224] = {
            [0x40] = 0x60, [0x44] = 0xe0, [0x48] = 0x02, [0x49] = 0x40,
            [0x4c] = 0x0a, [0x4d] = 0x40, [0x55] = 0x38, [0x56] = 0x30,
            [0x57] = 0xb9, [0x59] = 0x1f, [0x5a] = 0xdf, [0x5b] = 0xc6,
            [0xb0] = 0x60, [0xb4] = 0x60, [0xb8] = 0x1a, [0xb9] = 0xc0,
            [0xbc] = 0x02, [0xbd] = 0x40, [0xc5] = 0x3d, [0xc6] = 0x30,
            [0xc7] = 0x3f, [0xc9] = 0x1f, [0xca] = 0xd7, [0xcb] = 0x46,
        };
        memcpy(src, z, sizeof z);
        roundtrip(sizeof z);
    }

    /* Every finder searches every position, so it indexes every position,
     * even inside a long stretch of repeat copies. Here, 375 bytes of
     * period 5 encode as 5 bytes, a copy of 74 and four repeat copies of
     * 74, the most they take. "cde" follows, matching only in that stretch,
     * 3 back, then bytes found nowhere. Every finder must find the match,
     * as the reference does. */
    {
        for (size_t k = 0; k < 375; k++) src[k] = (uint8_t)('a' + k % 5);
        memcpy(src + 375, "cde", 3);
        for (size_t k = 378; k < 440; k++) src[k] = (uint8_t)(0x80 + k % 64);
        size_t rl = ref_encode(src, 440, ref);
        CHECK(b64z_encode(src, 440, enc, sizeof enc, &len) == B64Z_OK);
        CHECK(len == rl && memcmp(enc, ref, rl) == 0);
    }

    /* Error cases, one-shot and split across streaming calls. */
    CHECK(b64z_decoded_len("gA", 2, &len) == B64Z_E_OFFSET);    /* copy, no history */
    CHECK(b64z_decoded_len("Q", 1, &len) == B64Z_E_TRUNC);      /* byte, no sym[1] */
    CHECK(decodes_to("T/", "\xff", 1));
    CHECK(b64z_decoded_len("AA", 2, &len) == B64Z_E_TRUNC);     /* a pair needs 3 */
    CHECK(decodes_to("AAA", "\0\0", 2));
    CHECK(b64z_decoded_len("Q!", 2, &len) == B64Z_E_CHAR);
    CHECK(b64z_decoded_len("Q=AYWnT", 7, &len) == B64Z_E_TRUNC); /* '=' mid-token */
    CHECK(b64z_decoded_len("QQY", 3, &len) == B64Z_E_TRUNC);
    CHECK(b64z_decoded_len("QQYA", 4, &len) == B64Z_E_TRUNC);   /* no sym[2] */
    memset(src, 0x10, 12);
    CHECK(decodes_to("QQYAA", src, 12));                       /* byte, copy 11 */
    CHECK(b64z_decoded_len("QQYB", 4, &len) == B64Z_E_OFFSET);  /* bad offset is */
    CHECK(b64z_decoded_len("QQYBA", 5, &len) == B64Z_E_OFFSET); /* found at sym[1] */

    /* Literals of 9, 12 and 15 bytes: each decodes, and one symbol short
     * is cut off. */
    {
        char s[24];
        memset(s, 'A', sizeof s);
        for (size_t n = 9; n <= 15; n += 3) {
            size_t sl = 1 + 4 * n / 3;
            s[0] = AB[17 + n / 3];
            memset(src, 0, n);
            s[sl] = 0;
            CHECK(decodes_to(s, src, n));
            CHECK(b64z_decoded_len(s, sl - 1, &len) == B64Z_E_TRUNC && len == n - 1);
            s[sl] = 'A';
        }
    }

    /* Repeat copies use the previous copy's offset, which only a normal copy
     * sets, and 1 before any. Its offset is checked against history like
     * any other copy's. "GFi" is "ab", "gB" a copy of 2 from 2 back. */
    CHECK(b64z_decoded_len("X", 1, &len) == B64Z_E_TRUNC);
    CHECK(b64z_decode("XA", 2, dec, sizeof dec, &len) == B64Z_E_OFFSET && len == 0);
    memset(src, 0, 12);
    CHECK(decodes_to("QAXA", src, 12));                     /* 0, then 11 from 1 back */
    memcpy(src, "abbbbbbbbbbbb", 13);
    CHECK(decodes_to("GFiXA", src, 13));
    for (size_t k = 0; k < 78; k++) src[k] = k % 2 ? 'b' : 'a';
    CHECK(decodes_to("GFigBXA", src, 15));
    CHECK(decodes_to("GFigBXAXB", src, 27));
    CHECK(decodes_to("GFigBX/", src, 78));                  /* 4, then 74 */

    /* The trailer: required, and checked a symbol at a time, length first.
     * "hello" is the pairs "he" and "ll" and the byte "o", "GhlGxsRv",
     * then "=", the length 5 as "F", and the checksum "Zvzf". Input that
     * stops early gives one of three errors, by where it stops: inside a
     * token (TRUNC), between tokens with no trailer (NOCHECK) or inside the
     * trailer (CHECK). */
    CHECK(b64z_decoded_len("=AYWnT", 6, &len) == B64Z_OK && len == 0);
    CHECK(b64z_decoded_len("", 0, &len) == B64Z_E_NOCHECK);
    CHECK(b64z_decode("AAA", 3, dec, sizeof dec, &len) == B64Z_E_NOCHECK && len == 2);
    {
        static const char hello[] = "GhlGxsRv=FZvzf";
        static const size_t got[9] = { 0, 0, 1, 2, 2, 3, 4, 4, 5 };  /* whole bytes */
        char s[20];
        CHECK(encodes_as("hello", 5, "GhlGxsRv"));
        for (size_t n = 0; n < 14; n++) {      /* every proper prefix fails */
            int want = (n % 3 == 0 && n <= 6) || n == 8 ? B64Z_E_NOCHECK  /* between tokens */
                     : n < 8 ? B64Z_E_TRUNC : B64Z_E_CHECK;
            CHECK(b64z_decode(hello, n, dec, sizeof dec, &len) == want &&
                  len == (n <= 8 ? got[n] : 5));
        }
        CHECK(b64z_decoded_len(hello, 14, &len) == B64Z_OK && len == 5);
        for (size_t k = 9; k < 14; k++) {      /* each trailer symbol counts */
            memcpy(s, hello, 14);
            s[k] = s[k] == 'A' ? 'B' : 'A';    /* the length: LENGTH; else CHECK */
            CHECK(b64z_decode(s, 14, dec, sizeof dec, &len) ==
                  (k == 9 ? B64Z_E_LENGTH : B64Z_E_CHECK) &&
                  len == 5 && memcmp(dec, "hello", 5) == 0);
            s[k] = '=';                        /* malformed: CHECK, not CHAR */
            CHECK(b64z_decoded_len(s, 14, &len) == B64Z_E_CHECK);
            s[k] = '!';
            CHECK(b64z_decoded_len(s, 14, &len) == B64Z_E_CHECK);
        }
        memcpy(s, hello, 14);
        s[14] = 'A';                 /* what follows is another stream... */
        CHECK(b64z_decoded_len(s, 15, &len) == B64Z_E_TRUNC);
        s[14] = '=';                 /* ...so it must end with its trailer */
        CHECK(b64z_decoded_len(s, 15, &len) == B64Z_E_CHECK);
        s[14] = '!';                 /* outside a trailer, still a bad char */
        CHECK(b64z_decoded_len(s, 15, &len) == B64Z_E_CHAR);
        memcpy(s, "GilGxsRv=FZvzf", 14);         /* corrupt data, same length */
        CHECK(b64z_decoded_len(s, 14, &len) == B64Z_E_CHECK);
        memcpy(s, "RB=FZvzf", 8);                /* 1 byte, hello's trailer */
        CHECK(b64z_decoded_len(s, 8, &len) == B64Z_E_LENGTH);
        memcpy(s, "GhlGxsRv=lAZvzf", 15);        /* 5 as "lA": not shortest */
        CHECK(b64z_decoded_len(s, 15, &len) == B64Z_E_LENGTH);
    }
    /* A two-symbol length: 64 is "g" (0, more to come) then "C" (2). */
    {
        char s[16] = "QAX0=gCXjah";
        CHECK(decodes_to("QAX0", "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
                                   "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
                                   "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
                                   "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 64));
        s[6] = 'D';                              /* 96: wrong high group */
        CHECK(b64z_decoded_len(s, 11, &len) == B64Z_E_LENGTH);
        memcpy(s + 5, "A", 1);                   /* 0, ending the field early */
        CHECK(b64z_decoded_len(s, 11, &len) == B64Z_E_LENGTH);
    }

    /* Joined streams. Separately encoded streams concatenate; finishing
     * twice adds an empty stream; and writing after _finish starts a stream
     * of its own, with a trailer covering its own bytes only. Each stream
     * starts afresh: no copy may reach into the one before, and the
     * previous offset is 1 again. */
    {
        char s[64], w[64];
        size_t sl, wl;
        struct b64z_encoder e; struct sink k = { (unsigned char *)s, 0, 0, 0, 0 };

        b64z_encode((const uint8_t *)"hello", 5, s, sizeof s, &sl);
        b64z_encode((const uint8_t *)"world", 5, s + sl, sizeof s - sl, &wl);
        CHECK(b64z_decode(s, sl + wl, dec, sizeof dec, &len) == B64Z_OK && len == 10 &&
              memcmp(dec, "helloworld", 10) == 0);
        CHECK(b64z_decoded_len(s, sl + wl - 1, &len) == B64Z_E_CHECK);  /* trailer cut */
        CHECK(b64z_decoded_len(s, sl + body(s + sl, wl), &len) == B64Z_E_NOCHECK); /* none */
        CHECK(b64z_decoded_len(s, sl, &len) == B64Z_OK && len == 5); /* undetectable cut */
        wl = append(s, sl + body(s + sl, wl), "", "helloworld", 10); /* covers both: */
        CHECK(b64z_decode(s, wl, dec, sizeof dec, &len) == B64Z_E_LENGTH && len == 10);

        b64z_encoder_init(&e, sink_chars, &k);
        b64z_encoder_write(&e, (const uint8_t *)"hello", 5);
        CHECK(b64z_encoder_finish(&e) == B64Z_OK);
        CHECK(b64z_encoder_finish(&e) == B64Z_OK);
        CHECK(k.len == 20 && memcmp(s, "GhlGxsRv=FZvzf=AYWnT", 20) == 0);
        CHECK(b64z_decode(s, k.len, dec, sizeof dec, &len) == B64Z_OK && len == 5);

        /* "abcde", then a copy of 11 from 5 back, which makes 5 the
         * previous offset; the second stream must not inherit it. */
        k = (struct sink){ (unsigned char *)s, 0, 0, 0, 0 };
        b64z_encoder_init(&e, sink_chars, &k);
        b64z_encoder_write(&e, (const uint8_t *)"abcdeabcdeabcdea", 16);
        CHECK(b64z_encoder_finish(&e) == B64Z_OK);
        b64z_encoder_write(&e, (const uint8_t *)"abcdeabcdeabcdea", 16);
        CHECK(b64z_encoder_finish(&e) == B64Z_OK);
        b64z_encode((const uint8_t *)"abcdeabcdeabcdea", 16, w, sizeof w, &wl);
        CHECK(k.len == 2 * wl && memcmp(s, w, wl) == 0 && memcmp(s + wl, w, wl) == 0);
        CHECK(b64z_decode(s, k.len, dec, sizeof dec, &len) == B64Z_OK && len == 32 &&
              memcmp(dec, "abcdeabcdeabcdeaabcdeabcdeabcdea", 32) == 0);
        sl = append(w, wl, "0H", "abcdefg", 7);    /* copy 7 @8, into the first */
        CHECK(b64z_decode(w, sl, dec, sizeof dec, &len) == B64Z_E_OFFSET && len == 16);
        sl = append(w, wl, "XA", NULL, 0);         /* repeat copy @1, likewise */
        CHECK(b64z_decode(w, sl, dec, sizeof dec, &len) == B64Z_E_OFFSET && len == 16);
        sl = append(w, 0, "GFigB", "abab", 4);     /* copy @2, then a stream */
        sl = append(w, sl, "GFiXA", "abbbbbbbbbbbb", 13);  /* whose repeat is @1 */
        CHECK(b64z_decode(w, sl, dec, sizeof dec, &len) == B64Z_OK && len == 17 &&
              memcmp(dec, "abab" "abbbbbbbbbbbb", 17) == 0);
    }
    {
        struct b64z_decoder d; struct sink s = { dec, 0, 0, 0, 0 };
        b64z_decoder_init(&d, sink_bytes, &s);
        CHECK(b64z_decoder_write(&d, "A", 1) == B64Z_OK);
        CHECK(b64z_decoder_write(&d, "A", 1) == B64Z_OK);
        CHECK(b64z_decoder_finish(&d) == B64Z_E_TRUNC);
        CHECK(b64z_decoder_write(&d, "A", 1) == B64Z_E_TRUNC);  /* sticky */
    }

    /* Copy offsets are checked against available history, which saturates
     * at 256: "hello" + copy(len 3, off 5) is fine, off 6 is not; after 200
     * bytes, off 128 and off 200 are fine and off 201 is not; after 600
     * bytes, off 256 is fine with every kind of copy: lengths 2 and 9 (the
     * first and last short codes, sym[0] 35 and 63), 10 (31), long copies
     * (27) of 11 and 74, and repeat copies of 11 and 74 after a short one. */
    {
        char   s[1200];
        size_t sl, l2;
        b64z_encode((const uint8_t *)"hello", 5, s, sizeof s, &sl);
        sl = body(s, sl);                         /* drop the trailer */
        l2 = append(s, sl, "kE", "hellohel", 8);
        CHECK(b64z_decoded_len(s, l2, &len) == B64Z_OK && len == 8);
        l2 = append(s, sl, "kF", NULL, 0);
        CHECK(b64z_decoded_len(s, l2, &len) == B64Z_E_OFFSET);
        for (size_t k = 0; k < 200; k++) src[k] = (uint8_t)(k * 37 + 11);
        b64z_encode(src, 200, s, sizeof s, &sl);
        sl = body(s, sl);                         /* drop the trailer */
        memcpy(src + 200, src + 72, 3);
        l2 = append(s, sl, "l/", src, 203);               /* len 3, off 128 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 203 &&
              memcmp(dec, src, 203) == 0);
        memcpy(src + 200, src, 3);
        l2 = append(s, sl, "nH", src, 203);               /* len 3, off 200 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 203 &&
              memcmp(dec, src, 203) == 0);
        l2 = append(s, sl, "nI", NULL, 0);                /* len 3, off 201 */
        CHECK(b64z_decoded_len(s, l2, &len) == B64Z_E_OFFSET);
        for (size_t k = 0; k < 600; k++) src[k] = (uint8_t)(rnd() >> 3);
        b64z_encode(src, 600, s, sizeof s, &sl);
        sl = body(s, sl);                         /* drop the trailer */
        memcpy(src + 600, src + 344, 76);
        l2 = append(s, sl, "j/", src, 602);               /* len 2, off 256 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 602 &&
              memcmp(dec, src, 602) == 0);
        l2 = append(s, sl, "//", src, 609);               /* len 9, off 256 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 609 &&
              memcmp(dec, src, 609) == 0);
        l2 = append(s, sl, "f/", src, 610);               /* len 10, off 256 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 610 &&
              memcmp(dec, src, 610) == 0);
        l2 = append(s, sl, "b/A", src, 611);              /* len 11, off 256 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 611 &&
              memcmp(dec, src, 611) == 0);
        l2 = append(s, sl, "b//", src, 674);              /* len 74, off 256 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 674 &&
              memcmp(dec, src, 674) == 0);
        l2 = append(s, sl, "j/XA", src, 613);             /* 2 and 11, off 256 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 613 &&
              memcmp(dec, src, 613) == 0);
        l2 = append(s, sl, "j/X/", src, 676);             /* 2 and 74, off 256 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 676 &&
              memcmp(dec, src, 676) == 0);
    }

    /* Encoder batches output: every callback gets a full 64 chars, except
     * at most one partial flush per _write and per _finish call. */
    {
        struct b64z_encoder e; struct sink s = { (unsigned char *)enc, 0, 0, 0, 0 };
        for (size_t k = 0; k < 5000; k++) src[k] = (uint8_t)(rnd() % 4);
        b64z_encoder_init(&e, sink_chars, &s);
        b64z_encoder_write(&e, src, 5000);
        CHECK(b64z_encoder_finish(&e) == B64Z_OK);
        CHECK(s.short_calls <= 2 && s.calls >= (int)(s.len / B64Z_ENC_OUT));
    }

    /* _write delivers what it has encoded before returning. 89 bytes that
     * never repeat: the first 15, with 74 bytes of lookahead after them,
     * are a full literal, 21 characters, and nothing else is decided. */
    {
        struct b64z_encoder e; struct sink s = { (unsigned char *)enc, 0, 0, 0, 0 };
        for (size_t k = 0; k < 89; k++) src[k] = (uint8_t)(k * 37 + 11);
        b64z_encoder_init(&e, sink_chars, &s);
        CHECK(b64z_encoder_write(&e, src, 89) == B64Z_OK && s.len == 21 && s.calls == 1);
    }

    /* Size function evaluates its argument once and agrees with the macro. */
    {
        size_t k = 33, m = b64z_max_encoded_len(k++);
        CHECK(k == 34 && m == B64Z_MAX_ENCODED_LEN(33));
        for (k = 0; k < 1000; k++) CHECK(b64z_max_encoded_len(k) == B64Z_MAX_ENCODED_LEN(k));
    }

    /* The macro computes in size_t whatever type n has: in int, this
     * would overflow, which UBSan reports. */
    {
        volatile int big = 2000000000;
        CHECK(B64Z_MAX_ENCODED_LEN(big) == b64z_max_encoded_len((size_t)big));
    }

    /* The size function saturates instead of wrapping. */
    {
        size_t edge = (SIZE_MAX - 38) / 21 * 15 + 14;   /* largest n not saturated */
        CHECK(b64z_max_encoded_len(edge) == B64Z_MAX_ENCODED_LEN(edge));
        CHECK(b64z_max_encoded_len(edge) > edge);
        CHECK(b64z_max_encoded_len(edge + 1) == SIZE_MAX);
        CHECK(b64z_max_encoded_len(SIZE_MAX) == SIZE_MAX);
    }

    /* Every error code has its own message. */
    {
        const int codes[] = { B64Z_OK, B64Z_E_SPACE, B64Z_E_CHAR, B64Z_E_TRUNC,
                              B64Z_E_OFFSET, B64Z_E_WRITE, B64Z_E_CHECK,
                              B64Z_E_NOCHECK, B64Z_E_LENGTH };
        for (size_t a = 0; a < sizeof codes / sizeof *codes; a++) {
            CHECK(strcmp(b64z_strerror(codes[a]), "unknown error") != 0);
            for (size_t b = 0; b < a; b++)
                CHECK(strcmp(b64z_strerror(codes[a]), b64z_strerror(codes[b])) != 0);
        }
        CHECK(strcmp(b64z_strerror(12345), "unknown error") == 0);
    }

    /* After a format error, everything decoded before the bad character is
     * delivered, both streaming and one-shot. */
    {
        char   s[64];
        size_t sl;
        struct b64z_decoder d; struct sink k = { dec, 0, 0, 0, 0 };

        b64z_encode((const uint8_t *)"hello", 5, s, sizeof s, &sl);
        sl = body(s, sl);                         /* drop the trailer */
        sl = append(s, sl, "gF", NULL, 0);                /* copy, offset 6: bad */
        b64z_decoder_init(&d, sink_bytes, &k);
        CHECK(b64z_decoder_write(&d, s, sl) == B64Z_E_OFFSET);
        CHECK(k.len == 5 && memcmp(dec, "hello", 5) == 0);
        memset(dec, 0, 8);
        CHECK(b64z_decode(s, sl, dec, sizeof dec, &len) == B64Z_E_OFFSET);
        CHECK(len == 5 && memcmp(dec, "hello", 5) == 0);

        /* Bad character inside the 9-byte literal that starts 10 bytes of
         * input, after 4 payload symbols (24 bits): exactly the 3 bytes
         * they encode come out. */
        b64z_encode((const uint8_t *)"0123456789", 10, s, sizeof s, &sl);
        s[5] = '!';
        CHECK(b64z_decode(s, sl, dec, sizeof dec, &len) == B64Z_E_CHAR);
        CHECK(len == 3 && memcmp(dec, "012", 3) == 0);
    }

    /* A missing trailer (NOCHECK) or a wrong length (LENGTH) shows only
     * after a stream's last byte, so by then all of it has been delivered,
     * however the input is chunked: NOCHECK comes from finish, after the
     * writes delivered everything, and LENGTH from the write that reaches
     * the bad symbol, which flushes before returning. The stream is 5,000
     * bytes, so the 256-byte ring wraps many times. */
    {
        size_t n = 5000, el, tl;
        for (size_t k = 0; k < n; k++) src[k] = (uint8_t)(rnd() % 16);
        b64z_encode(src, n, enc, sizeof enc, &el);
        tl = body(enc, el);                         /* the trailer's '=' */
        for (int bad = 0; bad < 2; bad++) {
            size_t end = bad ? el : tl;             /* NOCHECK: drop the trailer */
            char   was = enc[tl + 1];
            if (bad)                                /* LENGTH: change its first symbol */
                enc[tl + 1] = was == 'A' ? 'B' : 'A';
            for (size_t chunk = 1; chunk <= 4096; chunk *= 8) {
                struct b64z_decoder d; struct sink k = { dec, 0, 0, 0, 0 };
                int rc = B64Z_OK;
                memset(dec, 0, n);
                b64z_decoder_init(&d, sink_bytes, &k);
                for (size_t i = 0; i < end && rc == B64Z_OK; i += chunk)
                    rc = b64z_decoder_write(&d, enc + i, end - i < chunk ? end - i : chunk);
                CHECK(rc == (bad ? B64Z_E_LENGTH : B64Z_OK));
                CHECK(k.len == n && memcmp(dec, src, n) == 0);
                CHECK(b64z_decoder_finish(&d) == (bad ? B64Z_E_LENGTH : B64Z_E_NOCHECK));
                CHECK(k.len == n);
            }
            memset(dec, 0, n);
            CHECK(b64z_decode(enc, end, dec, sizeof dec, &len) ==
                  (bad ? B64Z_E_LENGTH : B64Z_E_NOCHECK));
            CHECK(len == n && memcmp(dec, src, n) == 0);
            enc[tl + 1] = was;
        }
    }

    /* Callback failure propagates and sticks. */
    {
        struct b64z_encoder e; struct sink s = { (unsigned char *)enc, 0, 0, 3, 0 };
        for (size_t k = 0; k < 1000; k++) src[k] = (uint8_t)(rnd());
        b64z_encoder_init(&e, sink_chars, &s);
        CHECK(b64z_encoder_write(&e, src, 1000) == B64Z_E_WRITE && s.calls == 3);
        CHECK(b64z_encoder_finish(&e) == B64Z_E_WRITE && s.calls == 3);

        struct b64z_decoder d; s = (struct sink){ dec, 0, 0, 1, 0 };
        b64z_encode(src, 1000, enc, sizeof enc, &len);
        b64z_decoder_init(&d, sink_bytes, &s);
        CHECK(b64z_decoder_write(&d, enc, len) == B64Z_E_WRITE && s.calls == 1);
    }

    /* Incompressible input, up to the window size: the bytes k * 37 + 11
     * never repeat within 256, so nothing can be copied. It costs exactly
     * its literals and its trailer, within the bound. */
    for (size_t n = 0; n <= B64Z_WINDOW; n++) {
        for (size_t k = 0; k < n; k++) src[k] = (uint8_t)(k * 37 + 11);
        roundtrip(n);
        CHECK(b64z_encode(src, n, enc, sizeof enc, &len) == B64Z_OK &&
              len == ref_lits(ref, src, n) + 5 + (size_t)ref_length_syms(n) &&
              len + 13 - (size_t)ref_length_syms(n) <= B64Z_MAX_ENCODED_LEN(n));
    }

    /* The same bytes repeat from 256 on, so the only copies are from
     * exactly 256 back, a distance hash chains store as 0. Every finder
     * from 4 bits up finds them, as the reference does. */
    for (size_t k = 0; k < 300; k++) src[k] = (uint8_t)(k * 37 + 11);
    roundtrip(300);
    if (!B64Z_HASH_BITS || B64Z_HASH_BITS >= 4) {
        size_t rl = ref_encode(src, 300, ref);
        CHECK(b64z_encode(src, 300, enc, sizeof enc, &len) == B64Z_OK &&
              len == rl && memcmp(enc, ref, rl) == 0);
    }

    /* The bound covers every way of splitting n bytes into literal
     * stretches and copies, not just all literals: short literals between
     * copies cost more per byte. worst[n] is the most token symbols any
     * such split can take, with literals costed by the reference encoder
     * and copies at 2 symbols for 2..10 bytes and 3 for 11..74. A 2-byte
     * copy never follows k pending literal bytes with k % 15 in {5, 7, 10},
     * as the encoder skips those. Repeat copies, 2 symbols for 11..74
     * bytes, never cost more than a normal copy of the same length. The
     * bound must never be below worst[n], and equals it for every n but 0
     * and 2, so a looser bound fails too. end[m]
     * is the most for m bytes ending with a copy, and ok2[m] the most
     * ending with a literal run a 2-byte copy may follow; NONE where no
     * such split exists. */
    {
        static size_t lits[2001], end[2001], worst[2001], ok2[2001];
        const size_t NONE = (size_t)-1;
        memset(src, 0, 2001);
        for (size_t n = 0; n <= 2000; n++)
            lits[n] = ref_lits(enc, src, n);
        for (size_t n = 0; n <= 2000; n++) {
            end[n] = n ? NONE : 0;
            if (n >= 2 && ok2[n - 2] != NONE) end[n] = ok2[n - 2] + 2;
            for (size_t c = 3; c <= 74 && c <= n; c++) {
                size_t t = worst[n - c] + (c <= 10 ? 2 : 3);
                if (end[n] == NONE || t > end[n]) end[n] = t;
            }
            worst[n] = ok2[n] = NONE;
            for (size_t k = 0; k <= n; k++) {
                size_t t;
                if (end[n - k] == NONE) continue;
                t = end[n - k] + lits[k];
                if (worst[n] == NONE || t > worst[n]) worst[n] = t;
                if (k % 15 != 5 && k % 15 != 7 && k % 15 != 10 &&
                    (ok2[n] == NONE || t > ok2[n])) ok2[n] = t;
            }
            CHECK(worst[n] + 18 <= B64Z_MAX_ENCODED_LEN(n));
            CHECK((worst[n] + 18 == B64Z_MAX_ENCODED_LEN(n)) == (n != 0 && n != 2));
        }
    }

    /* Random, low-entropy, runs, and mixed. */
    for (int t = 0; t < 2000; t++) {
        size_t n = rnd() % 3000, alpha = 1 + rnd() % 256;
        for (size_t k = 0; k < n; k++) src[k] = (uint8_t)(rnd() % alpha);
        roundtrip(n);
    }
    memset(src, 0, BIG);
    roundtrip(BIG);
    for (size_t k = 0; k < BIG; k++) src[k] = (uint8_t)(rnd() % 7 ? src[k > 200 ? k - 1 - rnd() % 200 : 0] : rnd());
    roundtrip(BIG);

    /* Hash finders produce valid output however badly they search, so
     * check how well: over every roundtrip() above, within 0.5% of the
     * brute-force reference from 4 bits up (measured 0.18% at 4 bits,
     * 0.04% from 6). Unlinked hash chains, a chain walk that never
     * advances, or base not moved on a slide each cost 1.7-3.2%. Below 4
     * bits, the small table itself costs 1-2%. */
    if (B64Z_HASH_BITS >= 4) CHECK(total_lib <= total_ref + total_ref / 200);

    /* Garbage, with an occasional '=': one-shot decoding into a buffer of
     * random size and streaming a character at a time must agree on the
     * error, the length and the bytes, and nothing may crash. */
    for (int t = 0; t < 200000; t++) {
        char    junk[40];
        uint8_t one[400];
        size_t  n = rnd() % sizeof junk, cap = rnd() % sizeof one;
        int     rc, rs;
        struct b64z_decoder d; struct sink s = { dec, 0, 0, 0, 0 };
        for (size_t k = 0; k < n; k++) junk[k] = rnd() % 16 ? AB[rnd() % 64] : '=';
        rc = b64z_decode(junk, n, one, cap, &len);
        b64z_decoder_init(&d, sink_bytes, &s);
        for (size_t k = 0; k < n; k++)
            b64z_decoder_write(&d, junk + k, 1);
        rs = b64z_decoder_finish(&d);
        if (rs == B64Z_OK && s.len > cap)       /* what one-shot reports */
            rs = B64Z_E_SPACE;
        CHECK(rc == rs && len == s.len && memcmp(one, dec, len < cap ? len : cap) == 0);
    }

    /* Corrupted streams: one character changed to another symbol. Whenever
     * the decoder accepts the result, its output must be the original (a
     * changed copy offset can point at identical bytes). The CRC lets a
     * wrong output through with probability about 2^-24 per stream. */
    {
        int undetected = 0;
        for (int t = 0; t < 20000; t++) {
            size_t n = rnd() % 400, alpha = 1 + rnd() % 256, el, k;
            for (size_t j = 0; j < n; j++) src[j] = (uint8_t)(rnd() % alpha);
            b64z_encode(src, n, enc, sizeof enc, &el);
            k = rnd() % el;
            char old = enc[k];
            do enc[k] = AB[rnd() % 64]; while (enc[k] == old);
            if (b64z_decode(enc, el, dec, sizeof dec, &len) == B64Z_OK &&
                (len != n || memcmp(dec, src, n) != 0))
                undetected++;
        }
        CHECK(undetected == 0);
    }

    CHECK(empty_calls == 0);
    printf(fails ? "%d failures\n" : "all tests passed\n", fails);
    return fails != 0;
}
