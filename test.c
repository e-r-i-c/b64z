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
static size_t ref_lits(char *o, const uint8_t *p, size_t n)
{
    size_t len = 0;
    while (n) {
        size_t c = n < 21 ? n : 21; unsigned acc = 0, bits = 0;
        if (c == 1) {               /* one byte: 40 + its top 2 bits, then the low 6 */
            o[len++] = AB[40 + (p[0] >> 6)];
            o[len++] = AB[p[0] & 63];
        } else {
            o[len++] = AB[42 + c];
            for (size_t k = 0; k < c; k++) {
                acc = acc << 8 | p[k]; bits += 8;
                while (bits >= 6) { bits -= 6; o[len++] = AB[acc >> bits]; acc &= (1u << bits) - 1; }
            }
            if (bits) o[len++] = AB[acc << (6 - bits)];
        }
        p += c; n -= c;
    }
    return len;
}
static size_t ref_encode(const uint8_t *s, size_t n, char *o)
{
    size_t i = 0, lit = 0, len = 0;
    while (i < n) {
        size_t ml = n - i < 75 ? n - i : 75, mo = i < 256 ? i : 256, best = 0, boff = 0;
        for (size_t off = 1; off <= mo && best < ml; off++) {
            size_t k = 0; while (k < ml && s[i + k] == s[i - off + k]) k++;
            if (k > best) { best = k; boff = off; }
        }
        if (best >= 3) {
            len += ref_lits(o + len, s + lit, i - lit);
            o[len++] = AB[(best < 12 ? best - 3 : 9) << 2 | (boff - 1) >> 6];
            o[len++] = AB[(boff - 1) & 63];
            if (best >= 12) o[len++] = AB[best - 12];
            i += best; lit = i;
        } else i++;
    }
    return len + ref_lits(o + len, s + lit, n - lit);
}

/* ---- Growable-in-place test sink with optional failure injection. */
struct sink { unsigned char *p; size_t len; int calls, fail_at, short_calls; };
static int sink_put(struct sink *s, const void *d, size_t n)
{
    if (++s->calls == s->fail_at) return 1;
    if (n < B64Z_ENC_OUT) s->short_calls++;
    memcpy(s->p + s->len, d, n); s->len += n;
    return 0;
}
static int sink_chars(void *ctx, const char *d, size_t n)    { return sink_put(ctx, d, n); }
static int sink_bytes(void *ctx, const uint8_t *d, size_t n) { return sink_put(ctx, d, n); }

#define BIG 70000
static uint8_t src[BIG], dec[BIG];
static char    enc[B64Z_MAX_ENCODED_LEN(BIG)], ref[B64Z_MAX_ENCODED_LEN(BIG)];

static void roundtrip(size_t n)
{
    size_t elen, dlen, need, rlen = ref_encode(src, n, ref);

    /* One-shot. */
    CHECK(b64z_encode(src, n, NULL, 0, &need) == (n ? B64Z_E_SPACE : B64Z_OK));
    CHECK(b64z_encode(src, n, enc, sizeof enc, &elen) == B64Z_OK);
    CHECK(elen == need);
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

    /* Hand-checked vectors against the spec. */
    b64z_encode((const uint8_t *)"A", 1, out, sizeof out, &len);
    CHECK(len == 2 && memcmp(out, "pB", 2) == 0);        /* byte 0x41: 40 + 1, 1 */
    b64z_encode((const uint8_t *)"aaaaaaaaaaa", 11, out, sizeof out, &len);
    out[len] = 0;
    CHECK(strcmp(out, "phcA") == 0);        /* byte 'a', copy 10 @1 (sym[0] 28) */
    if (!B64Z_HASH_BITS) printf("finder: brute force\n");
    else printf("finder: hash chains, %d bits\n", B64Z_HASH_BITS);
    memset(src, 'a', 20);
    b64z_encode(src, 20, out, sizeof out, &len);
    out[len] = 0;
    CHECK(strcmp(out, "phkAH") == 0);      /* byte, copy 19 @1 (long: 12 + 7) */
    memset(src, 'a', 80);
    b64z_encode(src, 80, out, sizeof out, &len);
    out[len] = 0;
    CHECK(strcmp(out, "phkA/EA") == 0);    /* byte, copy 75 @1, copy 4 @1 */
    memset(src, 'a', 13);
    b64z_encode(src, 13, out, sizeof out, &len);
    out[len] = 0;
    CHECK(strcmp(out, "phkAA") == 0);      /* byte, copy 12 @1 (long: 12 + 0) */
    b64z_encode((const uint8_t *)"\xff\x80", 2, out, sizeof out, &len);
    out[len] = 0;
    CHECK(strcmp(out, "s/4A") == 0);       /* run of 2: 44, 16 bits + 2 pad */

    /* A single byte with each value of its top 2 bits, i.e. each of the four
     * headers 40..43, both ways. */
    {
        static const uint8_t byte[4] = { 0x00, 0x41, 0x9f, 0xff };
        static const char *const sym[4] = { "oA", "pB", "qf", "r/" };
        for (int k = 0; k < 4; k++) {
            uint8_t b;
            b64z_encode(&byte[k], 1, out, sizeof out, &len);
            CHECK(len == 2 && memcmp(out, sym[k], 2) == 0);
            CHECK(b64z_decode(sym[k], 2, &b, 1, &len) == B64Z_OK && len == 1 && b == byte[k]);
        }
    }
    /* The encoder never emits two single-byte tokens in a row (it would use a
     * run), but they are valid and must decode. */
    CHECK(b64z_decode("pBqfr/", 6, dec, 3, &len) == B64Z_OK && len == 3 &&
          memcmp(dec, "A\x9f\xff", 3) == 0);
    memset(src, 0, 64);
    b64z_encode(src, 64, out, sizeof out, &len);
    out[len] = 0;
    CHECK(strcmp(out, "oAkAz") == 0);      /* byte 0, copy 63 @1 (README) */

    /* A sample with long zero runs: 89 chars before long copies, 69 with
     * them, 66 now with brute force (hash finders may find less). */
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
        b64z_encode(src, sizeof z, enc, sizeof enc, &len);
        if (!B64Z_HASH_BITS) CHECK(len == 66);
    }

    /* Error cases, one-shot and split across streaming calls. */
    CHECK(b64z_decoded_len("AA", 2, &len) == B64Z_E_OFFSET);
    CHECK(b64z_decoded_len("o", 1, &len) == B64Z_E_TRUNC);      /* byte, no sym[1] */
    CHECK(b64z_decode("r/", 2, dec, 1, &len) == B64Z_OK && len == 1 && dec[0] == 0xff);
    CHECK(b64z_decoded_len("sAA", 3, &len) == B64Z_E_TRUNC);    /* run of 2 needs 3 */
    CHECK(b64z_decoded_len("sAAA", 4, &len) == B64Z_OK && len == 2);
    CHECK(b64z_decoded_len("sAAB", 4, &len) == B64Z_E_PAD);
    CHECK(b64z_decoded_len("o=", 2, &len) == B64Z_E_CHAR);
    CHECK(b64z_decoded_len("oQA", 3, &len) == B64Z_E_TRUNC);
    CHECK(b64z_decoded_len("oQkA", 4, &len) == B64Z_E_TRUNC);   /* no sym[2] */
    CHECK(b64z_decoded_len("oQkAA", 5, &len) == B64Z_OK && len == 13);
    CHECK(b64z_decoded_len("oQkB", 4, &len) == B64Z_E_OFFSET);  /* bad offset is */
    CHECK(b64z_decoded_len("oQkBA", 5, &len) == B64Z_E_OFFSET); /* found at sym[1] */
    {
        struct b64z_decoder d; struct sink s = { dec, 0, 0, 0, 0 };
        b64z_decoder_init(&d, sink_bytes, &s);
        CHECK(b64z_decoder_write(&d, "s", 1) == B64Z_OK);
        CHECK(b64z_decoder_write(&d, "AA", 2) == B64Z_OK);
        CHECK(b64z_decoder_finish(&d) == B64Z_E_TRUNC);
        CHECK(b64z_decoder_write(&d, "A", 1) == B64Z_E_TRUNC);  /* sticky */
    }

    /* Copy offsets are checked against available history, which saturates
     * at 256: "hello" + copy(len 3, off 5) is fine, off 6 is not; after 200
     * bytes, off 128 and off 200 are fine and off 201 is not; after 600
     * bytes, off 256 is fine, including the largest copy code (sym[0] 39,
     * a long copy) with the shortest and longest lengths, 12 and 75. */
    {
        char   s[1200];
        size_t sl;
        b64z_encode((const uint8_t *)"hello", 5, s, sizeof s, &sl);
        memcpy(s + sl, "AE", 2);
        CHECK(b64z_decoded_len(s, sl + 2, &len) == B64Z_OK && len == 8);
        memcpy(s + sl, "AF", 2);
        CHECK(b64z_decoded_len(s, sl + 2, &len) == B64Z_E_OFFSET);
        for (size_t k = 0; k < 200; k++) src[k] = (uint8_t)(k * 37 + 11);
        b64z_encode(src, 200, s, sizeof s, &sl);
        memcpy(s + sl, "B/", 2);                      /* len 3, off 128 */
        CHECK(b64z_decode(s, sl + 2, dec, sizeof dec, &len) == B64Z_OK && len == 203 &&
              memcmp(dec + 200, src + 72, 3) == 0);
        memcpy(s + sl, "DH", 2);                      /* len 3, off 200 */
        CHECK(b64z_decode(s, sl + 2, dec, sizeof dec, &len) == B64Z_OK && len == 203 &&
              memcmp(dec + 200, src, 3) == 0);
        memcpy(s + sl, "DI", 2);                      /* len 3, off 201 */
        CHECK(b64z_decoded_len(s, sl + 2, &len) == B64Z_E_OFFSET);
        for (size_t k = 0; k < 600; k++) src[k] = (uint8_t)(rnd() >> 3);
        b64z_encode(src, 600, s, sizeof s, &sl);
        memcpy(s + sl, "D/", 2);                      /* len 3, off 256 */
        CHECK(b64z_decode(s, sl + 2, dec, sizeof dec, &len) == B64Z_OK && len == 603 &&
              memcmp(dec + 600, src + 344, 3) == 0);
        memcpy(s + sl, "n/A", 3);                     /* len 12, off 256 */
        CHECK(b64z_decode(s, sl + 3, dec, sizeof dec, &len) == B64Z_OK && len == 612 &&
              memcmp(dec + 600, src + 344, 12) == 0);
        memcpy(s + sl, "n//", 3);                     /* len 75, off 256 */
        CHECK(b64z_decode(s, sl + 3, dec, sizeof dec, &len) == B64Z_OK && len == 675 &&
              memcmp(dec + 600, src + 344, 75) == 0);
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

    /* Size function evaluates its argument once and agrees with the macro. */
    {
        size_t k = 33, m = b64z_max_encoded_len(k++);
        CHECK(k == 34 && m == B64Z_MAX_ENCODED_LEN(33));
        for (k = 0; k < 1000; k++) CHECK(b64z_max_encoded_len(k) == B64Z_MAX_ENCODED_LEN(k));
    }

    /* The size function saturates instead of wrapping. */
    {
        size_t edge = (SIZE_MAX - 29) / 29 * 21 + 20;   /* largest n not saturated */
        CHECK(b64z_max_encoded_len(edge) == B64Z_MAX_ENCODED_LEN(edge));
        CHECK(b64z_max_encoded_len(edge) > edge);
        CHECK(b64z_max_encoded_len(edge + 1) == SIZE_MAX);
        CHECK(b64z_max_encoded_len(SIZE_MAX) == SIZE_MAX);
    }

    /* Every error code has its own message. */
    {
        const int codes[] = { B64Z_OK, B64Z_E_SPACE, B64Z_E_CHAR, B64Z_E_TRUNC,
                              B64Z_E_OFFSET, B64Z_E_PAD, B64Z_E_WRITE };
        for (size_t a = 0; a < 7; a++) {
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
        memcpy(s + sl, "AF", 2);                       /* copy, offset 6: bad */
        b64z_decoder_init(&d, sink_bytes, &k);
        CHECK(b64z_decoder_write(&d, s, sl + 2) == B64Z_E_OFFSET);
        CHECK(k.len == 5 && memcmp(dec, "hello", 5) == 0);
        memset(dec, 0, 8);
        CHECK(b64z_decode(s, sl + 2, dec, sizeof dec, &len) == B64Z_E_OFFSET);
        CHECK(len == 5 && memcmp(dec, "hello", 5) == 0);

        /* Bad character inside a 10-byte literal, after 4 payload symbols
         * (24 bits): exactly the 3 bytes they encode come out. */
        b64z_encode((const uint8_t *)"0123456789", 10, s, sizeof s, &sl);
        s[5] = '!';
        CHECK(b64z_decode(s, sl, dec, sizeof dec, &len) == B64Z_E_CHAR);
        CHECK(len == 3 && memcmp(dec, "012", 3) == 0);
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

    /* Bound is tight for incompressible input, up to the window size. The
     * bytes k * 37 + 11 never repeat within 256, so nothing can be copied. */
    for (size_t n = 0; n <= B64Z_WINDOW; n++) {
        for (size_t k = 0; k < n; k++) src[k] = (uint8_t)(k * 37 + 11);
        roundtrip(n);
        CHECK(b64z_encode(src, n, enc, sizeof enc, &len) == B64Z_OK &&
              len == B64Z_MAX_ENCODED_LEN(n));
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

    /* Decoder must not crash on garbage. */
    for (int t = 0; t < 200000; t++) {
        char junk[40];
        size_t n = rnd() % sizeof junk;
        for (size_t k = 0; k < n; k++) junk[k] = AB[rnd() % 64];
        b64z_decode(junk, n, dec, rnd() % 400, &len);
    }

    printf(fails ? "%d failures\n" : "all tests passed\n", fails);
    return fails != 0;
}
