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
/* Joined streams: s[0..n) split at cut[0..ncut), which rise to cut[ncut-1]
 * == n, each part a stream of its own. A copy never crosses a cut, but the
 * window does, and each trailer covers its own part only. */
static size_t ref_encode_parts(const uint8_t *s, const size_t *cut, size_t ncut, char *o)
{
    size_t i = 0, len = 0;
    for (size_t c = 0; c < ncut; c++) {
        size_t start = i, end = cut[c], lit = i;
        while (i < end) {
            size_t ml = end - i < 75 ? end - i : 75, mo = i < 256 ? i : 256, best = 0, boff = 0;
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
        len += ref_lits(o + len, s + lit, end - lit);
        len += ref_trailer(o + len, s + start, end - start);
    }
    return len;
}
static size_t ref_encode(const uint8_t *s, size_t n, char *o)
{
    return ref_encode_parts(s, &n, 1, o);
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

static void roundtrip(size_t n)
{
    size_t elen, dlen, need, rlen = ref_encode(src, n, ref);

    /* One-shot. */
    CHECK(b64z_encode(src, n, NULL, 0, &need) == B64Z_E_SPACE);  /* never empty */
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

    /* Joined streams: _finish at up to 7 random points (repeats make empty
     * streams) as well as at the end, writing on after each. Brute force
     * must match the reference, chunking between the cuts must not change
     * the output, and the decoder must return every byte. */
    size_t cut[PARTS], ncut = 1 + rnd() % PARTS, bound = 0, jlen;
    for (size_t c = 0; c < ncut; c++) {
        size_t v = c + 1 < ncut ? rnd() % (n + 1) : n, j = c;
        for (; j > 0 && cut[j - 1] > v; j--) cut[j] = cut[j - 1];   /* sorted */
        cut[j] = v;
    }
    jlen = encode_parts(cut, ncut, max, enc);
    CHECK(encode_parts(cut, ncut, 1 + rnd() % 300, enc2) == jlen && memcmp(enc, enc2, jlen) == 0);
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

#ifdef TEST_WRAP
/* Built by make wrap-check, instead of the suite. A valid stream of
 * 4,294,967,326 bytes of 'A': a literal byte, 57,266,231 copies of 75 bytes
 * at offset 1, and its trailer, computed with a bitwise CRC outside the
 * library. Where size_t is 32 bits its length doesn't fit, and the one-shot
 * calls must say so rather than wrap: a wrapped count once made
 * b64z_decode return B64Z_OK with length 100. A format error would be
 * reported first, so B64Z_E_SPACE also shows the stream is valid. */
static int wrap_test(void)
{
#if SIZE_MAX > 0xFFFFFFFF
    printf("wrap test: skipped, size_t is wider than 32 bits\n");
    return 0;
#else
    static const char trailer[] = "=+gggggEwuVJ";
    size_t copies = 57266231, n = 2 + 3 * copies + sizeof trailer - 1, len;
    uint8_t out[100];
    char *s = malloc(n);

    if (!s) {
        printf("wrap test: out of memory\n");
        return 1;
    }
    memcpy(s, "pB", 2);
    for (size_t k = 0; k < copies; k++)
        memcpy(s + 2 + 3 * k, "kA/", 3);
    memcpy(s + 2 + 3 * copies, trailer, sizeof trailer - 1);
    CHECK(b64z_decode(s, n, out, sizeof out, &len) == B64Z_E_SPACE && len == SIZE_MAX);
    CHECK(b64z_decoded_len(s, n, &len) == B64Z_E_SPACE && len == SIZE_MAX);
    free(s);
    printf(fails ? "wrap test: %d failures\n" : "wrap test: passed\n", fails);
    return fails != 0;
#endif
}
#endif

int main(void)
{
    char out[64];
    size_t len;

#ifdef TEST_WRAP
    return wrap_test();
#endif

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
    CHECK(len == 8 && memcmp(out, "pB=BW384", 8) == 0);  /* byte 0x41: 40 + 1, 1 */
    b64z_encode((const uint8_t *)"aaaaaaaaaaa", 11, out, sizeof out, &len);
    out[len] = 0;
    CHECK(strcmp(out, "phcA=LIkuc") == 0); /* byte 'a', copy 10 @1 (sym[0] 28) */
    if (!B64Z_HASH_BITS) printf("finder: brute force\n");
    else printf("finder: hash chains, %d bits\n", B64Z_HASH_BITS);
    memset(src, 'a', 80);
    CHECK(encodes_as(src, 20, "phkAH"));   /* byte, copy 19 @1 (long: 12 + 7) */
    CHECK(encodes_as(src, 80, "phkA/EA")); /* byte, copy 75 @1, copy 4 @1 */
    CHECK(encodes_as(src, 13, "phkAA"));   /* byte, copy 12 @1 (long: 12 + 0) */
    CHECK(encodes_as("\xff\x80", 2, "s/4A")); /* run of 2: 44, 16 bits + 2 pad */

    /* A single byte with each value of its top 2 bits, i.e. each of the four
     * headers 40..43, both ways. */
    {
        static const uint8_t byte[4] = { 0x00, 0x41, 0x9f, 0xff };
        static const char *const sym[4] = { "oA", "pB", "qf", "r/" };
        for (int k = 0; k < 4; k++) {
            CHECK(encodes_as(&byte[k], 1, sym[k]));
            CHECK(decodes_to(sym[k], &byte[k], 1));
        }
    }
    /* The encoder never emits two single-byte tokens in a row (it would use a
     * run), but they are valid and must decode. */
    CHECK(decodes_to("pBqfr/", "A\x9f\xff", 3));
    memset(src, 0, 64);
    b64z_encode(src, 64, out, sizeof out, &len);
    out[len] = 0;
    CHECK(strcmp(out, "oAkAz=gCXjah") == 0); /* byte 0, copy 63 @1; length 64 */

    /* A sample with long zero runs: 89 chars of tokens before long copies,
     * 69 with them, 66 now with brute force (hash finders may find less),
     * plus the trailer. */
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
        if (!B64Z_HASH_BITS) CHECK(len == 66 + 7);       /* "=", "gH", 4 */
    }

    /* Error cases, one-shot and split across streaming calls. */
    CHECK(b64z_decoded_len("AA", 2, &len) == B64Z_E_OFFSET);
    CHECK(b64z_decoded_len("o", 1, &len) == B64Z_E_TRUNC);      /* byte, no sym[1] */
    CHECK(decodes_to("r/", "\xff", 1));
    CHECK(b64z_decoded_len("sAA", 3, &len) == B64Z_E_TRUNC);    /* run of 2 needs 3 */
    CHECK(decodes_to("sAAA", "\0\0", 2));
    CHECK(b64z_decoded_len("sAAB", 4, &len) == B64Z_E_PAD);
    CHECK(b64z_decoded_len("o!", 2, &len) == B64Z_E_CHAR);
    CHECK(b64z_decoded_len("o=AYWnT", 7, &len) == B64Z_E_TRUNC); /* '=' mid-token */
    CHECK(b64z_decoded_len("oQA", 3, &len) == B64Z_E_TRUNC);
    CHECK(b64z_decoded_len("oQkA", 4, &len) == B64Z_E_TRUNC);   /* no sym[2] */
    memset(src, 0x10, 13);
    CHECK(decodes_to("oQkAA", src, 13));
    CHECK(b64z_decoded_len("oQkB", 4, &len) == B64Z_E_OFFSET);  /* bad offset is */
    CHECK(b64z_decoded_len("oQkBA", 5, &len) == B64Z_E_OFFSET); /* found at sym[1] */

    /* The trailer: required, and checked a symbol at a time, length first.
     * "hello" is a run of 5, "vaGVsbG8", then "=", the length 5 as "F", and
     * the checksum "Zvzf". Input that stops early gives one of three
     * errors, by where it stops: inside a token (TRUNC), between tokens with
     * no trailer (NOCHECK) or inside the trailer (CHECK). */
    CHECK(b64z_decoded_len("=AYWnT", 6, &len) == B64Z_OK && len == 0);
    CHECK(b64z_decoded_len("", 0, &len) == B64Z_E_NOCHECK);
    CHECK(b64z_decode("sAAA", 4, dec, sizeof dec, &len) == B64Z_E_NOCHECK && len == 2);
    {
        static const char hello[] = "vaGVsbG8=FZvzf";
        char s[20];
        CHECK(encodes_as("hello", 5, "vaGVsbG8"));
        for (size_t n = 0; n < 14; n++) {      /* every proper prefix fails */
            int    want = n == 0 || n == 8 ? B64Z_E_NOCHECK : n < 8 ? B64Z_E_TRUNC : B64Z_E_CHECK;
            size_t got  = n == 0 ? 0 : n <= 8 ? (n - 1) * 6 / 8 : 5;  /* whole bytes */
            CHECK(b64z_decode(hello, n, dec, sizeof dec, &len) == want && len == got);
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
        memcpy(s, "vaHVsbG8=FZvzf", 14);         /* corrupt data, same length */
        CHECK(b64z_decoded_len(s, 14, &len) == B64Z_E_CHECK);
        memcpy(s, "pB=FZvzf", 8);                /* 1 byte, hello's trailer */
        CHECK(b64z_decoded_len(s, 8, &len) == B64Z_E_LENGTH);
        memcpy(s, "vaGVsbG8=lAZvzf", 15);        /* 5 as "lA": not shortest */
        CHECK(b64z_decoded_len(s, 15, &len) == B64Z_E_LENGTH);
    }
    /* A two-symbol length: 64 is "g" (0, more to come) then "C" (2). */
    {
        char s[16] = "oAkAz=gCXjah";
        CHECK(decodes_to("oAkAz", "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
                                   "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
                                   "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
                                   "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 64));
        s[7] = 'D';                              /* 96: wrong high group */
        CHECK(b64z_decoded_len(s, 12, &len) == B64Z_E_LENGTH);
        memcpy(s + 6, "A", 1);                   /* 0, ending the field early */
        CHECK(b64z_decoded_len(s, 12, &len) == B64Z_E_LENGTH);
    }

    /* Joined streams. Separately encoded streams concatenate; finishing
     * twice adds an empty stream; and writing after _finish starts a
     * stream whose copies may reach back into the one before, with a
     * trailer covering its own bytes only. */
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
        CHECK(k.len == 20 && memcmp(s, "vaGVsbG8=FZvzf=AYWnT", 20) == 0);
        CHECK(b64z_decode(s, k.len, dec, sizeof dec, &len) == B64Z_OK && len == 5);

        k = (struct sink){ (unsigned char *)s, 0, 0, 0, 0 };
        b64z_encoder_init(&e, sink_chars, &k);
        b64z_encoder_write(&e, (const uint8_t *)"abcdefgh", 8);
        CHECK(b64z_encoder_finish(&e) == B64Z_OK);
        b64z_encoder_write(&e, (const uint8_t *)"abcdefgh", 8);
        CHECK(b64z_encoder_finish(&e) == B64Z_OK);
        b64z_encode((const uint8_t *)"abcdefgh", 8, w, sizeof w, &wl);
        wl = append(w, wl, "UH", "abcdefgh", 8);   /* copy 8 @8, into the first */
        CHECK(k.len == wl && memcmp(s, w, wl) == 0);
        CHECK(b64z_decode(s, k.len, dec, sizeof dec, &len) == B64Z_OK && len == 16 &&
              memcmp(dec, "abcdefghabcdefgh", 16) == 0);
    }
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
        size_t sl, l2;
        b64z_encode((const uint8_t *)"hello", 5, s, sizeof s, &sl);
        sl = body(s, sl);                         /* drop the trailer */
        l2 = append(s, sl, "AE", "hellohel", 8);
        CHECK(b64z_decoded_len(s, l2, &len) == B64Z_OK && len == 8);
        l2 = append(s, sl, "AF", NULL, 0);
        CHECK(b64z_decoded_len(s, l2, &len) == B64Z_E_OFFSET);
        for (size_t k = 0; k < 200; k++) src[k] = (uint8_t)(k * 37 + 11);
        b64z_encode(src, 200, s, sizeof s, &sl);
        sl = body(s, sl);                         /* drop the trailer */
        memcpy(src + 200, src + 72, 3);
        l2 = append(s, sl, "B/", src, 203);               /* len 3, off 128 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 203 &&
              memcmp(dec, src, 203) == 0);
        memcpy(src + 200, src, 3);
        l2 = append(s, sl, "DH", src, 203);               /* len 3, off 200 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 203 &&
              memcmp(dec, src, 203) == 0);
        l2 = append(s, sl, "DI", NULL, 0);                /* len 3, off 201 */
        CHECK(b64z_decoded_len(s, l2, &len) == B64Z_E_OFFSET);
        for (size_t k = 0; k < 600; k++) src[k] = (uint8_t)(rnd() >> 3);
        b64z_encode(src, 600, s, sizeof s, &sl);
        sl = body(s, sl);                         /* drop the trailer */
        memcpy(src + 600, src + 344, 75);
        l2 = append(s, sl, "D/", src, 603);               /* len 3, off 256 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 603 &&
              memcmp(dec, src, 603) == 0);
        l2 = append(s, sl, "n/A", src, 612);              /* len 12, off 256 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 612 &&
              memcmp(dec, src, 612) == 0);
        l2 = append(s, sl, "n//", src, 675);              /* len 75, off 256 */
        CHECK(b64z_decode(s, l2, dec, sizeof dec, &len) == B64Z_OK && len == 675 &&
              memcmp(dec, src, 675) == 0);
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
        size_t edge = (SIZE_MAX - 46) / 29 * 21 + 20;   /* largest n not saturated */
        CHECK(b64z_max_encoded_len(edge) == B64Z_MAX_ENCODED_LEN(edge));
        CHECK(b64z_max_encoded_len(edge) > edge);
        CHECK(b64z_max_encoded_len(edge + 1) == SIZE_MAX);
        CHECK(b64z_max_encoded_len(SIZE_MAX) == SIZE_MAX);
    }

    /* Every error code has its own message. */
    {
        const int codes[] = { B64Z_OK, B64Z_E_SPACE, B64Z_E_CHAR, B64Z_E_TRUNC,
                              B64Z_E_OFFSET, B64Z_E_PAD, B64Z_E_WRITE, B64Z_E_CHECK,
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
        sl = append(s, sl, "AF", NULL, 0);                /* copy, offset 6: bad */
        b64z_decoder_init(&d, sink_bytes, &k);
        CHECK(b64z_decoder_write(&d, s, sl) == B64Z_E_OFFSET);
        CHECK(k.len == 5 && memcmp(dec, "hello", 5) == 0);
        memset(dec, 0, 8);
        CHECK(b64z_decode(s, sl, dec, sizeof dec, &len) == B64Z_E_OFFSET);
        CHECK(len == 5 && memcmp(dec, "hello", 5) == 0);

        /* Bad character inside a 10-byte literal, after 4 payload symbols
         * (24 bits): exactly the 3 bytes they encode come out. */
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

    /* Bound is tight for incompressible input, up to the window size,
     * except that it budgets the longest length field, 13 symbols. The
     * bytes k * 37 + 11 never repeat within 256, so nothing can be copied. */
    for (size_t n = 0; n <= B64Z_WINDOW; n++) {
        for (size_t k = 0; k < n; k++) src[k] = (uint8_t)(k * 37 + 11);
        roundtrip(n);
        CHECK(b64z_encode(src, n, enc, sizeof enc, &len) == B64Z_OK &&
              len + 13 - (size_t)ref_length_syms(n) == B64Z_MAX_ENCODED_LEN(n));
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

    /* Decoder must not crash on garbage, with an occasional '='. */
    for (int t = 0; t < 200000; t++) {
        char junk[40];
        size_t n = rnd() % sizeof junk;
        for (size_t k = 0; k < n; k++) junk[k] = rnd() % 16 ? AB[rnd() % 64] : '=';
        b64z_decode(junk, n, dec, rnd() % 400, &len);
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

    printf(fails ? "%d failures\n" : "all tests passed\n", fails);
    return fails != 0;
}
