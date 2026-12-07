/* SPDX-License-Identifier: MIT */
#include "b64z.h"
#include <string.h>

/* The sym[0] code space, in order: 2-byte literals 0..15, 1-byte literals
 * 16..19, 9-, 12- and 15-byte literals 20..22, the repeat copy 23, and
 * copies 24..63, whose sym[0] >> 2 is a length code. MARK, outside it, is
 * the value sym_value() gives the '=' that starts a trailer. */
enum {
    PAIR_CODE   = 0,                /* + the first byte's top 4 bits       */
    BYTE_CODE   = 16,               /* + the byte's top 2 bits             */
    LIT_CODE    = 20,               /* + count/3 - 3, count 9, 12 or 15    */
    REP_CODE    = 23,               /* sym[1] = length - 11                */
    COPY_CODE   = 24,
    LONG_LEN    = COPY_CODE >> 2,   /* length code 6: 11 + sym[2]          */
    LEN10       = LONG_LEN + 1,     /* length code 7: 10                   */
    SHORT_LEN   = LEN10 + 1,        /* length codes 8..15: code - 6, 2..9  */
    MARK        = 64,               /* '='                                 */
    CRC_SYMS    = 4,                /* checksum symbols                    */
    LENGTH_MAX  = 13,               /* length symbols, at most             */
    /* Pending literal counts after which the encoder writes no 2-byte
     * copy, as a bit mask: those literals plus the copy cost more than 21
     * symbols per 15 bytes (10 symbols for 7 bytes, 13 for 9, 17 for 12),
     * which the bound doesn't allow. They follow from the literal codes
     * above, and test.c's check of the bound fails without them. */
    NO_PAIR_COPY = 1 << 5 | 1 << 7 | 1 << 10
};

/* What the decoder's hdr holds besides a token's sym[0]: IN_LENGTH or
 * IN_CHECKSUM while it reads a trailer's length or checksum, and
 * IN_CHECKSUM, with need 0, once the trailer is over. Past MARK, so no
 * state shares a value with a symbol. */
enum { IN_LENGTH = MARK + 1, IN_CHECKSUM };

/* The format's constants must fill the 64 codes exactly and agree with
 * B64Z_MAX_ENCODED_LEN, which spells its numbers out to stay a plain
 * constant expression. Each check fails to compile if it is false. */
#define CHECK_FORMAT(name, cond) typedef char check_##name[(cond) ? 1 : -1]
CHECK_FORMAT(lit_codes,   PAIR_CODE + 16 == BYTE_CODE && BYTE_CODE + 4 == LIT_CODE &&
                          LIT_CODE + 3 == REP_CODE && REP_CODE + 1 == COPY_CODE);
CHECK_FORMAT(lit_counts,  3 * (REP_CODE - 1 - (LIT_CODE - 3)) == B64Z_MAX_LITERAL);
CHECK_FORMAT(no_pair,     NO_PAIR_COPY >> B64Z_MAX_LITERAL == 0);   /* pending < 15 */
CHECK_FORMAT(copy_codes,  63 >> 2 == SHORT_LEN + (B64Z_LONG_COPY - 2 - B64Z_MIN_COPY) &&
                          LEN10 == SHORT_LEN - 1 && B64Z_LONG_COPY + 63 == B64Z_MAX_COPY);
/* A full 15-byte literal, then the bound's 18/15 for literals between
 * copies (1), then the longest trailer. */
CHECK_FORMAT(bound_full,  B64Z_MAX_ENCODED_LEN(B64Z_MAX_LITERAL) ==
                          1 + 4 * B64Z_MAX_LITERAL / 3 + 1 + 1 + LENGTH_MAX + CRC_SYMS);
CHECK_FORMAT(bound_empty, B64Z_MAX_ENCODED_LEN(0) == 1 + 1 + LENGTH_MAX + CRC_SYMS);
CHECK_FORMAT(crc_syms,    CRC_SYMS * 6 == 24);
CHECK_FORMAT(length_max,  (LENGTH_MAX - 1) * 5 < 64 && LENGTH_MAX * 5 >= 64);

/* The 64 symbols, then the trailer mark at index MARK. */
static const char ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";

/* Reverse of ALPHABET without a 256-byte table. Assumes ASCII. */
static int sym_value(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    if (c == '=') return MARK;
    return -1;
}

/* CRC-24/OpenPGP (RFC 4880 section 6.1): polynomial 0x864CFB, initial value
 * 0xB704CE, MSB-first, no final xor. A nibble at a time, through a 16-entry
 * table of 64 bytes instead of the usual 1 KB one. CRC_TAB[i] is what
 * shifting nibble i out of the top of the register feeds back into it. */
#define CRC_INIT 0xB704CEu  /* not an enum: an int may be only 16 bits */

static const uint32_t CRC_TAB[16] = {
    0x000000, 0x864CFB, 0x8AD50D, 0x0C99F6, 0x93E6E1, 0x15AA1A, 0x1933EC, 0x9F7F17,
    0xA18139, 0x27CDC2, 0x2B5434, 0xAD18CF, 0x3267D8, 0xB42B23, 0xB8B2D5, 0x3EFE2E
};

static uint32_t crc24(uint32_t crc, uint8_t b)
{
    crc ^= (uint32_t)b << 16;
    crc  = ((crc << 4) & 0xFFFFFF) ^ CRC_TAB[crc >> 20];
    crc  = ((crc << 4) & 0xFFFFFF) ^ CRC_TAB[crc >> 20];
    return crc;
}

/* The next symbol of a trailer's length field for n, the length still to
 * write: its low 5 bits, and bit 5 if more symbols follow. */
static unsigned length_sym(uint64_t n)
{
    return (unsigned)(n & 31) | (n >> 5 ? 32u : 0u);
}

const char *b64z_strerror(int err)
{
    switch (err) {
    case B64Z_OK:       return "success";
    case B64Z_E_SPACE:  return "destination buffer too small";
    case B64Z_E_CHAR:   return "invalid character in input";
    case B64Z_E_TRUNC:  return "token cut short by the end of input or a '='";
    case B64Z_E_OFFSET: return "copy reaches back before the start of the stream";
    case B64Z_E_WRITE:  return "write callback failed";
    case B64Z_E_CHECK:  return "checksum mismatch or malformed trailer";
    case B64Z_E_NOCHECK: return "input ends without a checksum trailer";
    case B64Z_E_LENGTH: return "length in trailer doesn't match the data";
    }
    return "unknown error";
}

/* ---------------------------------------------------------------- encoder */

static void enc_flush(struct b64z_encoder *e)
{
    if (e->nout && !e->err && e->write(e->ctx, e->out, e->nout))
        e->err = B64Z_E_WRITE;
    e->nout = 0;
}

static void enc_put(struct b64z_encoder *e, size_t sym)
{
    e->out[e->nout++] = ALPHABET[sym];
    if (e->nout == B64Z_ENC_OUT)
        enc_flush(e);
}

/* Emit one literal token: hdr, which is bits wide, then bytes p[0..n),
 * most significant bit first. Every literal token's header and bytes fill
 * whole symbols, so nothing is left over to pad. */
static void emit_literal(struct b64z_encoder *e, uint32_t hdr, unsigned bits,
                         const uint8_t *p, size_t n)
{
    uint32_t acc = hdr;     /* at most 12 + 8 bits */

    for (size_t k = 0; k < n; k++) {
        acc   = (acc << 8) | p[k];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            enc_put(e, acc >> bits);
            acc &= (1u << bits) - 1;
        }
    }
}

/* Emit buf[from..to), at most B64Z_MAX_LITERAL bytes, as literal tokens:
 * its largest multiple of 3 as one token, if that is at least 9 bytes,
 * then 2-byte tokens, then a 1-byte token if a byte is left. */
static void emit_literals(struct b64z_encoder *e, size_t from, size_t to)
{
    const uint8_t *p = e->buf + from;

    for (size_t count = to - from, m; count > 0; p += m, count -= m) {
        uint32_t hdr;
        unsigned bits;

        m = count - count % 3;
        if (m >= 9) {                                   /* 20..22 */
            hdr  = (uint32_t)(LIT_CODE - 3 + m / 3);
            bits = 6;
        } else if (count >= 2) {                        /* 0..15 */
            m    = 2;
            hdr  = PAIR_CODE >> 4;
            bits = 2;
        } else {                                        /* 16..19 */
            m    = 1;
            hdr  = BYTE_CODE >> 2;
            bits = 4;
        }
        emit_literal(e, hdr, bits, p, m);
    }
}

static void emit_copy(struct b64z_encoder *e, size_t offset, size_t length)
{
    size_t v    = offset - 1;                           /* 8 bits */
    size_t code = length >= B64Z_LONG_COPY     ? LONG_LEN
                : length == B64Z_LONG_COPY - 1 ? LEN10
                : length - B64Z_MIN_COPY + SHORT_LEN;

    enc_put(e, code << 2 | v >> 6);                     /* 24..63 */
    enc_put(e, v & 63);
    if (code == LONG_LEN)
        enc_put(e, length - B64Z_LONG_COPY);           /* 0..63 */
    e->last = (uint8_t)v;
}

/* Bytes in common between buf[i..] and buf[i-off..], up to max. */
static size_t match_len(const uint8_t *buf, size_t i, size_t off, size_t max)
{
    size_t k = 0;
    while (k < max && buf[i + k] == buf[i - off + k])
        k++;
    return k;
}

#if B64Z_HASH_BITS == 0

/* Longest match for buf[i..] within the previous B64Z_WINDOW bytes, or 0 if
 * shorter than B64Z_MIN_COPY. Brute force: no extra state, and it always
 * finds the best match in the window. */
static size_t find_match(struct b64z_encoder *e, size_t i, size_t max_len,
                         size_t *offset)
{
    size_t best    = 0;
    size_t max_off = i < B64Z_WINDOW ? i : B64Z_WINDOW;

    for (size_t off = 1; off <= max_off && best < max_len; off++) {
        size_t k = match_len(e->buf, i, off, max_len);
        if (k > best) {
            best    = k;
            *offset = off;
        }
    }
    return best >= B64Z_MIN_COPY ? best : 0;
}

#else

/* How many chain candidates find_match() checks per position: fixed at 16.
 *
 * This deliberately gives up a little compression for speed and a bounded
 * worst case. Measured at the default 6 bits on the README's test data:
 *   - Text barely improves past 16: 0.02 points at most.
 *   - Binaries keep improving up to 256, the most a chain can hold within the
 *     window. There the output is identical to brute force: 50.94% of base64
 *     instead of 51.24% on binaries, and 46.92% instead of 47.97% on static
 *     libraries, whose long zero runs flood the chains. The cost is speed:
 *     static libraries compress about 1.9x as slowly.
 *   - The cap bounds the worst case: each position costs at most 16 candidate
 *     comparisons, so no input can drag the encoder toward brute-force speed
 *     (256 candidates per position, about 4x slower).
 *   - Below 16, compression falls off: depth 8 is 0.2 points worse on text and
 *     0.4 on binaries; depth 4 is 1.6 points worse on both.
 * Speed and worst-case performance matter more here than the last point of
 * ratio, so the depth is not a build option. */
enum { HASH_DEPTH = 16 };

/* Hash of the 2 bytes at p, an index into head[] below 2^B64Z_HASH_BITS.
 * Two bytes is the shortest copy, so any match of B64Z_MIN_COPY or more
 * bytes starts with the same 2 bytes and is found under the same hash.
 *
 * Multiplicative hashing (Knuth, TAOCP vol. 3, 6.4): the bytes as a 16-bit
 * number, times 2654435761 (0x9E3779B1, a prime near 2^32 divided by the
 * golden ratio), mod 2^32. Each input bit affects only the product's bits
 * at or above its own, so the low bits of the product depend on the low
 * input bits alone, while the top bits can depend on all of them. The hash
 * is therefore the top B64Z_HASH_BITS bits. The cast keeps the product
 * mod 2^32 even where int is wider than 32 bits; without it, the hash
 * could exceed the table.
 *
 * Collisions cost speed, as match_len checks every candidate, and can
 * cost ratio, as candidates from another hash use up HASH_DEPTH. At 16
 * bits this hash reaches 53,188 of the 65,536 slots; a hash that reaches
 * all of them (Knuth's at word size 16) measured the same at 16 bits and
 * 0.02 points worse on static libraries at the default 6. Callers
 * keep p + 1 inside buf: a searched position has at least B64Z_MIN_COPY
 * bytes of lookahead, and every indexed position lies before one. */
static unsigned hash2(const uint8_t *p)
{
    uint32_t v = (uint32_t)p[0] << 8 | p[1];
    return (uint32_t)(v * 2654435761u) >> (32 - B64Z_HASH_BITS);
}

/* Hash chains. Entries hold stream positions mod 256, so the table never
 * needs rewriting when buf slides. A distance that comes out as 0 mod 256 is
 * read as 256, the widest offset. A stale or colliding entry only yields a
 * candidate that match_len rejects; it can never produce a wrong match. A
 * live candidate's chain link is never overwritten: its slot is reused only
 * by the position 256 later, which is not indexed until after this search. */
static size_t find_match(struct b64z_encoder *e, size_t i, size_t max_len,
                         size_t *offset)
{
    size_t   pos = (size_t)e->base + i, best = 0, last = 0;
    unsigned c;

    /* Index every position before i. Done lazily, here, so the table
     * contents never depend on how the input was chunked. */
    for (size_t k = e->ins; k < i; k++) {
        size_t   p = (size_t)e->base + k;
        unsigned h = hash2(e->buf + k);
        e->prev[p % B64Z_WINDOW] = e->head[h];
        e->head[h] = (uint8_t)p;
    }
    e->ins = (uint16_t)i;

    c = e->head[hash2(e->buf + i)];
    /* Walk at most HASH_DEPTH candidates, nearest first. */
    for (unsigned d = 0; d < HASH_DEPTH && best < max_len; d++) {
        size_t off = (uint8_t)(pos - c);
        if (off == 0)
            off = B64Z_WINDOW;
        /* Distances must grow along a live chain; anything else is stale. */
        if (off <= last || off > B64Z_WINDOW || off > i)
            break;
        size_t k = match_len(e->buf, i, off, max_len);
        if (k > best) {
            best    = k;
            *offset = off;
        }
        last = off;
        c    = e->prev[c % B64Z_WINDOW];
    }
    return best >= B64Z_MIN_COPY ? best : 0;
}

#endif

/* Greedy parse. Until the final call, only encode positions with a full
 * B64Z_MAX_COPY bytes of lookahead, so chunking cannot change any decision.
 *
 * At each position, rep is the match at the previous copy's offset. Of 11
 * bytes or more, it is a repeat copy, taken if it covers at least as many
 * bytes per symbol as the longest match: 2 symbols against 2 or 3. If
 * not, but it is as long as the longest match, it is copied as a normal
 * copy, so the offset stays the previous one for later repeat copies.
 * The search runs at every position even so: it indexes the positions
 * before it, and a slide in b64z_encoder_write relies on that.
 *
 * A 2-byte copy is skipped when 5, 7 or 10 literal bytes are pending
 * (NO_PAIR_COPY), purely to keep B64Z_MAX_ENCODED_LEN: locally the copy
 * is cheaper than leaving its 2 bytes as literals, but repeated, such
 * pairs would cost more than 21 symbols per 15 bytes. On real data the
 * rule happens to gain a little ratio too. cur - lit is below 15 here. */
static void compress(struct b64z_encoder *e, int final)
{
    size_t fill = e->fill, cur = e->cur, lit = e->lit;

    while (cur < fill && (final || fill - cur >= B64Z_MAX_COPY)) {
        size_t max_len = fill - cur < B64Z_MAX_COPY ? fill - cur : B64Z_MAX_COPY;
        size_t off = 0, len = 0, rep = 0;       /* off 0: a repeat copy */

        if (max_len >= B64Z_MIN_COPY) {
            len = find_match(e, cur, max_len, &off);
            /* Offset last + 1 needs that many bytes before cur. Until
             * the first slide, cur is the stream position, so offset 1,
             * where every stream starts, needs one byte of input; after
             * a slide, cur >= WINDOW and every offset has its history. */
            if (e->last < cur)
                rep = match_len(e->buf, cur, (size_t)e->last + 1, max_len);
        }
        if (rep >= B64Z_LONG_COPY && rep * 3 >= len * 2) {
            off = 0;                                    /* a repeat copy */
            len = rep;
        } else if (rep >= B64Z_MIN_COPY && rep >= len) {
            off = (size_t)e->last + 1;
            len = rep;
        }
        if (len == 2 && (NO_PAIR_COPY >> (cur - lit) & 1))
            len = 0;
        if (len) {
            emit_literals(e, lit, cur);
            if (off) {
                emit_copy(e, off, len);
            } else {
                enc_put(e, REP_CODE);
                enc_put(e, len - B64Z_LONG_COPY);       /* 0..63 */
            }
            cur += len;
            lit  = cur;
        } else if (++cur - lit == B64Z_MAX_LITERAL) {
            emit_literals(e, lit, cur);
            lit = cur;
        }
    }
    if (final) {
        emit_literals(e, lit, cur);
        lit = cur;
    }
    e->cur = (uint16_t)cur;
    e->lit = (uint16_t)lit;
}

void b64z_encoder_init(struct b64z_encoder *e, b64z_enc_write_fn write, void *ctx)
{
    *e = (struct b64z_encoder){ .write = write, .ctx = ctx, .crc = CRC_INIT };
}

int b64z_encoder_write(struct b64z_encoder *e, const uint8_t *src, size_t n)
{
    while (n > 0 && !e->err) {
        size_t fill = e->fill, k;

        if (fill == B64Z_ENC_BUF) {
            /* Full, so compress() left cur > ENC_BUF - MAX_COPY >= WINDOW,
             * lit >= cur - (MAX_LITERAL - 1) (a full literal is emitted at once)
             * and ins >= cur - MAX_COPY (the last search). Both are within
             * the window, so dropping everything older than it loses neither
             * pending literals nor unindexed positions. */
            size_t d = (size_t)e->cur - B64Z_WINDOW;
            memmove(e->buf, e->buf + d, fill - d);
            fill  -= d;
            e->cur = (uint16_t)(e->cur - d);
            e->lit = (uint16_t)(e->lit - d);
#if B64Z_HASH_BITS
            e->ins  = (uint16_t)(e->ins - d);
            e->base = (uint8_t)(e->base + d);
#endif
        }
        k = B64Z_ENC_BUF - fill;
        if (k > n)
            k = n;
        memcpy(e->buf + fill, src, k);
        for (size_t j = 0; j < k; j++)
            e->crc = crc24(e->crc, src[j]);
        e->fill  = (uint16_t)(fill + k);
        e->count += k;
        src     += k;
        n      -= k;
        compress(e, 0);
    }
    enc_flush(e);
    return e->err;
}

int b64z_encoder_finish(struct b64z_encoder *e)
{
    if (!e->err) {
        compress(e, 1);
        enc_put(e, MARK);
        do {                    /* the length */
            unsigned sym = length_sym(e->count);
            e->crc     = crc24(e->crc, (uint8_t)sym);
            e->count >>= 5;
            enc_put(e, sym);
        } while (e->count);
        for (unsigned k = CRC_SYMS; k-- > 0; )
            enc_put(e, (e->crc >> (6 * k)) & 63);
    }
    enc_flush(e);
    /* A joined stream, if one is written, starts afresh: no copy reaches
     * into this one, and it encodes as it would on its own. Writing the
     * length shifted count down to 0, and buf holds nothing until it is
     * refilled. (After an error, nothing is written again.) */
    e->crc  = CRC_INIT;
    e->fill = e->cur = e->lit = 0;
    e->last = 0;
#if B64Z_HASH_BITS
    e->ins  = 0;
    e->base = 0;
    for (size_t k = 0; k < sizeof e->head; k++)
        e->head[k] = 0;
    for (size_t k = 0; k < sizeof e->prev; k++)
        e->prev[k] = 0;
#endif
    return e->err;
}

/* ---------------------------------------------------------------- decoder */

/* Hand ring[fl..wi) to the callback. This also runs after a format error,
 * so everything decoded before the bad character is delivered; only a
 * callback that has failed is never called again. The first error wins. */
static void dec_flush(struct b64z_decoder *d)
{
    if (d->wi > d->fl && d->err != B64Z_E_WRITE &&
        d->write(d->ctx, d->ring + d->fl, (size_t)(d->wi - d->fl)) &&
        !d->err)
        d->err = B64Z_E_WRITE;
    d->fl = d->wi;
}

/* The stream's byte count is a uint64_t, for the trailer's length, so it
 * doesn't wrap where size_t is 32 bits; history saturates at WINDOW. The
 * ring is flushed each time it fills, before any byte in it can be
 * overwritten. */
static void dec_byte(struct b64z_decoder *d, uint8_t b)
{
    d->crc = crc24(d->crc, b);
    d->count++;
    d->ring[d->wi++] = b;
    if (d->have < B64Z_WINDOW)
        d->have++;
    if (d->wi == B64Z_WINDOW) {
        dec_flush(d);
        d->wi = d->fl = 0;
    }
}

/* The offset given by a copy's header and sym[1], or 0 if it reaches back
 * before the start of the stream. */
static size_t copy_offset(const struct b64z_decoder *d, unsigned sym1)
{
    size_t offset = (size_t)((d->hdr & 3u) << 6 | sym1) + 1;
    return offset <= d->have ? offset : 0;
}

static int dec_symbol(struct b64z_decoder *d, unsigned v)
{
    if (d->hdr == IN_LENGTH) {                          /* trailer length */
        /* Every byte of this stream is decoded, so compare the field with
         * the count a symbol at a time. Shifting the count down leaves it
         * 0 after the last symbol, ready for a joined stream. need stays
         * 1 throughout, to say the trailer isn't over. */
        if (v == MARK)
            return B64Z_E_CHECK;
        if (v != length_sym(d->count))
            return B64Z_E_LENGTH;
        d->crc     = crc24(d->crc, (uint8_t)v);
        d->count >>= 5;
        if (!(v & 32)) {
            d->hdr  = IN_CHECKSUM;
            d->need = CRC_SYMS;
        }
        return B64Z_OK;
    }
    if (d->hdr == IN_CHECKSUM && d->need) {             /* trailer checksum */
        /* The CRC is final: compare it a symbol at a time. Once it has
         * all matched, start afresh for a joined stream that may follow,
         * with no history to copy from and offset 1 as the previous one.
         * need is then 0 and hdr still IN_CHECKSUM, which is how finish
         * knows the input ended right after a trailer. */
        d->need--;
        if (v != ((d->crc >> (6 * d->need)) & 63))
            return B64Z_E_CHECK;
        if (!d->need) {
            d->crc  = CRC_INIT;
            d->have = 0;
            d->last = 0;
        }
        return B64Z_OK;
    }
    if (v == MARK) {                                    /* start of trailer */
        if (d->need)
            return B64Z_E_TRUNC;
        d->hdr  = IN_LENGTH;
        d->need = 1;
        return B64Z_OK;
    }
    if (d->need == 0) {                                 /* token header */
        d->hdr  = (uint8_t)v;
        d->acc  = 0;
        d->bits = 0;
        if (v >= COPY_CODE) {
            d->need = (uint8_t)((v >> 2) == LONG_LEN ? 2 : 1);
        } else if (v == REP_CODE) {                     /* sym[1] has the length */
            d->need = 1;
        } else if (v >= LIT_CODE) {                     /* 4 symbols per 3 bytes */
            d->need = (uint8_t)(4 * (v - (LIT_CODE - 3)));
        } else if (v >= BYTE_CODE) {
            /* The byte's top 2 bits are here, so start the accumulator
             * with them; sym[1] completes the byte. */
            d->need = 1;
            d->acc  = (uint16_t)(v & 3u);
            d->bits = 2;
        } else {                                        /* the first byte's top 4 bits */
            d->need = 2;
            d->acc  = (uint16_t)v;
            d->bits = 4;
        }
        return B64Z_OK;
    }
    d->need--;

    if (d->hdr < REP_CODE) {                            /* literal bytes */
        /* acc holds at most 6 bits, so at most 12 with v. Every literal
         * token ends with a whole byte, leaving acc empty. */
        unsigned acc  = (unsigned)d->acc << 6 | v;
        unsigned bits = d->bits + 6u;
        if (bits >= 8) {
            bits -= 8;
            dec_byte(d, (uint8_t)(acc >> bits));
            acc &= (1u << bits) - 1;
        }
        d->acc  = (uint16_t)acc;
        d->bits = (uint8_t)bits;
    } else if (d->need) {                               /* long copy, sym[1] */
        /* Check the offset now, at the symbol that is wrong, and keep
         * sym[1] for when sym[2] gives the length. */
        if (!copy_offset(d, v))
            return B64Z_E_OFFSET;
        d->acc = (uint16_t)v;
    } else {                                            /* copy, last symbol */
        unsigned code = d->hdr >> 2u;
        size_t   length, offset;
        if (d->hdr == REP_CODE) {                       /* from the previous offset */
            length = v + B64Z_LONG_COPY;
            offset = d->last < d->have ? (size_t)d->last + 1 : 0;
        } else {
            length = code == LONG_LEN ? B64Z_LONG_COPY + v
                   : code == LEN10    ? B64Z_LONG_COPY - 1
                   : code - SHORT_LEN + B64Z_MIN_COPY;
            offset = copy_offset(d, code == LONG_LEN ? d->acc : v);
        }
        if (!offset)                    /* a long copy can't fail here */
            return B64Z_E_OFFSET;
        d->last = (uint8_t)(offset - 1);  /* no change for a repeat copy */
        /* Byte at a time so overlapping copies replicate correctly. */
        while (length--)
            dec_byte(d, d->ring[((size_t)d->wi + B64Z_WINDOW - offset) % B64Z_WINDOW]);
    }
    return B64Z_OK;
}

void b64z_decoder_init(struct b64z_decoder *d, b64z_dec_write_fn write, void *ctx)
{
    *d = (struct b64z_decoder){ .write = write, .ctx = ctx, .crc = CRC_INIT };
}

int b64z_decoder_write(struct b64z_decoder *d, const char *src, size_t n)
{
    for (size_t i = 0; i < n && !d->err; i++) {
        int v  = sym_value(src[i]);
        int rc = v >= 0 ? dec_symbol(d, (unsigned)v)
               : d->hdr >= IN_LENGTH && d->need ? B64Z_E_CHECK  /* in a trailer */
               : B64Z_E_CHAR;
        if (rc && !d->err)
            d->err = (int8_t)rc;
    }
    dec_flush(d);
    return d->err;
}

int b64z_decoder_finish(struct b64z_decoder *d)
{
    dec_flush(d);
    if (d->err)
        return d->err;
    if (d->hdr >= IN_LENGTH && d->need)         /* trailer cut short */
        d->err = B64Z_E_CHECK;
    else if (d->need)                           /* inside a token */
        d->err = B64Z_E_TRUNC;
    else if (d->hdr != IN_CHECKSUM)             /* between tokens, no trailer */
        d->err = B64Z_E_NOCHECK;
    return d->err;
}

/* --------------------------------------------------------- one-shot API */

/* Sink into a fixed buffer. Overflow is dropped but counted, so the caller
 * learns the size it would have needed. The count stops at SIZE_MAX rather
 * than wrap: on a 32-bit target, a wrapped count once made b64z_decode
 * return B64Z_OK with a wrong length for a 4 GiB stream. */
struct buf_sink {
    void  *p;
    size_t cap, len;
};

static void buf_put(struct buf_sink *b, const void *data, size_t n)
{
    if (b->len < b->cap)
        memcpy((char *)b->p + b->len, data,
               n < b->cap - b->len ? n : b->cap - b->len);
    b->len = n < SIZE_MAX - b->len ? b->len + n : SIZE_MAX;
}

/* SIZE_MAX means the output didn't fit in a size_t, whatever the cap. */
static int buf_result(const struct buf_sink *b)
{
    return b->len > b->cap || b->len == SIZE_MAX ? B64Z_E_SPACE : B64Z_OK;
}

static int buf_put_chars(void *ctx, const char *data, size_t n)
{
    buf_put(ctx, data, n);
    return 0;
}

static int buf_put_bytes(void *ctx, const uint8_t *data, size_t n)
{
    buf_put(ctx, data, n);
    return 0;
}

int b64z_encode(const uint8_t *src, size_t n,
                char *dst, size_t cap, size_t *out_len)
{
    struct buf_sink     b = { dst, dst ? cap : 0, 0 };
    struct b64z_encoder e;

    b64z_encoder_init(&e, buf_put_chars, &b);
    b64z_encoder_write(&e, src, n);
    b64z_encoder_finish(&e);            /* buf_put_chars cannot fail */
    *out_len = b.len;
    return buf_result(&b);
}

int b64z_decode(const char *src, size_t n,
                uint8_t *dst, size_t cap, size_t *out_len)
{
    struct buf_sink     b = { dst, dst ? cap : 0, 0 };
    struct b64z_decoder d;
    int rc;

    b64z_decoder_init(&d, buf_put_bytes, &b);
    b64z_decoder_write(&d, src, n);
    rc = b64z_decoder_finish(&d);       /* buf_put_bytes cannot fail */
    *out_len = b.len;
    return rc != B64Z_OK ? rc : buf_result(&b);
}

int b64z_decoded_len(const char *src, size_t n, size_t *out_len)
{
    int rc = b64z_decode(src, n, NULL, 0, out_len);
    return rc == B64Z_E_SPACE && *out_len != SIZE_MAX ? B64Z_OK : rc;
}
