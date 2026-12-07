/* SPDX-License-Identifier: MIT */
/*
 * b64z - a tiny LZ77 compressor (snappy-like) whose output is a string of
 * base64-alphabet characters. Each character carries one 6-bit symbol.
 *
 * Stream = a sequence of tokens, then a trailer. No header. Streams can be
 * joined: another stream may follow a trailer, continuing the same output.
 * Each token is shown below as its bits, 6 to a symbol (one character),
 * most significant first. Its first symbol, sym[0], says which kind it is.
 *
 * sym[0] bits                   token
 * 0-15   00xxxx xxxxyy yyyyyy : literal, 2 bytes (x,y)
 * 16-19  0100xx xxxxxx        : literal, 1 byte (x)
 * 20     010100 ...           : literal, 9 bytes
 * 21     010101 ...           : literal, 12 bytes
 * 22     010110 ...           : literal, 15 bytes
 * 23     010111 gggggg        : copy g+11 (11-74) bytes from the previous offset
 * 24-27  0110ss ssssss gggggg : copy g+11 (11-74) bytes from offset s+1 (1-256)
 * 28-31  0111ss ssssss        : copy 10 bytes from offset s+1 (1-256)
 * 32-63  1gggss ssssss        : copy g+2 (2-9) bytes from offset s+1 (1-256)
 *
 * ...    the bytes, most significant bit first, 4 symbols per 3 bytes
 *        (xxxxxx xxyyyy yyyyzz zzzzzz)
 *
 * Every token is a whole number of symbols, with no padding bits. A copy
 * repeats its bytes from `offset` bytes back in the output; offset <
 * length is legal (overlapping copy, i.e. run-length). Token 23, the
 * repeat copy, uses the offset of the last copy from 24-63 before it in
 * the stream, or 1 if there is none.
 *
 * Trailer (6 to 18 chars), after the last token, ending the stream:
 *   '='
 *   length   the number of bytes this stream decodes to, 5 bits per
 *            symbol, least significant first. Each symbol's bit 5 is set
 *            if another follows, so lengths 0..31 take 1 symbol, up to
 *            1023 take 2, and so on. It must be the shortest form.
 *   checksum CRC-24 of the bytes this stream decodes to, then of the
 *            length symbols' values (0..63, one byte each), in 4
 *            symbols, most significant first. CRC-24/OpenPGP (RFC 4880):
 *            polynomial 0x864CFB, initial value 0xB704CE, MSB-first, no
 *            final xor.
 *   An empty input encodes as just the trailer.
 *
 * Joined streams are independent: each trailer covers only its own
 * stream's bytes, and each stream starts afresh, with no history to copy
 * from and a previous offset of 1. A copy reaching into an earlier stream
 * is an error. So joining encoded streams always works, and each decodes
 * the same alone.
 *
 * Alphabet: RFC 4648 standard "A-Za-z0-9+/". '=' appears only at the start
 * of a trailer; it is not base64 padding.
 *
 * The library never allocates. All state lives in caller-owned structs and
 * buffers. The one-shot functions are wrappers around the streaming API.
 */
#ifndef B64Z_H
#define B64Z_H

#include <stddef.h>
#include <stdint.h>

/* Library version. Before 1.0, any release may change the API or the stream
 * format, and streams carry no version of their own. B64Z_VERSION_NUMBER is
 * major * 10000 + minor * 100 + patch, for #if tests. */
#define B64Z_VERSION_MAJOR 0
#define B64Z_VERSION_MINOR 1
#define B64Z_VERSION_PATCH 0
#define B64Z_VERSION       "0.1.0"
#define B64Z_VERSION_NUMBER \
    (B64Z_VERSION_MAJOR * 10000 + B64Z_VERSION_MINOR * 100 + B64Z_VERSION_PATCH)

enum {
    B64Z_OK       =  0,
    B64Z_E_SPACE  = -1, /* dst too small; *out_len holds the size needed,
                           or SIZE_MAX if it doesn't fit in a size_t      */
    B64Z_E_CHAR   = -2, /* character outside the alphabet                 */
    B64Z_E_TRUNC  = -3, /* a token cut short, by the end or by a '='      */
    B64Z_E_OFFSET = -4, /* copy reaches back before the start of stream   */
    B64Z_E_WRITE  = -5, /* the write callback reported failure            */
    B64Z_E_CHECK  = -6, /* trailer wrong, cut short or malformed          */
    B64Z_E_NOCHECK = -7, /* stream ends between tokens, no trailer        */
    B64Z_E_LENGTH = -8  /* trailer's length doesn't match the data        */
};

#define B64Z_MAX_LITERAL 15   /* longest literal token */
#define B64Z_MIN_COPY     2
#define B64Z_LONG_COPY   11   /* copies this long or longer take sym[2] */
#define B64Z_MAX_COPY    74
#define B64Z_WINDOW     256

/* Worst-case encoded length for n input bytes: 21 symbols per 15 bytes,
 * the cost of a full 15-byte literal, plus 18/15, rounded down, plus the
 * longest trailer: '=', 13 length symbols (enough for 64 bits) and 4
 * checksum symbols, 18 in all. The 18/15 covers short literals between
 * copies, which cost more per byte than long ones. It holds for what this
 * encoder writes, not for every valid stream: the encoder never writes a
 * 2-byte copy after 5, 7 or 10 pending literal bytes, which would exceed
 * it. test.c checks the bound against every mix of literals and copies
 * the encoder can write. Real trailers are shorter, 6
 * characters up to 31 bytes, so the bound overestimates by up to 12, or
 * 13 for 0 and 2 bytes, which no mix can push to it. Not NUL-terminated. For
 * joined streams (_finish called more than once), add up the bound for
 * each stream's bytes.
 *
 * The macro is a constant expression, for sizing static arrays, but it
 * EVALUATES n MORE THAN ONCE, so never pass it anything with side effects.
 * It converts n to size_t, so an int works like any other argument, and
 * it wraps for n above about SIZE_MAX / 1.4. Anywhere else, use the
 * function: it evaluates n once and returns SIZE_MAX instead of wrapping. */
#define B64Z_MAX_ENCODED_LEN(n) \
    ((size_t)(n) / 15 * 21 + ((size_t)(n) % 15 * 21 + 18) / 15 + 18)

static inline size_t b64z_max_encoded_len(size_t n)
{
    /* The remainder and trailer add at most 20 + 18, so this leaves room. */
    if (n / 15 > (SIZE_MAX - 38) / 21)
        return SIZE_MAX;
    return B64Z_MAX_ENCODED_LEN(n);
}

/* Short English description of a B64Z_* code. Never NULL. */
const char *b64z_strerror(int err);

/* ------------------------------------------------------------ one-shot API */

/* Compress src[0..n) into dst (cap chars, not NUL-terminated), and put the
 * encoded length in *out_len. Size dst with B64Z_MAX_ENCODED_LEN(n) or
 * b64z_max_encoded_len(n) and it always fits; otherwise the result may be
 * B64Z_E_SPACE, with *out_len the length needed.
 *
 * In this and the two calls below, a length too big for a size_t, which
 * only a 32-bit target can reach, gives B64Z_E_SPACE with *out_len set to
 * SIZE_MAX, whatever cap is. Decoding gets there easily: repeat copies
 * turn 2 characters into 74 bytes, so 116 MB of input can decode to 4 GiB. */
int b64z_encode(const uint8_t *src, size_t n,
                char *dst, size_t cap, size_t *out_len);

/* Decompress src[0..n) into dst (cap bytes). *out_len always receives the
 * number of bytes decoded, up to SIZE_MAX: the full length on B64Z_OK and
 * B64Z_E_SPACE, or, on a format error, how many bytes decoded before the
 * bad character (the first cap of them are in dst). On B64Z_E_CHECK and
 * B64Z_E_LENGTH, that is every byte before the trailer that failed. Any of
 * them may be wrong, or none, if the damage is in the trailer itself. */
int b64z_decode(const char *src, size_t n,
                uint8_t *dst, size_t cap, size_t *out_len);

/* Validate a stream and report its decoded length without writing anything.
 * This is a full decode that discards its output, so it costs as much as
 * b64z_decode. Don't call it just to size a buffer for b64z_decode: decode
 * into the buffer you expect to need instead, since on B64Z_E_SPACE
 * b64z_decode reports the size it needed. */
int b64z_decoded_len(const char *src, size_t n, size_t *out_len);

/* ----------------------------------------------------------- streaming API */

/* Output callbacks. Return 0 on success; anything else aborts the stream
 * with B64Z_E_WRITE. Each is called when its buffer fills and at the end of
 * every _write/_finish call that produced output, so it receives:
 *   encoder: encoded chars, up to B64Z_ENC_OUT (64) per call.
 *   decoder: decoded bytes, up to B64Z_WINDOW (256) per call.
 *
 * data points into the coder's own buffer and is valid only until the
 * callback returns. A callback must not call any b64z function on the coder
 * that invoked it, which is mid-update. Passing the data to a different
 * coder, such as a decoder's output into an encoder, is fine. */
typedef int (*b64z_enc_write_fn)(void *ctx, const char *data, size_t len);
typedef int (*b64z_dec_write_fn)(void *ctx, const uint8_t *data, size_t len);

/* Encoder lookahead buffer. Must be >= B64Z_WINDOW + B64Z_MAX_COPY (330).
 * Larger values trade memory for fewer memmoves; output is identical.
 * Must be a plain decimal integer (it becomes part of symbol names). */
#ifndef B64Z_ENC_BUF
#define B64Z_ENC_BUF 330
#endif

/* Encoder output staging buffer, in chars. Fixed. */
#define B64Z_ENC_OUT 64

/* Encoder match finder. Default 6.
 *   0     brute force: checks all 256 offsets. The smallest encoder (432
 *         bytes of state instead of 760), but only about 10 MB/s through
 *         the CLI.
 *   1..16 hash chains: a 2^N-byte table plus a 256-byte chain ring,
 *         checking at most 16 candidates per position (fixed; b64z.c
 *         explains why). The default, N=6 (320 extra bytes), compressed
 *         about 4x faster than brute force through the CLI, for 0.3 points
 *         worse ratio on binaries and 1.0 on zero-heavy static libraries.
 *         8 is up to 10% faster for 192 more bytes; 4 compresses 0.6-0.8
 *         points worse; above 8 gains under 0.1 point.
 *         README.md has the measurements.
 * Output stays valid for any decoder; it is just not byte-identical between
 * finders. Like B64Z_ENC_BUF, must match between library and users. */
#ifndef B64Z_HASH_BITS
#define B64Z_HASH_BITS 6
#endif

/* Checked here, before the structs use them, so a bad value gets a readable
 * message in any C version rather than an odd array-size error. */
#if B64Z_ENC_BUF < B64Z_WINDOW + B64Z_MAX_COPY || B64Z_ENC_BUF > 65535
#error "B64Z_ENC_BUF must be between 330 (window + longest copy) and 65535"
#endif
#if B64Z_HASH_BITS < 0 || B64Z_HASH_BITS > 16
#error "B64Z_HASH_BITS must be between 0 (brute force) and 16"
#endif

/* B64Z_HASH_BITS and B64Z_ENC_BUF change the size of struct b64z_encoder.
 * The encoder functions are therefore renamed after them, e.g.
 * b64z_encoder_init becomes b64z_encoder_init_h6_b330, so code compiled
 * with different settings than the library fails to link instead of
 * corrupting memory. */
#define B64Z_ABI_(name, h, b) name##_h##h##_b##b
#define B64Z_ABI(name, h, b)  B64Z_ABI_(name, h, b)
#define b64z_encoder_init   B64Z_ABI(b64z_encoder_init,   B64Z_HASH_BITS, B64Z_ENC_BUF)
#define b64z_encoder_write  B64Z_ABI(b64z_encoder_write,  B64Z_HASH_BITS, B64Z_ENC_BUF)
#define b64z_encoder_finish B64Z_ABI(b64z_encoder_finish, B64Z_HASH_BITS, B64Z_ENC_BUF)

/* Treat the fields of both structs as private. Every field is the narrowest
 * type that holds its range; buf indices are uint16_t (B64Z_ENC_BUF is
 * limited to 65535). */
struct b64z_encoder {
    b64z_enc_write_fn write;
    void         *ctx;
    uint64_t      count;  /* bytes of this stream's input so far       */
    uint32_t      crc;    /* CRC-24 of this stream's input so far      */
    uint16_t      fill;   /* bytes held in buf                         */
    uint16_t      cur;    /* next byte to encode                       */
    uint16_t      lit;    /* start of the pending literal run          */
#if B64Z_HASH_BITS
    uint16_t      ins;    /* next buf index to add to the hash         */
    uint8_t       base;   /* stream position of buf[0], mod 256        */
#endif
    uint8_t       last;   /* previous copy's offset - 1                */
    uint8_t       nout;   /* chars waiting in out                      */
    int8_t        err;
#if B64Z_HASH_BITS
    uint8_t       head[1ul << B64Z_HASH_BITS]; /* hash -> latest pos mod 256 */
    uint8_t       prev[B64Z_WINDOW];           /* pos -> previous same-hash pos */
#endif
    char          out[B64Z_ENC_OUT];
    uint8_t       buf[B64Z_ENC_BUF];
};

struct b64z_decoder {
    b64z_dec_write_fn write;
    void         *ctx;
    uint64_t      count;   /* bytes of this stream's output so far     */
    uint32_t      crc;     /* CRC-24 of this stream's output so far    */
    uint16_t      acc;     /* literal bits, or a long copy's sym[1]    */
    uint8_t       bits;    /* bits held in acc                         */
    uint8_t       need;    /* symbols left in current token; 0 = header */
    uint8_t       hdr;     /* header symbol of current token, or 65
                              or 66 in or right after a trailer        */
    int8_t        err;
    uint8_t       last;    /* previous copy's offset - 1               */
    uint16_t      wi;      /* ring write index, 0..WINDOW-1            */
    uint16_t      fl;      /* first ring byte not yet handed to write  */
    uint16_t      have;    /* this stream's bytes, saturating at WINDOW */
    uint8_t       ring[B64Z_WINDOW];
};

/* Usage: init, then any number of _write calls with chunks of any size
 * (including 0), then _finish. Errors are sticky: after one, every call
 * returns it. To reuse a struct, call init again.
 *
 * b64z_encoder_finish ends the stream with a trailer. Writing after it
 * starts a joined stream, so _finish also works as a checkpoint that the
 * decoder verifies when it gets there; calling it twice in a row adds an
 * empty stream. Each stream encodes exactly as b64z_encode would encode
 * its bytes alone, whatever the chunking: no copy reaches into the stream
 * before, so splitting costs some compression near each _finish.
 *
 * On a decoder format error, the callback has already received every byte
 * decoded before the error was detected. After B64Z_E_WRITE, the failed
 * callback is never called again.
 *
 * The decoder hands bytes to the callback as they decode, before the
 * trailer that covers them can be checked: treat them as unverified until
 * b64z_decoder_finish returns B64Z_OK. Joined streams decode as one: their
 * bytes come out in order, and b64z_decoder_finish checks that the input
 * ended right after a trailer. Input cut off exactly between two joined
 * streams looks like a complete, shorter stream. */
void b64z_encoder_init(struct b64z_encoder *e, b64z_enc_write_fn write, void *ctx);
int  b64z_encoder_write(struct b64z_encoder *e, const uint8_t *src, size_t n);
int  b64z_encoder_finish(struct b64z_encoder *e);

void b64z_decoder_init(struct b64z_decoder *d, b64z_dec_write_fn write, void *ctx);
int  b64z_decoder_write(struct b64z_decoder *d, const char *src, size_t n);
int  b64z_decoder_finish(struct b64z_decoder *d);  /* checks input ended after a trailer */

/* How b64z_decoder_finish tells the ways a stream can end apart:
 *   B64Z_OK         right after a trailer that matched.
 *   B64Z_E_TRUNC    in the middle of a token: the stream was cut off.
 *                   _write returns it too for a '=' inside a token.
 *   B64Z_E_NOCHECK  cleanly between tokens, with no trailer: a stream
 *                   whose trailer is missing, or (indistinguishably) one
 *                   cut exactly between two tokens.
 *   B64Z_E_CHECK    inside a trailer. Once its '=' has appeared, anything
 *                   wrong with the trailer is B64Z_E_CHECK, except a length
 *                   that doesn't match: a checksum symbol that doesn't
 *                   match, a character outside the alphabet or a '=', or
 *                   input ending before the trailer is complete.
 * The trailer's length field is checked a symbol at a time against the
 * bytes decoded, before the checksum: a symbol that differs, including
 * one that makes the field longer than its shortest form, is
 * B64Z_E_LENGTH. Neither B64Z_E_NOCHECK nor B64Z_E_LENGTH can show before
 * a stream's last byte, so every byte decoded has been delivered by then.
 * Except after B64Z_OK, the bytes delivered are unverified. */

#endif
