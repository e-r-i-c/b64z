# b64z

A tiny LZ77 compressor in the spirit of snappy, whose output is plain text: every
character is from the base64 alphabet. Written in C99, tuned for small memory use
and simple code rather than speed or compression ratio.

- No heap allocation. All state lives in caller-owned structs.
- Streaming encoder (744 bytes of state) and decoder (288 bytes), or one-shot calls.
  Streams can be any length, including over 4 GiB on 32-bit targets.
- Output can go anywhere base64 can: JSON, logs, email, URLs (after escaping `+` and `/`).
- About 3.3 KB of code at `-Os`, in one `.c` file. To use it, add `b64z.c` and
  `b64z.h` to your project.

## Building

```bash
make             # the b64z CLI
make check       # tests, under ASan and UBSan
make check SAN=  # tests without sanitizers, for toolchains that lack them
make check-32    # all of make check as a 32-bit build
```

The flags the code needs (`-std=c99` and the warnings) are always applied; your
`CPPFLAGS`, `CFLAGS` and `LDFLAGS` are added to them.

## Command line

```bash
./b64z -c < input > output.b64z
./b64z -d < output.b64z > input
./b64z -V                          # prints the version, e.g. "b64z 0.1.0"
```

The CLI streams in fixed memory. Encoded output ends with a newline, and decoding
skips CR and LF, so line-wrapped input works. Read errors, write errors and bad input
are reported separately, with exit status 1. On bad input, everything decoded before
the error has already been written.

## Library API

### Version

`b64z.h` defines `B64Z_VERSION` (`"0.1.0"`), `B64Z_VERSION_MAJOR`, `_MINOR` and
`_PATCH`, and `B64Z_VERSION_NUMBER` (major × 10000 + minor × 100 + patch) for
`#if` tests. b64z is pre-1.0: any release may change the API or the stream format,
and streams carry no version marker, so encode and decode with the same version.

### One-shot

```c
char   enc[B64Z_MAX_ENCODED_LEN(sizeof data)];
size_t enc_len, dec_len;

b64z_encode(data, sizeof data, enc, sizeof enc, &enc_len);   /* not NUL-terminated */

int rc = b64z_decode(enc, enc_len, out, out_cap, &dec_len);
if (rc == B64Z_E_SPACE) {           /* dec_len holds the size needed */
    out = realloc(out, dec_len);
    rc  = b64z_decode(enc, enc_len, out, dec_len, &dec_len);
}
```

- On `B64Z_E_SPACE` the length out-parameter holds the size needed, so
  `b64z_encode(src, n, NULL, 0, &len)` measures without writing. On a format error,
  `b64z_decode` reports how many bytes decoded before it.
- `b64z_decoded_len()` validates a stream and reports its length without a buffer,
  but it is a full decode. Don't call it just to size a buffer.
- `B64Z_MAX_ENCODED_LEN(n)` is a constant expression for sizing static arrays. It
  evaluates `n` more than once and wraps for huge `n`. Elsewhere, use
  `b64z_max_encoded_len(n)`, which evaluates `n` once and saturates at `SIZE_MAX`.

### Streaming

```c
static int put_chars(void *ctx, const char *data, size_t len)
{
    return fwrite(data, 1, len, ctx) != len;      /* nonzero aborts the stream */
}

struct b64z_encoder e;
b64z_encoder_init(&e, put_chars, stdout);
while ((n = read_some(buf, sizeof buf)) > 0)
    if (b64z_encoder_write(&e, buf, n)) break;
b64z_encoder_finish(&e);
```

The decoder works the same way: `b64z_decoder_init`, `b64z_decoder_write`, then
`b64z_decoder_finish`, which reports a token cut off by the end of input. The
encoder's callback (`b64z_enc_write_fn`) receives up to 64 characters per call, and
the decoder's (`b64z_dec_write_fn`) up to 256 bytes. Both are called when their
buffer fills and at the end of each `write` or `finish`.

- Chunks can be any size, split anywhere. Chunking never changes the encoded output.
- Errors are sticky, and the first one is reported. After a format error, the
  callback has already received everything decoded before it. A callback that has
  failed is never called again.
- The callback's `data` pointer is valid only during the call. A callback must not
  call back into the coder that invoked it; passing data to a different coder is fine.
- To reuse a struct, call its `init` function again.

### Errors

| Code | Meaning |
|---|---|
| `B64Z_OK` (0) | Success |
| `B64Z_E_SPACE` | Destination too small; the length out-parameter holds the size needed |
| `B64Z_E_CHAR` | Character outside the base64 alphabet |
| `B64Z_E_TRUNC` | Input ends in the middle of a token |
| `B64Z_E_OFFSET` | A copy points before the start of the output |
| `B64Z_E_PAD` | Nonzero padding bits after a literal run |
| `B64Z_E_WRITE` | The write callback returned nonzero |

`b64z_strerror(code)` returns a short description, never `NULL`.

## Format

A stream is a sequence of tokens, with no header or terminator. Each character is
one 6-bit symbol in the RFC 4648 alphabet `A–Z a–z 0–9 + /`, without `=` padding. The
first symbol, `sym[0]`, gives the token type.

**Copy:** 2 or 3 symbols, `sym[0]` = 0–39

```
sym[0]   [5:2] = length code L              0–9
         [1:0] = bits 7–6 of (offset − 1)
sym[1]   [5:0] = bits 5–0 of (offset − 1)   offset 1–256
L = 0–8: length = L + 3                     3–11, 2 symbols
L = 9:   length = 12 + sym[2]               12–75, 3 symbols
```

**Literal byte:** 2 symbols, `sym[0]` = 40–43

```
sym[0]   [1:0] = bits 7–6 of the byte
sym[1]   [5:0] = bits 5–0 of the byte
```

**Literal run:** 1 + ⌈8·count/6⌉ symbols, `sym[0]` = 44–63

```
sym[0]   = 42 + count                       count 2–21
sym[1..] the bytes, packed most significant bit first into 6-bit symbols;
         the last symbol is zero-padded in its low bits
```

A copy repeats `length` bytes from `offset` bytes back in the output. It may
overlap itself, so `aaaaaaaaaaa` encodes as `phcA`: a literal byte and one 10-byte
copy at offset 1, and 64 zero bytes encode as `oAkAz`: a literal byte and one
63-byte copy. Padding bits must be zero, so every token sequence has exactly one
encoding. Incompressible data costs 29 characters per 21 bytes, 3.6% more than plain
base64.

## Compile-time options

| Option | Default | Effect |
|---|---|---|
| `B64Z_HASH_BITS` | `6` | `1`–`16`: hash chains with a 2^N-byte table. `0`: brute force over all 256 offsets, the smallest and slowest encoder. |
| `B64Z_ENC_BUF` | `331` | Encoder buffer, at least 331. Larger is faster for hash builds. Must be a plain decimal integer. |

`B64Z_HASH_BITS` and `B64Z_ENC_BUF` change the size of `struct b64z_encoder`, so
`b64z.c` and every file including `b64z.h` must use the same values. The encoder
functions are named after the settings (for example `b64z_encoder_init_h6_b331`), so
a mismatch fails to link rather than corrupting memory. Every setting produces
streams any decoder can read.

## Memory and performance

The library never touches the heap. Figures below are for x86-64 at `-O2`:

| Build | Encoder state | Text | Binaries |
|---|---|---|---|
| `HASH_BITS=0`, brute force | 424 B | 44.64%, 2.32 s | 54.09%, 5.22 s |
| `HASH_BITS=4` | 696 B | 45.27%, 0.38 s | 54.90%, 0.86 s |
| `HASH_BITS=6` (default) | 744 B | 44.65%, 0.25 s | 54.31%, 0.62 s |
| `HASH_BITS=8` | 936 B | 44.64%, 0.23 s | 54.26%, 0.56 s |
| `HASH_BITS=8`, `ENC_BUF=1024` | 1,632 B | 44.64%, 0.17 s | 54.26%, 0.43 s |

The decoder is the same in every build: 288 B of state. Sizes are percentages of
plain base64 when compressing 10 MB of text (licences and C headers) and 20 MB of
binaries from `/bin` through the CLI; lower is better. Times are the best of seven
runs, which vary by about 15%. Decompression runs at about 120–140 MB/s.

- Use `8` for about 10% more speed, `0` for the smallest encoder, and
  `ENC_BUF=1024` for speed. Tables above 8 bits gain under 0.1 point.
- Brute force's speed also depends on how the compiler lays out its search loop:
  the same code has measured 1.0 to 1.6 s on 5 MB of binaries with different
  alignment flags. The hash builds don't show this.
- Hash chains check at most 16 candidates per position. This is fixed: checking
  every candidate would match brute force exactly but costs speed and lets unusual
  input slow the encoder toward brute-force speed. The gap is widest on data with
  long zero runs: on 10 MB of static libraries (`.a` files), the default gives
  49.80% and brute force 48.69%.
- Stack: `b64z_encode` uses 1,056 B with the default settings, because it holds an
  encoder struct. `b64z_decode` uses 432 B. Streaming calls use at most 240 B, plus
  your callback's stack. For the tightest budget, stream with the structs in static
  memory.

## Portability

The code only reads and writes single bytes, so byte order and the width of
`size_t` don't matter. It needs C99, 8-bit bytes and ASCII.

| Platform | Result |
|---|---|
| x86-64, GCC 13.3 and clang 18.1 | `make check` passes |
| x86, 32-bit (`make check-32`) | passes; a 4.5 GiB stream round-trips through the CLI |
| PowerPC 32-bit and s390x, big-endian, under QEMU 8.2 | both test builds pass, with and without UBSan |

Encodings are byte-identical on all three architectures, and each decodes the
others' output. To test big-endian yourself (on Debian or Ubuntu, with
`gcc-powerpc-linux-gnu` and `qemu-user`):

```bash
powerpc-linux-gnu-gcc -std=c99 -O2 -o test-ppc test.c b64z.c
qemu-ppc -L /usr/powerpc-linux-gnu ./test-ppc
```

For UBSan add `-fsanitize=undefined -latomic`; AddressSanitizer doesn't run under
QEMU. On Ubuntu, `gcc-multilib` (needed for `make check-32`) and the cross-compilers
can't be installed at the same time.

## Testing

`make check` runs the tests with the default hash chains and with brute force, under
AddressSanitizer and UBSan, then again in four more configurations: the smallest
and largest hash tables, and the largest encoder buffer with both finders. The
tests cover:

- hand-checked encodings and every error code
- copy offsets at the edge of available history
- callback batching and failure
- worst-case sizes
- thousands of random round trips, including streaming in random chunk sizes, which
  must match one-shot output byte for byte
- brute-force output matching an independent reference encoder
- 200,000 random strings fed to the decoder

It also checks that a mismatched build fails to link, and the CLI's newline, round
trip and error reporting.

## Limitations

- The decoder assumes ASCII.
- There is no checksum or length header. A corrupted stream either fails to decode
  or decodes to wrong bytes.

## License

MIT. See [LICENSE](LICENSE).
