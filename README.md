# b64z

A tiny LZ77 compressor in the spirit of snappy, whose output is plain text: every
output character is from the base64 alphabet. It is written in C99 and tuned for
small memory use and simple code rather than speed or compression ratio.

> **Experimental format.** This branch (`experiment/offset-256`) lets copies reach
> 256 bytes back instead of 128, with lengths of 3–12 instead of 3–18, and limits
> literal runs to 1–24 bytes instead of 1–32. Its streams are not compatible with those of `main`, and the stream
> carries no version marker to tell them apart. See
> [`experiments/literal-codes.md`](https://github.com/e-r-i-c/b64z/blob/experiment/literal-codes/experiments/literal-codes.md)
> on the `experiment/literal-codes` branch for how this layout was chosen.

- No heap allocation, ever. All state lives in caller-owned structs.
- Streaming encoder (680 bytes of state, or 360 with the optional brute-force match
  finder) and decoder (288 bytes), or one-shot calls.
  Streams can be any length, including over 4 GiB on 32-bit targets.
- Output is safe to embed anywhere base64 is: JSON, URLs (after escaping `+` and `/`), logs, email.
- About 3.2 KB of code at `-Os` (4.6 KB at `-O2`), all in one `.c` file.

## Building

```bash
make            # builds the b64z CLI
make check      # builds and runs the tests (brute-force and hash-chain builds) under ASan/UBSan
```

The Makefile always applies the flags the code needs (`-std=c99` and the warnings).
`CPPFLAGS`, `CFLAGS` and `LDFLAGS` from the command line or environment are added
to them, so `CFLAGS=-O3 make` still builds as C99 with warnings. If your toolchain
lacks the sanitizer runtimes, run the tests without them:

```bash
make check SAN=
```

To run all of `make check` as a 32-bit build (see [Portability](#portability)):

```bash
make check-32
```

To use the library, add `b64z.c` and `b64z.h` to your project. No other files are needed.

## Command line

```bash
./b64z -c < input > output.b64z
./b64z -d < output.b64z > input
```

The CLI streams in fixed memory, so input size does not matter. Encoded output ends
with a newline, like any text file. When decoding it skips CR and LF, so that newline
and line-wrapped input such as `fold -w 76` output both decode fine.

It reports the three kinds of failure separately and exits with status 1:

```
b64z: read error: Is a directory
b64z: write error: No space left on device
b64z: nonzero padding bits after a literal run
```

On bad input, everything decoded before the error has already been written.

## Library API

### One-shot

```c
#include "b64z.h"

char   enc[B64Z_MAX_ENCODED_LEN(sizeof data)];
size_t enc_len, dec_len;

b64z_encode(data, sizeof data, enc, sizeof enc, &enc_len);   /* enc is not NUL-terminated */

/* Decode straight into a buffer of the size you expect. If it is too small,
   B64Z_E_SPACE comes back with dec_len set to the size needed. */
int rc = b64z_decode(enc, enc_len, out, out_cap, &dec_len);
if (rc == B64Z_E_SPACE) {
    out = realloc(out, dec_len);    /* or report the error */
    rc  = b64z_decode(enc, enc_len, out, dec_len, &dec_len);
}
```

`b64z_decoded_len(enc, enc_len, &len)` validates a stream and reports its decoded
length without a buffer, but it is a full decode that discards its output. Calling
it before `b64z_decode` doubles the work: 0.32 s instead of 0.17 s for the 20 MB of
binaries in [Performance](#performance). Use it only when you need to validate
without keeping the output.

`B64Z_MAX_ENCODED_LEN(n)` is a constant expression, so it can size a static
array, but it evaluates `n` more than once and wraps for `n` above about
`SIZE_MAX / 1.375`. Never pass it anything with side effects. Anywhere else, use
`b64z_max_encoded_len(n)`, a `static inline` function that evaluates `n` once and
returns `SIZE_MAX` instead of wrapping. That matters on 32-bit targets, where the
macro wraps for inputs over about 3.1 GB.

If the destination is too small, the call returns `B64Z_E_SPACE` and still reports
the length it needed. That means `b64z_encode(src, n, NULL, 0, &len)` measures
without writing anything. `b64z_decode` sets its length out-parameter on every
return: on a format error it holds the number of bytes decoded before the error.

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
`b64z_decoder_finish`, which reports a token cut off by the end of input. The two
sides take different callback types, so the compiler catches a callback passed to
the wrong side. Both buffer their output and call back when the buffer fills and at
the end of every `write` or `finish` call that produced output:

| | Callback type | Receives |
|---|---|---|
| Encoder | `b64z_enc_write_fn` | `const char *` encoded characters, up to 64 per call |
| Decoder | `b64z_dec_write_fn` | `const uint8_t *` decoded bytes, up to 256 per call |

Rules:

- Chunks can be any size, including 0, split anywhere (even mid-token when decoding).
- The encoded output never depends on how the input was chunked. It is byte-identical
  to `b64z_encode` on the whole input.
- Errors are sticky: after one, every call returns it, and the first error is the one
  reported.
- After a decoder format error, the callback has already received every byte decoded
  before the error was detected. For `B64Z_E_PAD` that includes the last byte of the
  bad literal run, whose bits are all valid; only the unused padding bits are not.
- After `B64Z_E_WRITE`, the failed callback is never called again.
- The `data` pointer a callback receives points into the coder's own buffer and is
  valid only until the callback returns. A callback must not call any b64z function
  on the coder that invoked it. Passing the data to a *different* coder, such as a
  decoder's output into an encoder, is fine.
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

`b64z_strerror(code)` returns a short English description of any code, and
`"unknown error"` for anything else. It never returns `NULL`. If code size matters
and you never call it, build with `-ffunction-sections -Wl,--gc-sections` and its
strings are dropped.

## Format

The stream is a sequence of tokens with no header and no terminator. Each character
carries one 6-bit symbol, using the standard RFC 4648 alphabet
`A–Z a–z 0–9 + /` with no `=` padding. The first symbol of each token, `sym[0]`,
says which kind it is.

**Copy:** 2 symbols, `sym[0]` = 0–39

```
sym[0]   [5:2] = length − 3                 0–9, so length 3–12
         [1:0] = bits 7–6 of (offset − 1)
sym[1]   [5:0] = bits 5–0 of (offset − 1)   offset 1–256
```

**Literal run:** 1 + ⌈8·count/6⌉ symbols, `sym[0]` = 40–63

```
sym[0]   = 39 + count                       count 1–24
sym[1..] the bytes, packed most significant bit first into 6-bit symbols;
         the last symbol is zero-padded in its low bits
```

A copy repeats `length` bytes starting `offset` bytes back in the output. An offset
smaller than the length is legal and repeats the overlap, so `aaaaaaaaaaa` encodes
as `oYQcA`: a 1-byte literal plus one 10-byte copy at offset 1.

Each token sequence has exactly one valid encoding, because the decoder rejects
nonzero padding bits. Worst-case output, for data that does not compress, is 33
characters per 24 bytes, about 1.375× the input and 3% larger than plain base64. A
full 24-byte literal run packs into exactly 32 symbols, with no padding.

## Compile-time options

Define these with `-D`. `B64Z_HASH_BITS` and `B64Z_ENC_BUF` change the size of
`struct b64z_encoder`, so they must have the same value when compiling `b64z.c` and
any code that includes `b64z.h`. This is enforced at link time: the encoder
functions are renamed after the settings (for example `b64z_encoder_init` becomes
`b64z_encoder_init_h6_b268`), so a mismatch fails with an undefined reference
instead of corrupting memory. `make check` includes a test that a mismatched build
refuses to link.

| Option | Default | Effect |
|---|---|---|
| `B64Z_HASH_BITS` | `6` | Match finder. `1`–`16` = hash chains with a 2^N-byte table plus a 256-byte chain ring; the default `6` suits most uses, `8` compresses about 10% faster for 192 B more, and `4` compresses about 0.7 points worse. `0` = brute force over all 256 offsets: the smallest encoder (360 B of state instead of 680) and about 1 point better on binaries, but 7–8× slower. See [Memory](#memory) and [Performance](#performance). |
| `B64Z_HASH_DEPTH` | `16` | Maximum chain candidates checked per position (hash builds only). |
| `B64Z_ENC_BUF` | `268` | Encoder buffer, at least 268 (window plus longest copy). Larger means fewer `memmove`s, which makes hash builds noticeably faster. Must be a plain decimal integer, since it becomes part of symbol names. |

All builds produce streams any decoder can read. Brute force and hash chains do not
produce byte-identical output, though.

## Memory

The library never uses the heap: `b64z.o` references no allocator, and Valgrind
reports 0 allocations for both the one-shot and streaming APIs in every build.

Encoder memory by build. `ENC_BUF` is the default 268 unless stated.

| `B64Z_HASH_BITS` | Encoder state | `b64z_encode` stack | Streaming encoder stack |
|---|---|---|---|
| `0`, brute force | 360 B | 656 B | ≤ 224 B |
| `4` | 632 B | 944 B | ≤ 240 B |
| `6` (default) | 680 B | 992 B | ≤ 240 B |
| `8` | 872 B | 1,184 B | ≤ 240 B |
| `10` | 1,640 B | 1,952 B | ≤ 240 B |
| `12` | 4,712 B | 5,024 B | ≤ 240 B |
| `16` | 66,152 B | 66,480 B | ≤ 240 B |
| `8`, with `ENC_BUF=1024` | 1,632 B | 1,952 B | ≤ 240 B |

A hash build adds a 256-byte chain ring and a 2^N-byte table to the brute-force
encoder. Entries stay 1 byte: they hold stream positions mod 256, and a computed
distance of 0 is read as 256, the widest offset.

The decoder is the same in every build: 288 B of state, most of it the 256-byte
history ring, 432 B of stack for `b64z_decode` and ≤ 80 B for the streaming calls.

For comparison, `main`'s format, with its 128-byte window, needs 160 B for the
decoder, 624 B for the default encoder and 240 B for brute force.

Every struct field is the narrowest type that holds its range. What remains beyond
the buffers is mostly the callback pointer and its context pointer.

Figures are for x86-64 at `-O2`. Stack sizes are GCC's static worst case, confirmed
by measurement. The one-shot calls hold a coder struct on the stack, while the
streaming calls use yours, plus whatever your callback uses. For the tightest
budget, use the streaming API with the struct in static memory, and build with
`-DB64Z_HASH_BITS=0` if the encoder's size matters. The CLI's only
heap use is glibc's 8 KB of stdio buffers.

## Performance

Compressing 10 MB of text (licences and C headers) and 20 MB of binaries from `/bin`
through the CLI, with the default `B64Z_HASH_DEPTH` of 16 unless stated. Size is a
percentage of plain base64 of the same input; lower is better. Times are the best
of three runs, and differences under about 5% are noise. `main`'s rows were measured
in the same run, on the same files.

| Build | Text size | Text time | Binaries size | Binaries time |
|---|---|---|---|---|
| `HASH_BITS=0`, brute force | 48.88% | 2.10 s | 57.80% | 4.58 s |
| `HASH_BITS=4` | 49.58% | 0.33 s | 59.35% | 0.73 s |
| `HASH_BITS=6` (default) | 48.89% | 0.25 s | 58.77% | 0.61 s |
| `HASH_BITS=8` | 48.88% | 0.23 s | 58.70% | 0.55 s |
| `HASH_BITS=10` | 48.88% | 0.21 s | 58.66% | 0.52 s |
| `HASH_BITS=12` | 48.88% | 0.22 s | 58.66% | 0.54 s |
| `HASH_BITS=16` | 48.88% | 0.23 s | 58.66% | 0.58 s |
| `HASH_BITS=8`, `HASH_DEPTH=32` | 48.88% | 0.23 s | 58.44% | 0.56 s |
| `HASH_BITS=8`, `HASH_DEPTH=64` | 48.88% | 0.23 s | 57.96% | 0.61 s |
| `HASH_BITS=8`, `ENC_BUF=1024` | 48.88% | 0.15 s | 58.70% | 0.39 s |
| `main`'s format, default build | 54.35% | 0.20 s | 60.68% | 0.48 s |
| `main`'s format, brute force | 54.35% | 1.40 s | 60.55% | 2.67 s |

- **Against `main`'s format,** this one is 5.5 points smaller on this text and 1.9
  on the binaries (2.75 with brute force). On less repetitive text the gain is
  larger: 10–11 points on licence texts alone. The default encoder (6 bits) is
  about 25% slower than `main`'s default (8 bits). Brute force is 50–70% slower,
  since it checks twice as many offsets for longer matches.
- **From 6 bits up, compression is within 0.1 points.** The default 6 matches 8 on
  text and is 0.07 points behind on the binaries, for 192 B less state and about
  10% slower compression. 4 bits is about 0.7 points worse.
- **Deeper chains matter on binaries,** where longer copies reward checking more
  candidates. With 8 bits: 58.70% at depth 16, 58.44% at 32, and 57.96% at 64,
  within 0.2 points of brute force for about 10% more time. Text is unaffected.
- **Above 8 bits, a bigger table buys nothing:** with a 256-byte window, chains are
  already short. Moving less data does help: `ENC_BUF=1024` compresses about 30%
  faster for 760 B more state.
- **Recommendation:** keep the default `6`. Use `8` for about 10% faster
  compression at 192 B more, `0` for the smallest encoder when compression speed
  doesn't matter, `8` with `HASH_DEPTH=64` for the best compression on binaries,
  and `ENC_BUF=1024` for speed.

Decompression takes 0.16–0.17 s for the 20 MB of binaries, about 120 MB/s, in every
build.

Compression is limited mainly by the format's 256-byte window and 12-byte maximum
copy. The format experiments on the `experiment/literal-codes` branch found a
512-byte window about 1.5 points better again on this text, and a 3-symbol
long-copy token much better still, each at a larger memory cost.

## Testing

`make check` builds the tests twice, with the default hash chains and with brute
force (`HASH_BITS=0`), and runs them under AddressSanitizer and UBSan. It also
checks that a caller built with different settings than the library fails to link,
and that the CLI ends its output with a newline, round-trips through a pipe and
reports read errors, write errors and bad input correctly. `make check-32` runs all
of that again as a 32-bit build. The tests cover:

- hand-checked encodings against the format
- every error code, including errors split across streaming calls and sticky errors
- output delivered before a format error, streaming and one-shot, including a bad
  character in the middle of a literal run
- a distinct `b64z_strerror` message for every code, and `b64z_max_encoded_len`
  evaluating its argument once, agreeing with the macro and saturating instead of
  wrapping
- copy offsets at the limit of available history, before and after it reaches 256
  bytes, including the largest copy code (length 12, offset 256)
- encoder output batching: only full 64-character callbacks, apart from one partial
  flush per `write` and `finish`
- write-callback failure in the encoder and decoder
- exact worst-case size for inputs that do not compress
- 2,000+ random round trips across entropy levels, plus two 70 KB inputs
- streaming encode and decode with random chunk sizes from 0 to 300 bytes, which must
  match the one-shot output byte for byte
- brute-force output matching a separate reference encoder byte for byte
- 200,000 random strings fed to the decoder without crashing

## Portability

The code reads and writes single bytes only. It never reinterprets memory as wider
integers, so it doesn't depend on byte order, and no state depends on the width of
`size_t`. It needs C99, 8-bit bytes and an ASCII character set (see
[Limitations](#limitations)).

Tested with GCC 13.3, clang 18.1 and QEMU 8.2 user-mode emulation:

| Platform | How | Result |
|---|---|---|
| x86-64 | native, GCC and clang | `make check` passes under ASan and UBSan (clang needs `SAN=` where its sanitizer runtime is missing) |
| x86, 32-bit | native, `make check-32` | `make check` passes in full under ASan and UBSan; a 4.5 GiB stream round-trips exactly through the CLI |
| PowerPC, 32-bit, big-endian | cross-compiled, run under `qemu-ppc` | both test builds pass, with UBSan and without sanitizers |
| s390x, 64-bit, big-endian | cross-compiled, run under `qemu-s390x` | both test builds pass, with UBSan and without sanitizers |

The encoded output is byte-identical on x86, PowerPC and s390x, and data encoded on
any of them decodes exactly on the others. This was checked with 2 MB of text, a
binary and 5 MB of generated data, across all nine encode/decode pairs.

The 4.5 GiB stream was made of short random runs and copies, so a copy reaches
across the 4 GiB mark. That matters because an earlier version of the decoder kept
a `size_t` byte count, which on 32-bit targets wraps after 4 GiB. Tested on `main`'s
format, it rejected such a stream with `B64Z_E_OFFSET` two bytes past 4 GiB. The
decoder now keeps no running count at all.

To repeat the 32-bit tests, install a 32-bit toolchain (on Debian and Ubuntu,
`gcc-multilib`) and run `make check-32`. Add `SAN=` if it has no 32-bit sanitizer
runtimes.

To run the tests on a big-endian target, cross-compile them and run them under
QEMU. For 32-bit PowerPC on Debian or Ubuntu, with `gcc-powerpc-linux-gnu` and
`qemu-user` installed:

```bash
powerpc-linux-gnu-gcc -std=c99 -O2 -o test-ppc test.c b64z.c
qemu-ppc -L /usr/powerpc-linux-gnu ./test-ppc
```

Add `-DB64Z_HASH_BITS=0` to test brute force too. To add UBSan, use
`-fsanitize=undefined -latomic`: 32-bit PowerPC's sanitizer runtime needs
`libatomic`. AddressSanitizer does not run under QEMU user-mode emulation. On
Ubuntu, `gcc-multilib` and the cross-compilers cannot be installed at the same
time.

## Limitations

- The decoder's character lookup assumes ASCII.
- There is no checksum or length header. A corrupted stream either fails to decode
  or decodes to wrong bytes.

## License

MIT. See [LICENSE](LICENSE).
