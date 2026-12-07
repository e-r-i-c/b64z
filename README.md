# b64z

A tiny LZ77 compressor in the spirit of snappy, whose output is plain text: every
character is from the base64 alphabet. Written in C99, tuned for small memory use
and practicality rather than speed or compression ratio.

- No heap allocation. All state lives in caller-owned structs.
- Streaming encoder (760 bytes of state) and decoder (304 bytes), or one-shot calls.
  Streams can be up to 2⁶⁴ − 1 bytes long, including over 4 GiB on 32-bit targets.
- Output can go anywhere base64 can: JSON, logs, email, URLs (after escaping `+`, `/`
  and the one `=`).
- Every stream ends with its length and a CRC-24, which the decoder checks.
- Under 4 KB of code and constants at `-Os`: 3.2 KB on Cortex-M3, 3.7 KB on
  x86-64. All in one `.c` file: to use it, add `b64z.c` and `b64z.h` to your
  project.

## Building

```bash
make             # the b64z CLI
make check       # tests, under ASan and UBSan
make check SAN=  # tests without sanitizers, for toolchains that lack them
make check-32    # all of make check as a 32-bit build
```

The flags the code needs (`-std=c99` and the warnings) are always applied; your
`CPPFLAGS`, `CFLAGS` and `LDFLAGS` are added to them. `make check` also treats
warnings as errors, and plain `make` doesn't, so a newer compiler's warnings
can't break your build. `make check WERROR=` allows them.

## Command line

```bash
./b64z -c < input > output.b64z
./b64z -d < output.b64z > input
./b64z -V                          # prints the version, e.g. "b64z 0.1.0"
```

The CLI streams in fixed memory. Encoded output ends with a newline, and decoding
skips CR and LF, so line-wrapped input works. Read errors, write errors and bad input
are reported separately, with exit status 1. On bad input, everything decoded before
the error has already been written. A wrong length or checksum is found only at the
end of a stream, after its output has been written, so that output may be wrong:
decode to a temporary file and keep it only if `b64z -d` succeeds. Encoded files can
be concatenated: `cat a.b64z b.b64z | ./b64z -d` decodes both, one after the other.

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
    uint8_t *p = realloc(out, dec_len);   /* fails for SIZE_MAX */
    if (p) {
        out = p;
        rc  = b64z_decode(enc, enc_len, out, dec_len, &dec_len);
    }
}
```

- Size `enc` with `B64Z_MAX_ENCODED_LEN`, as above, and the output always fits.
  The macro is a constant expression, for static arrays. It allows for the
  longest trailer, so it can be up to 13 characters more than needed. It evaluates
  its argument more than once and wraps for huge sizes. Elsewhere, use the function
  `b64z_max_encoded_len()`, which evaluates its argument once and saturates at
  `SIZE_MAX`.
- The decoded size isn't known in advance, so if `out` is too small,
  `b64z_decode` returns `B64Z_E_SPACE` with `dec_len` set to the size needed, as
  above.
- On a format error, `dec_len` is the number of bytes decoded before the error,
  and up to `out_cap` of them are in `out`. With `B64Z_E_CHECK` or
  `B64Z_E_LENGTH`, the whole stream was decoded but failed its length or checksum
  check, so don't trust what's in `out`.
- `b64z_decoded_len()` validates a stream and reports its length without a buffer,
  but it is a full decode. Don't call it just to size a buffer.
- A length that doesn't fit in a `size_t` gives `B64Z_E_SPACE` with `enc_len` or
  `dec_len` set to `SIZE_MAX`, from both `b64z_encode` and `b64z_decode`. Only
  32-bit targets get there, but decoding gets there easily: repeat copies turn 2
  characters into 74 bytes, so 116 MB of input can decode to 4 GiB. Stream such
  input instead.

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
`b64z_decoder_finish`, which reports how the input ended if not right after a
trailer (see [Errors](#errors)). The encoder's callback (`b64z_enc_write_fn`)
receives up to 64 characters per call, and the decoder's (`b64z_dec_write_fn`) up
to 256 bytes. Both are called when their buffer fills and at the end of each
`write` or `finish`.

- Chunks can be any size, split anywhere. Chunking never changes the encoded output.
- `b64z_encoder_finish` ends the stream with its trailer, but you can keep writing:
  that starts a [joined stream](#joined-streams), so `finish` also works as a
  checkpoint the decoder verifies when it gets there. Calling it twice in a row adds
  an empty stream.
- Errors are sticky, and the first one is reported. After a format error, the
  callback has already received everything decoded before it. A callback that has
  failed is never called again.
- The decoder passes bytes on as it decodes them, before it can check the trailer.
  Treat them as unverified until `b64z_decoder_finish` returns `B64Z_OK`. On
  `B64Z_E_CHECK` they may be wrong, or all correct if the trailer itself was damaged.
- The callback's `data` pointer is valid only during the call. A callback must not
  call back into the coder that invoked it; passing data to a different coder is fine.
- To reuse a struct, call its `init` function again.

### Errors

| Code | Encode | Decode | Meaning |
|---|:-:|:-:|---|
| `B64Z_OK` (0) | ✓ | ✓ | Success |
| `B64Z_E_SPACE` | ✓ | ✓ | One-shot only: destination too small; the length out-parameter holds the size needed, or `SIZE_MAX` if that doesn't fit in a `size_t` |
| `B64Z_E_WRITE` | ✓ | ✓ | Streaming only: the write callback returned nonzero |
| `B64Z_E_CHAR` | | ✓ | Character outside the base64 alphabet |
| `B64Z_E_TRUNC` | | ✓ | A token is cut short, by the end of the input or by a `=` |
| `B64Z_E_OFFSET` | | ✓ | A copy points before the start of its stream |
| `B64Z_E_CHECK` | | ✓ | The trailer is wrong, cut short or malformed |
| `B64Z_E_NOCHECK` | | ✓ | Input ends between tokens without a trailer |
| `B64Z_E_LENGTH` | | ✓ | The trailer's length doesn't match the bytes decoded |

The encoder can only fail for lack of somewhere to put its output; every input is
valid. The decoder's other errors are all about the input.

Input that stops early gives one of three errors, by where it stops: inside a token
(`B64Z_E_TRUNC`), cleanly between tokens with no trailer (`B64Z_E_NOCHECK`), or
after a trailer's `=` (`B64Z_E_CHECK`). A `=` inside a token also cuts it short,
and gives `B64Z_E_TRUNC` too. Once the `=` has appeared, anything wrong
with the trailer is `B64Z_E_CHECK`, including a character outside the alphabet,
except a length that doesn't match, which is `B64Z_E_LENGTH`. The length is checked
first, a symbol at a time, so a stream that lost or gained bytes gets
`B64Z_E_LENGTH`, and one with the right number of wrong bytes gets
`B64Z_E_CHECK`. `B64Z_E_NOCHECK` is what a stream with its trailer missing gives. A
stream cut exactly between two tokens gives it too: the decoder can't tell the two
apart.

Neither `B64Z_E_NOCHECK` nor `B64Z_E_LENGTH` can show before a stream's last byte,
so when either is returned, every decoded byte has already reached the callback,
or `dst` up to `cap`.

`b64z_strerror(code)` returns a short description, never `NULL`.

## Format

A stream is a sequence of tokens, then a trailer of 6 or more characters. There is
no header.
Each token character is one 6-bit symbol in the RFC 4648 alphabet `A–Z a–z 0–9 + /`.
`=` appears only to start a trailer; it is not base64 padding. The first symbol of a
token, `sym[0]`, gives its type. Each token is shown here as its bits, 6 to a symbol
(one character), most significant first:

```
sym[0] bits                   token
0-15   00xxxx xxxxyy yyyyyy : literal, 2 bytes (x,y)
16-19  0100xx xxxxxx        : literal, 1 byte (x)
20     010100 ...           : literal, 9 bytes
21     010101 ...           : literal, 12 bytes
22     010110 ...           : literal, 15 bytes
23     010111 gggggg        : copy g+11 (11-74) bytes from the previous offset
24-27  0110ss ssssss gggggg : copy g+11 (11-74) bytes from offset s+1 (1-256)
28-31  0111ss ssssss        : copy 10 bytes from offset s+1 (1-256)
32-63  1gggss ssssss        : copy g+2 (2-9) bytes from offset s+1 (1-256)

...    the bytes, most significant bit first, 4 symbols per 3 bytes
       (xxxxxx xxyyyy yyyyzz zzzzzz)
```

Every literal token fills whole symbols, so there are no padding bits. The encoder
writes a run of literal bytes, 15 at a time, as its largest multiple of 3 in one
token, if that is at least 9 bytes, then 2-byte tokens, then a 1-byte token for a
byte left over. Literals of 3 or 6 bytes need no token of their own: 2 + 1 and
2 + 2 + 2 bytes cost the same.

**Trailer:** after the last token

```
'='       starts the trailer
length    the number of bytes this stream decodes to, 5 bits per symbol,
          least significant first; bit 5 is set on every symbol but the last
checksum  4 symbols: CRC-24 of the bytes this stream decodes to, then of the
          length symbols' values (0–63, one byte each), most significant first
```

The length takes 1 symbol up to 31 bytes, 2 up to 1,023, 3 up to 32,767, and one
more per 5 bits, so a trailer is 6 characters for short streams, 12 for 4 GiB and
at most 18. It must be in its shortest form.
The CRC is CRC-24/OpenPGP from RFC 4880: polynomial `0x864CFB`, initial value
`0xB704CE`, most significant bit first, no final xor. Its check value, for the
bytes `123456789`, is `0x21CF02`.

A copy repeats `length` bytes from `offset` bytes back in the stream's output. It
may overlap itself, as in run-length coding. A repeat copy (23) takes its offset
from the last copy of the other kind (24–63) before it in the stream, or 1 if there
was none, so it costs 2 characters for 11 to 74 bytes, where an ordinary copy costs
3. It catches runs of a byte and of a short pattern, and data that repeats with
gaps, such as tables. The encoder takes a repeat copy when it covers at least as
many bytes per character as the longest other copy. Of equally long ordinary
copies, it takes the one at the previous offset, which keeps that offset for later
repeat copies.

So eleven equal bytes encode as a literal byte and one 10-byte copy at offset 1,
then the trailer. 64 zero bytes encode as a literal byte and one 63-byte repeat
copy, and their length, 64, takes two symbols: 0 with bit 5 set, then 2. Empty
input encodes as just the trailer. Incompressible data costs 21 characters per 15
bytes, 5% more than plain base64, plus the trailer. No input costs more than that
rate plus 1 character, which short literals between copies can add;
`B64Z_MAX_ENCODED_LEN` allows for it. To stay within it, the encoder never writes
a 2-byte copy after 5, 7 or 10 pending literal bytes, which would cost 10
characters for 7 bytes, 13 for 9 or 17 for 12; it leaves the 2 bytes as literals.

Copies reach at most 256 bytes back. This is deliberate: the window sets the
memory both sides need, and memory comes before ratio here. The decoder keeps the
last 256 bytes as its history, and the encoder keeps the window plus 74 bytes of
lookahead in its struct, which `b64z_encode` holds on the stack. A wider window
would grow both, and the encoder's hash chains more than proportionally, since
their entries fit in one byte only because distances do. Longer reach would
compress better, but b64z aims for small, simple code with predictable memory,
not for the best ratio.

A corrupted stream that still parses passes the checksum by chance about once in
17 million (2⁻²⁴). Measured on 100-byte to 10 KB pieces of the text and binaries
below, 240,000 single-character substitutions and 240,000 truncations inside the
tokens were all rejected. Without the trailer, the tokens alone decoded cleanly to
wrong data for 97% of those substitutions and 38–40% of those truncations. A
CRC only catches accidents: anyone who alters a stream on purpose can write a
matching trailer.

### Examples

Each example is the CLI's output, without its trailing newline, split into
tokens, with plain base64 for comparison. Numbers in parentheses are the
characters' 6-bit values.

```
$ printf '' | ./b64z -c
=AYWnT
  =                 trailer
  A                 length 0
  YWnT              CRC-24
```

Empty input is just the trailer.

```
$ printf 'hello world' | ./b64z -c
UaGVsbG8gd29yGxk=La3cL
  U aGVsbG8gd29y    literal, 9 bytes (U = 20): "hello wor"
  Gxk               literal, 2 bytes (G = 6): "ld"
  = L a3cL          trailer: length 11, CRC
base64: aGVsbG8gd29ybGQ=
```

A 9-byte literal's characters are the plain base64 of its bytes. A 2-byte
literal's first character also carries the top 4 bits of its first byte (6 is
0110, from 0x6C, `l`), so its characters differ from plain base64.

```
$ printf 'hello hello hello' | ./b64z -c
GhlGxsG8gYFA=R/869
  Ghl Gxs G8g       three 2-byte literals: "he", "ll", "o "
  YFA               copy 11 bytes (A = 0) from offset 6 (F = 5): "hello hello"
  = R /869          trailer: length 17, CRC
base64: aGVsbG8gaGVsbG8gaGVsbG8=
```

The copy overlaps itself: it starts 6 bytes back, at the first `hello `, and goes
on to read bytes it has just written.

```
$ head -c 64 /dev/zero | ./b64z -c
QAX0=gCXjah
  QA                literal, 1 byte (Q = 16): 0x00
  X0                repeat copy (X = 23) of 63 bytes (0 = 52), from offset 1
  = gC Xjah         trailer: length 64 (g = 32: 0, more follows; C = 2: 2 × 32), CRC
base64: AAAA…AA== (88 characters)
```

No copy came before it, so the repeat copy uses offset 1, which makes it a run of
the previous byte.

### Joined streams

Another stream may follow a trailer, and the decoder carries on into it as more of
the same output. Joined streams are independent: each trailer's length and checksum
cover only its own stream's bytes, and each stream starts afresh, with no history
and a previous offset of 1. A copy that reaches into an earlier stream is
`B64Z_E_OFFSET`. So concatenating encoded streams always works, and writing after
`b64z_encoder_finish` gives exactly what encoding the rest separately would. Each
`finish` therefore costs a little compression in what follows it.
`B64Z_MAX_ENCODED_LEN` is per stream: for joined streams, add up the bound for each
one's bytes.

## Compile-time options

| Option | Default | Effect |
|---|---|---|
| `B64Z_HASH_BITS` | `6` | `1`–`16`: hash chains with a 2^N-byte table. `0`: brute force over all 256 offsets, the smallest and slowest encoder. |
| `B64Z_ENC_BUF` | `330` | Encoder buffer, at least 330. Larger is faster for hash builds. Must be a plain decimal integer. |

`B64Z_HASH_BITS` and `B64Z_ENC_BUF` change the size of `struct b64z_encoder`, so
`b64z.c` and every file including `b64z.h` must use the same values. The encoder
functions are named after the settings (for example `b64z_encoder_init_h6_b330`), so
a mismatch fails to link rather than corrupting memory. Every setting produces
streams any decoder can read.

## Memory and performance

The library never touches the heap. Figures below are for x86-64 at `-O2`:

| Build | Encoder state | Text | Binaries |
|---|---|---|---|
| `HASH_BITS=0`, brute force | 432 B | 40.84%, 0.89 s | 50.94%, 1.94 s |
| `HASH_BITS=4` | 712 B | 41.69%, 0.24 s | 51.83%, 0.57 s |
| `HASH_BITS=6` (default) | 760 B | 40.86%, 0.20 s | 51.24%, 0.48 s |
| `HASH_BITS=8` | 952 B | 40.85%, 0.18 s | 51.19%, 0.46 s |
| `HASH_BITS=8`, `ENC_BUF=1024` | 1,640 B | 40.85%, 0.17 s | 51.19%, 0.41 s |

The decoder is the same in every build: 304 B of state. Sizes are percentages of
plain base64 when compressing 10 MB of text (licences and C headers) and 20 MB of
binaries from `/bin` through the CLI; lower is better. Times are the best of seven
runs, which vary by about 15%. Decompression runs at about 150 MB/s on the text
and 130 MB/s on the binaries.

The trailer costs 16 bytes of encoder state (8 for brute force and
`ENC_BUF=1024`, where the checksum fits in padding) and 8 for the decoder, plus
about 800 bytes of code and constants. Computing the checksum makes decompression
take about 34% longer on the text and 30% longer on the binaries, the default
encoder 6–12% longer, and the fastest build, `ENC_BUF=1024`, 30–34% longer.
Counting the length costs too little to measure.

- Use `8` for up to 10% more speed, `0` for the smallest encoder, and
  `ENC_BUF=1024` for speed. Tables above 8 bits gain under 0.1 point.
- Brute force's speed also depends on how the compiler lays out its search loop:
  alignment flags alone have moved it by up to 60%. The hash builds don't show
  this.
- Hash chains check at most 16 candidates per position. This is fixed: checking
  every candidate would match brute force exactly but costs speed and lets unusual
  input slow the encoder toward brute-force speed. The gap is widest on data with
  long zero runs: on 10 MB of static libraries (`.a` files), the default gives
  47.97% and brute force 46.92%.
- Code size at `-Os`, counting code and constant data but not unwind tables
  (`.eh_frame`), which C doesn't need: 3,647 B on x86-64 and 3,769 B on 32-bit x86
  with GCC 13.3; 3,104 B on Cortex-M0, 3,172 B on Cortex-M3 and 3,822 B on RISC-V
  (rv32imc) with clang 18.1. On x86, compilers add about 750 B of unwind tables
  unless built with `-fno-asynchronous-unwind-tables`.
- Stack: `b64z_encode` uses 1,056 B with the default settings, because it holds an
  encoder struct. `b64z_decode` uses 496 B. Streaming calls use at most 224 B, plus
  your callback's stack. For the tightest budget, stream with the structs in static
  memory.

## Portability

The code only reads and writes single bytes, so byte order and the width of
`size_t` don't matter. It needs C99, 8-bit bytes, ASCII and `uint64_t`.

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

- hand-checked encodings, trailers and every error code
- the trailer: required, checked symbol by symbol, length first, and starting
  afresh after it; lengths of one and two symbols, wrong or not in shortest form
- joined streams: concatenated, finished twice, and written after `finish`, with
  random `finish` points in every round trip, each stream matching its one-shot
  encoding; copies and repeat copies into an earlier stream rejected
- every byte delivered before a missing trailer or a wrong length is reported,
  in chunks of 1 to 4,096 characters
- 20,000 streams with one character changed, none of which may decode to wrong data
- copy offsets at the edge of available history, and repeat copies' offsets
- callback batching and failure, no empty callbacks, and output delivered before
  each `write` returns
- the encoder's rules at their boundaries: a repeat copy against a longer
  ordinary one, the previous offset winning ties, and 2-byte copies skipped
- worst-case sizes, and the size bound against every mix of literals and copies the
  encoder can write, up to 2,000 bytes
- thousands of random round trips, including streaming in random chunk sizes, which
  must match one-shot output byte for byte
- brute-force output matching an independent reference encoder, and hash builds
  from 4 bits up matching it where they must (copies from exactly 256 back) and
  coming within 0.5% of its size over all the round trips
- 200,000 random strings fed to the decoder, one-shot and a character at a time,
  which must agree on the error, the length and the bytes

It also checks that a mismatched build fails to link, and the CLI's newline, round
trip, joined streams, CRLF-wrapped input and error reporting. On 32-bit builds, it decodes a valid
4 GiB stream through the one-shot calls, whose length then doesn't fit in a
`size_t`; that takes about a minute.

## Limitations

- The decoder assumes ASCII.
- The length and checksum come at the end of the stream, so a streaming decoder
  passes on corrupt bytes before it can report them.
- Input cut off exactly between two joined streams decodes without error, as the
  shorter stream it then looks like.

## License

MIT. See [LICENSE](LICENSE).
