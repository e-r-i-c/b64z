# AGENTS.md: handoff notes

Notes for the next agent working on b64z. `README.md` is the user-facing reference;
this file covers how to work on the code, what not to break, and what is still
undecided.

## What this is

b64z is a small LZ77 compressor in C99 whose output uses only base64 characters,
one 6-bit symbol per character, and ends with a CRC-24 trailer. The owner's
priorities, in order: **memory use**, then **clean, simple code**, then speed and
compression ratio. Measure any change's
memory cost and report it alongside its gains.

## Layout

| File | Contents |
|---|---|
| `b64z.h` | Public API, the format description, compile-time options, the structs |
| `b64z.c` | The whole library: streaming encoder and decoder, plus one-shot wrappers |
| `b64z_cli.c` | `b64z -c` / `-d` / `-V` CLI; streams through a fixed 4 KB buffer |
| `test.c` | The test suite, including an independent reference encoder |
| `test_wrap.c` | `make wrap-check`: a 4 GiB one-shot decode, run on 32-bit builds |
| `Makefile` | Build, `check`, `check-32`, configuration, link-mismatch, CLI and wrap checks |
| `README.md` | Format, API, options, measured memory and performance, portability |

## Build and verify

```bash
make            # CLI only
make check      # tests with the default hash finder and with brute force, under
                # ASan+UBSan; four more configurations (config-check, listed
                # in CONFIGS in the Makefile); the link-mismatch and CLI checks;
                # wrap-check, which skips itself unless size_t is 32 bits
make check-32   # all of make check again as a 32-bit (-m32) build; its
                # wrap-check decodes a 4 GiB stream one-shot, about a minute
make check SAN= # without sanitizers, for toolchains that lack their runtime
```

Before pushing:

- `make check` must pass.
- Run `make check-32` if you touch types, structs or anything that counts bytes.
- The library must build warning-free with `-std=c99 -Wall -Wextra -Wpedantic
  -Wconversion`, which includes sign conversions. `make check` and `make
  check-32` enforce this with `-Werror` for every source, the CLI through
  `abi-check`; plain `make` doesn't, so a newer compiler can't break users'
  builds. Don't pass `WERROR=` to get a change through. Check C11 and C17 too if
  you touch the header. Before `-Werror`, `check-32` passed while a length-field
  macro comparing a 32-bit `size_t` with `1ull << 35` drew `-Wtype-limits`
  warnings in every file including the header.
- For format or bit-manipulation changes, also run the big-endian checks described
  under Portability in `README.md` (PowerPC and s390x under QEMU).

## Invariants: don't break these

- **No heap.** `b64z.o` must reference no allocator; `nm -u` should show only
  `memcpy`, `memmove` and `__stack_chk_fail`. All state lives in caller-owned
  structs.
- **One implementation of the format.** `b64z_encode` and `b64z_decode` are thin
  wrappers around the streaming coders. Don't add a second code path.
- **Chunking never changes output.** The encoder only decides a match at a position
  once it has a full `B64Z_MAX_COPY` bytes of lookahead (or at `finish`). Hash
  positions are indexed lazily, just before each search, for the same reason.
  The tests compare chunked streaming against one-shot output byte for byte, and
  joined streams (random `finish` points) against the reference encoder and
  against a second, differently chunked run. Where `finish` is called does
  change the output, by design: no copy crosses it.
- **The reference encoder in `test.c` is the spec.** Brute-force output must match
  it byte for byte. If the format changes, change the reference encoder
  independently of the library, don't copy library code into it.
- **Byte counts are `uint64_t`, never `size_t`.** An earlier `size_t` counter in
  the decoder wrapped after 4 GiB on 32-bit targets and rejected valid streams;
  this was reproduced. The decoder's ring indices and history count stop at the
  window size. The trailer's length field needs each stream's byte count, so
  both coders keep one as `uint64_t` (8 B each), which can't wrap in practice:
  2⁶⁴ bytes is 584 years at 1 GB/s. Past that, both counts would wrap the same
  way, so the trailer would carry the length modulo 2⁶⁴ and still match: the
  README's limit of 2⁶⁴ − 1 bytes is the length field's range, not something the
  decoder enforces. The 4.5 GiB test covers a count past 2³² on a 32-bit build.
  The one exception is the one-shot calls' output count, which must be a `size_t`
  because they report it as one. It stops at `SIZE_MAX` instead of wrapping, and
  that value means `B64Z_E_SPACE` whatever the buffer size. A wrapped count once
  made `b64z_decode` return `B64Z_OK` with length 100 for a valid 4 GiB stream,
  which 172 MB of long copies decode to; `wrap-check` reproduces it.
- **Configuration that changes struct layout must be part of the symbol names.**
  `B64Z_HASH_BITS` and `B64Z_ENC_BUF` are pasted into the encoder function names
  through `B64Z_ABI()`, so mismatched builds fail to link instead of corrupting
  memory. `make check` verifies this. Any new layout-changing option must do the
  same, and be range-checked with `#error` in `b64z.h` before the structs use it.
- **Narrowest field types,** with explicit casts on stores. Keep `-Wconversion`
  clean.
- **Byte-oriented code only:** no type punning or wider loads, so byte order never
  matters. Encodings are verified byte-identical on x86, PowerPC and s390x.
- **Error behaviour:** errors are sticky and the first one wins. After a decoder
  format error, everything decoded before it has already been delivered. A failed
  callback is never called again.
- **Every stream ends with a trailer, and streams can be joined.** Each stream,
  even an empty one, ends with `=`, its decoded length (5 bits per symbol, low
  first, bit 5 = more follow, shortest form) and a 4-symbol CRC-24/OpenPGP of its
  decoded bytes followed by the length symbols. The decoder compares the length
  and then the CRC a symbol at a time; a length symbol that differs is
  `B64Z_E_LENGTH`, at the owner's request. It checks the length by shifting its
  count down 5 bits per symbol, which leaves it 0 for the next stream and needs
  no accumulator, and why the field is low-first. Input that doesn't
  end right after a trailer gets an error for where it stopped, at the owner's
  request: `B64Z_E_TRUNC` inside a token (as is a `=` there), `B64Z_E_NOCHECK` cleanly between tokens
  with no trailer, `B64Z_E_CHECK` inside a trailer. After a trailer's `=`,
  anything wrong with it except a mismatched length is `B64Z_E_CHECK`, even a
  character outside the alphabet. A stream cut exactly between two tokens can't be told from one with
  no trailer, and gets `B64Z_E_NOCHECK`.
  Whatever follows a trailer is another stream: both sides reset the CRC and the
  byte count, and nothing else. The window runs on, so writing after `finish` produces copies
  reaching into the previous stream, and the decoder's history is never reset.
  The owner asked for both write-after-`finish` and concatenation. Decoded bytes
  reach the callback before their trailer is checked; the docs say to treat them
  as unverified until `finish` succeeds. The reference encoder in `test.c`
  computes the CRC a bit at a time, independently of the library's nibble table,
  and models joined streams on its own.
- **Callback batching:** the encoder delivers up to `B64Z_ENC_OUT` (64) characters
  per call, the decoder up to `B64Z_WINDOW` bytes, flushing when full and at the end
  of every `write`/`finish`. Callbacks must not call back into the coder that
  invoked them; this is documented in the header.
- **Hash-chain depth is fixed at 16,** by the owner's decision: speed and
  worst-case performance matter more than the last point of ratio. Checking the
  whole chain (up to 256 candidates) would equal brute force: 0.2 points smaller
  on binaries and 1.1 on zero-heavy static libraries, but those compress about
  1.5x as slowly, with brute-force speed as the worst case. Don't make it
  configurable or raise it without asking. The reasoning is in the comment above
  `HASH_DEPTH` in `b64z.c`.
- **CLI behaviour:** encoded output ends with a newline; decoding skips CR and LF;
  read errors, write errors and format errors are reported separately.
  `make check` tests all of this.

## Conventions

- **b64z is unreleased.** Don't keep compatibility with old builds, options or
  stream formats: no shims, deprecation errors or migration notes.
- **Version:** the `B64Z_VERSION*` macros in `b64z.h`, starting at 0.1.0. Update
  `B64Z_VERSION` together with the three numbers (`test.c` checks they agree) and
  the example in `README.md`. Don't bump it or tag a release unless the owner
  asks; the owner decides when and by how much.
- New source files start with `SPDX-License-Identifier: MIT`. The project is MIT,
  copyright "b64z contributors".
- Every number in `README.md` and the header comments was measured. If a change
  affects them, re-measure, don't estimate, and keep the header and README
  consistent with each other.
- `B64Z_MAX_ENCODED_LEN` must stay a constant expression for static arrays.
  `b64z_max_encoded_len()` is the safe version, and saturates at `SIZE_MAX`.
- Commit messages: a short imperative subject, then a body saying what changed and
  why, with measured effects.

## How the numbers were measured

- **Test data.** The README's figures use files built from system files on an
  Ubuntu 24.04 container, so they depend on that machine:

  ```bash
  cat /bin/* 2>/dev/null | head -c 20000000 > bin20m
  (cat /usr/share/common-licenses/* /usr/share/doc/*/copyright 2>/dev/null; \
   find /usr/include -name '*.h' -exec cat {} + 2>/dev/null) | head -c 10000000 > text10m
  ```

  **These files drift.** Installing packages adds files to `/usr/share/doc` and
  `/usr/include`, which changes `text10m`. One session's installs moved the
  previous format's text figure from 50.43% to 54.35%. Only compare figures
  measured on the same copy of the files: regenerate them and re-measure every row
  you compare. The README's figures were all measured together.
- **Size** is reported as a percentage of plain base64 of the same input, excluding
  the CLI's trailing newline.
- **Time** is the best of seven runs with `/usr/bin/time` (from the `time` package),
  interleaving the builds being compared. Runs here vary by about 15%, so treat
  smaller differences as noise. The machine itself also drifts: one batch ran
  about 30% slower across every build than a batch an hour later. So compare only
  numbers from the same interleaved batch, and re-time a whole table at once
  rather than one row. The brute-force build is also sensitive to code
  layout: an unrelated change moved it from 1.0 to 1.6 s on 5 MB at `-O2`, while
  `-falign-loops=32` or `-O3` put both versions at 1.3 s. Check with those flags
  before blaming a change for a brute-force slowdown.
- **Static libraries** (zero-heavy, for run-length behaviour):
  `cat /usr/lib/x86_64-linux-gnu/*.a | head -c 10000000 > obj10m`.
- **Code size:** `.text` plus every `.rodata*` section at `-Os`, built with
  `-fno-asynchronous-unwind-tables`. Don't use `size`'s "text" column: it counts
  `.eh_frame` too, about 800 B on x86-64. Figures in this file's history up to
  4,194 B were measured that way; the same build is 3,378 B without them. The
  cross targets are measured with `clang --target=thumbv7m-none-eabi
  -mcpu=cortex-m3` (and `thumbv6m`/`cortex-m0`, `riscv32-unknown-elf
  -march=rv32imc`), `-ffreestanding`, and a stub `string.h` declaring `memcpy`
  and `memmove`; `llvm-size -A` gives the sections. On this basis the format
  before the trailer (commit `c817da9`) was 2,576 B on x86-64, 2,186 B on
  Cortex-M3 and 2,776 B on RISC-V. `main` at `eb83424` measures 3,522 B on
  32-bit x86 this way, not the 3,530 its README gave.
- **Heap:** `valgrind` for the allocation count. Without the CLI's glibc stdio, the
  library makes no allocations.
- **Stack:** GCC's `-fcallgraph-info=su` for the static worst case, confirmed by
  running each call on a thread stack pre-filled with a pattern. Neither
  reproduces the README's figures for `eb83424` exactly (the call graph at
  `-O2` gives 1,120 / 512 / 256 B, counting the one-shot sink), so packed
  literals were measured as a difference from `eb83424` by both methods, which
  agreed (−16, 0, −16), and the README's figures adjusted by it. The probe
  must fill and scan from inside the thread, with a plain loop: thread start
  and exit, and lazy symbol binding (6 KB), reach deeper than any b64z call.
- **Large streams:** the 4.5 GiB test pipes 4,831,838,208 bytes of generated data
  through the 32-bit CLI (`-c | -d`) and compares input and output checksums. The
  data alternates 1–8 random bytes (values 0–15) with copies of 3–75 bytes from
  1–256 back, so copies and long copies occur everywhere, including across the
  4 GiB mark. Last run on packed literals (`format/literal-packing`): identical,
  77 s, ending in the length field `gggggwE` (87 s on the trailer format at
  commit `47a22d8`, 70 s at commit `94c0c26`, before the trailer). The
  generator was rewritten from this description for that run.
  Re-run it after any change to the format or the decoder's counters.

## Environment quirks seen in this container

- Packages installed during a session are gone in the next one unless they're added
  to the environment's setup script.
- **On Ubuntu, `gcc-multilib` conflicts with the cross-compilers**
  (`gcc-powerpc-linux-gnu`, `gcc-s390x-linux-gnu`). Install one set at a time.
  Removing `gcc-multilib` drops a header link that 32-bit builds need, so reinstall
  it before `make check-32`. That target's toolchain check catches a half-installed
  setup.
- AddressSanitizer does not run under QEMU user-mode emulation; use UBSan there.
  UBSan on 32-bit PowerPC needs `-lubsan -latomic` at the end of a static link.
- clang here has no sanitizer runtime: use `CC=clang make check SAN=`.
- `cli-check` writes to `/dev/full`, so it expects Linux.
- This environment's stop hook asks for uncommitted changes to be committed and
  pushed at the end of a turn.

## Format history

- **`format/literal-packing` (this branch, not merged):** packed literals,
  with the trailer and copies of the entry below. `sym[0]` 0–15 is a 2-byte
  literal (`00xxxx xxxxyy yyyyyy`, 3 symbols), 16–19 a 1-byte literal
  (`0100xx xxxxxx`), 20–22 literals of 9, 12 and 15 bytes, and 23 a long
  literal of 18 + 3n bytes (18–63) with `sym[1]` = `rrnnnn`; the two `r` bits
  are reserved and must be 0 (`B64Z_E_RESERVED`, which replaced `B64Z_E_PAD`).
  Copies keep their costs: 24–27 long (`0110oo oooooo llllll`, 12–75), 28–31
  length 11, 32–63 lengths 3–10 (`1llloo oooooo`). Every token is whole
  symbols, so there is no padding. The encoder writes each literal stretch
  (at most 63 bytes at a time) as its largest multiple of 3 if that is at
  least 9, then 2-byte tokens, then at most one 1-byte token.
  - **How it was chosen.** The owner noticed the old 2-byte run cost the same
    as two single bytes (4 symbols), and proposed this layout with 3-, 6- and
    9-byte codes and a long literal from 12. Simulated with the library's
    parse: 3 and 6 are redundant (2 + 1 and 2 + 2 + 2 cost the same), and an
    exhaustive search of the four free codes (fixed lengths 3–60, long bases
    3–60, a 4-code family for lengths 1 mod 3) put 9, 12, 15 and a long
    literal first, with its base mattering under 0.01 point. The owner then
    reserved 1, then 2, bits of the count symbol (cap 207 → 111 → 63, costing
    0.03–0.06 points on binaries and static libraries).
  - **Measured** against `main` (commit `eb83424`) on the same files in one
    batch, default build: text 43.96% → 43.42%, binaries 54.31% → 53.31%,
    static libraries 49.80% → 49.08%; brute force 43.95 → 43.41, 54.09 → 53.10,
    48.69 → 48.00. Compression speed unchanged within noise; decompression
    147 → 159 MB/s on text and 129 → 140 on binaries (100 and 200 MB of joined
    streams), also within noise. No state change. Code and constants at `-Os`:
    x86-64 3,378 → 3,498 B, 32-bit x86 3,522 → 3,627, Cortex-M0 2,924 → 2,971,
    Cortex-M3 2,978 → 3,043, RISC-V 3,662 → 3,675. Stack −16 B for
    `b64z_encode` and streaming encoding, none for decoding. Hash depths and
    table sizes compare as before (depth 8: 0.2 / 0.4 points worse, depth 4:
    1.2 / 1.7; depth 256 equals brute force).
  - **Worst case.** A full 63-byte literal costs 86 symbols (1.365 per byte,
    2.4% over base64). Mixed input can't do much worse per byte, but short
    literals between copies add a constant: the most any mix of literals and
    copies can take, by dynamic programming over n up to 20,000, is
    ⌊(86n + 130)/63⌋, tight for most n. With the cap at 111 instead, the worst
    case was a 19-byte literal and a 3-byte copy repeated (15 symbols per 11
    bytes, more than a full literal), so the bound has to come from the mix,
    not from incompressible input. `test.c` repeats the dynamic programming
    with the reference encoder's literal costs up to 2,000 bytes.
  - **Corruption.** With the trailer, 240,000 substitutions and 240,000
    truncations inside the tokens (100 B–10 KB pieces) were all rejected, as on
    `main`. Without it, the tokens would decode cleanly to wrong data more often
    than on `main`, since padding no longer catches anything: substitutions
    96–97% (`main` 88–89%), truncations 23–32% (`main` 17–27%), same harness.
  - **Measured and not adopted,** in the same session, all keeping the 256
    window (on an earlier copy of the text file, so its percentages differ):
    lazy matching (−0.08 text, −0.10 binaries, +0.06 static libraries, 25–35%
    slower); trimming 12-byte copies to 11 (no gain); four repeat-offset codes
    of 3–6 bytes taken from the runs (+0.16, −0.53, −0.43); and, in the old
    layout, using the redundant 2-byte run's code for a 2-symbol repeat-offset
    copy of 3–66 bytes (−0.05, −0.76, −0.50). The owner set repeat offsets
    aside for this layout.
- **The trailer format** (`main` until this branch merges, commit `eb83424`): the
  token format of the entry below plus a mandatory trailer: `=`, the
  stream's decoded length (5 bits per symbol, low first, bit 5 = more follow) and
  the CRC-24/OpenPGP (RFC 4880) of the decoded bytes and the length symbols in 4
  symbols, high first. Streams can be joined: another stream may follow a
  trailer, with its own length and CRC but the same window. The owner chose the
  checksum (option A, mandatory, with a new error code; later `B64Z_E_NOCHECK`,
  then the length field with `B64Z_E_LENGTH`) from checksum options measured on
  the format before it, where 80–90% of
  single-character substitutions and 8–24% of truncations decoded to wrong data
  without error. It was developed on `experiment/crc24` and fast-forwarded into
  `main`. Measured against the format before it (commit `c817da9`) on the same
  files in one batch, with the length field: no change in ratio at two decimals; encoder state +16 B at
  the default (744 → 760), +8 for brute force and `ENC_BUF=1024`; decoder
  288 → 296; on 32-bit, encoder 736 → 748 and decoder 276 → 288; code and
  constants 2,576 → 3,378 B at `-Os` on x86-64 (see Code size above); stack +16 B for `b64z_encode`, +48 B for
  `b64z_decode` (the length field added none). Decompression takes 35% longer
  on text (192 → 143 MB/s) and 25% on binaries (156 → 123 MB/s); in the same
  batch the CRC-only commit `15bc993` took 0.34 s and 0.76 s against 0.35 and
  0.81, so counting the length is within noise and the rest is the CRC, which
  an earlier batch measured at 27% and 17%. The default encoder is up to 11%
  slower, `ENC_BUF=1024` about 30% (0.29 → 0.37 s on binaries). Undetected corruption: 0
  of 240,000 substitutions and 240,000 truncations. The CRC runs a nibble at a
  time through a 16-entry table (64 B of constants). The owner kept it over a
  1 KB byte table, which measured nearly the earlier format's decode speed (binaries 0.65 s
  against 0.64 s on 100 MB, text 0.28 against 0.25) for about 930 B more code.
  Computing the decoder's CRC per batch in `dec_flush` instead of per byte was
  slower (1.06 s against 0.73 s): per byte, it overlaps with decoding.
- **Before the trailer,** up to commit `c817da9`: single literal bytes, literal runs of 2–21 bytes, and copies of
  3–75 bytes up to 256 back. First symbols 0–39 start copies (`sym[0]` bits 5–2 =
  length code L, bits 1–0 = the top 2 offset bits): L 0–8 is length 3–11 in 2
  symbols, and L 9 is a long copy whose `sym[2]` gives length 12–75. 40–43 are a
  single literal byte: `sym[0]` carries its top 2 bits and `sym[1]` the rest, so
  it takes 2 symbols with no padding. 44–63 start literal runs (count = `sym[0]` −
  42). A full 21-byte run takes 29 symbols, so the worst case is 1.381 characters
  per byte. The default match finder is 6-bit hash chains (`B64Z_HASH_BITS=6`),
  whose entries stay 1 byte by reading a distance of 0 mod 256 as 256. Decoder
  288 B, default encoder 744 B.
- **Before single-byte literals,** up to commit `3d48058`: literal runs of 1–24
  bytes (`sym[0]` = 39 + count), so a lone byte took 3 symbols, 4 bits of them
  padding. Lone bytes are 45% of literal runs in the README's binaries and 16% in
  its text. The owner proposed the 2-symbol byte; measured on the same files it is
  0.5 points smaller on text and 2.5 on binaries and static libraries, for no
  memory, about 64 bytes of code, and a worst case of 1.381 instead of 1.375
  characters per byte (the shorter maximum run costs under 0.1 point). Also giving
  4-byte runs 2 header bits, which waste 4 padding bits the same way, gained only
  about 0.2 more for runs capped at 18, and was not adopted.
- **Before long copies,** up to commit `4d875cc`: literal runs of 1–24 bytes as
  above, and copies that stopped at 12 bytes (L 9 was length 12, 2 symbols). The
  owner asked for better coding of long runs of repeated bytes, and chose this
  layout (option A) from several simulated ones. Measured on the same files, long
  copies are 3.8 points smaller on the README's text, 2.0 on its binaries and 1.2 on
  10 MB of static libraries, for 64 B more encoder state (lookahead 268 → 331) and
  no decoder change. Speed is unchanged within noise. The rejected layouts, all with
  brute-force parsing: a run token stealing literal count 24 (gains on runs only,
  worse worst case); a token continuing the previous copy (worse everywhere); giving
  long copies two or three length codes (worse); and chaining extra length symbols
  for unbounded runs (same on real data, only wins on runs of thousands of bytes,
  and the encoder would have to hold a copy open across calls).
- **The 128-back format,** in `main`'s history up to commit `d62f394`: literal
  runs of 1–32 bytes and copies of 3–18 bytes up to 128 back, with 8-bit hash
  chains by default. Measured on the same files, its successor (1–24 / 3–12, 256
  back) was 5.5 points smaller on the README's text and 1.9 on its binaries, for
  128 B more decoder and 56 B more default encoder state, and compressed about 25%
  slower.
- **No two of these formats are compatible.** Streams carry no version, so a
  decoder of one format misreads another's streams (see open decision 1). The
  trailer makes this safer in one direction: a stream from an earlier format has
  no `=`, so a trailer decoder ends it with `B64Z_E_NOCHECK` (after delivering
  whatever it decoded), instead of accepting it.
- **Branches:** `main`, and `format/literal-packing` (above). The owner had all
  three earlier experiment branches deleted:
  - `experiment/crc24`, where the trailer was developed. It was fast-forwarded
    into `main`, so nothing was lost.
  - `experiment/offset-256`, where the 256-back format was developed. It was merged
    into `main` by fast-forward, so nothing was lost.
  - `experiment/literal-codes`, never merged; its last commit was `3304170`. It held a
    512-back format (literal runs of 1–16 bytes, copies of 3–8 bytes), measured
    about 1.4 points better than the 1–24 / 3–12 format on the README's text and
    1.3–1.7 on its binaries (not compared with anything since), for twice the
    decoder memory (544 B) and over 3 times the encoder memory (2,152 B). It also
    held the format simulators (`experiments/formatsim.c`, `experiments/copysim.c`)
    and the write-up of every layout tried (`experiments/literal-codes.md`). GitHub
    may still serve the commit by its hash for a while; nothing else keeps a copy.

## Open decisions: the owner's call, don't decide them yourself

1. **A version marker.** Streams have no header, magic number or version, so
   streams from any earlier format can't be told apart from current ones. **The
   owner has said format compatibility is no concern,** so format changes don't
   need to preserve or detect old streams. A one-symbol stream header was proposed
   to fix this. Nothing is implemented; raise it only if the owner asks.
2. **A wider window.** The deleted 512-back layout measured about 1.4 points better
   than the 1–24 / 3–12 format on text, at twice the decoder memory and over 3
   times the encoder memory. Both formats are now outdated, so the gain over the
   current format is unknown. It would need reimplementing on the current code.
3. **Far copies.** A 3-symbol copy token reaching 4 KB back was simulated against
   an earlier format: about half the size on text and 14 points less on binaries,
   but about 4.2 KB of decoder state and 13 KB of encoder state (estimates, never
   implemented). The
   owner chose to set it aside ("no long copies for now", meaning long-distance;
   long-length copies within 256 back are now in the format).
4. **Portability check in CI.** There is no CI. The 32-bit and big-endian checks
   are run by hand.

## Review history

The code has had seven adversarial reviews, written in the style of Linus Torvalds
at the owner's request. The first two were on the 1–32 / 3–18 format's code, the
third on the 1–24 / 3–12 format's, the fourth on the format before the trailer,
and the fifth to seventh on the trailer, while it was on `experiment/crc24`. All
their bugs and nits are fixed, and the fixes carried over to the current format:

- **First review:** the 32-bit counter wrap; layout-changing settings silently
  corrupting memory; a test that couldn't fail; one callback per token; field
  widths; a size macro that evaluated its argument several times; too-clever
  control flow; output dropped on error; CLI error reporting.
- **Second review:** the Makefile dropping its own flags; the README decoding twice;
  no trailing newline from the CLI; undocumented callback re-entry; the size helper
  wrapping.
- **Third review:** comments with stale constants; the format comment's layout;
  no tests of the extreme `HASH_BITS`/`ENC_BUF` settings (now `config-check`); the
  size-bound test stopping short of the window.
- **Fourth review:** found no code bugs. Fixed: a README claim (the 4.5 GiB run)
  last verified three formats earlier; AGENTS.md calling old formats "current";
  format constants that nothing checked (now compile-time checks in `b64z.c`);
  comment layout in the decoder; speed claims from a skewed batch; untested
  single-byte header 42; a long copy's bad offset reported one symbol late.
- **Fifth review** (`experiment/crc24` only): a second `finish`, or a `write`
  after it, returned `B64Z_OK` but produced a stream every decoder rejected, and
  concatenated files stopped decoding. The owner chose to support both, as joined
  streams. Also fixed: the header claiming that on `B64Z_E_CHECK` some byte must
  be wrong (not if the trailer itself is damaged); no note that a CRC doesn't
  stop tampering; a decompression cost measured on binaries only (documented as
  16%; it takes 17% longer on binaries and 27% on text); an enum constant and a shift that assumed a 32-bit `int`; a test helper
  that faked a trailer and relied on `size_t` wrapping.
- **Sixth review** (`experiment/crc24`, after the length field): the one-shot
  calls' `size_t` output count wrapped on 32-bit targets, so a valid stream that
  decodes to over 4 GiB returned `B64Z_OK` with a wrong length; this was
  reproduced, and it predated the trailer. Also fixed: a decoder comment still saying
  no byte count was kept; this file claiming a stream past 2⁶⁴ bytes would fail.
  At the owner's request, `B64Z_LENGTH_SYMS` was dropped: the size bound now
  allows for the longest trailer, so it overestimates by up to 12 characters.
  Net effect: code 4,114 → 4,185 B at `-Os`, no change in state or stack.
  Then, at the owner's request: `make check` builds with `-Werror` (`WERROR=`
  turns it off), and `abi-check` compiles the CLI with it as its own step,
  then links it against a matching library first. Before that, a compile
  error would have passed for a refusal to link. The decoder's trailer states
  got values of their own (65, 66) instead of sharing 64 with `MARK`.
- **Seventh review** (`experiment/crc24`): found no code bugs. A fuzz of 30,000
  corrupted streams (a third of them joined) gave the same error, length and
  bytes one-shot and in random chunks, and accepted wrong data only when cut
  exactly between joined streams, the documented limitation. Fixed: the
  `B64Z_E_TRUNC` message said the input ended when a `=` inside a token cut it
  short, and no document said a `=` could do that; documents that still named
  only the checksum where a wrong length applies too; `B64Z_E_SPACE`'s
  `SIZE_MAX` meaning missing from the errors table and the enum; a mangled
  header comment; the wrap test compiled into the whole suite behind an early
  `return` (now `test_wrap.c`).

Its one remaining design question is open decision 1 above.
