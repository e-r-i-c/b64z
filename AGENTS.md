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

- **No heap.** `b64z.o` must reference no allocator; with GCC, `nm -u` should
  show only `memcpy`, `memmove` and `__stack_chk_fail` at the default settings.
  clang (18.1, `-O2` and `-Os`) also references `memset`, for zeroing the
  structs in the init functions, and so does GCC with `HASH_BITS=16` or
  `ENC_BUF=65535`, where the tables are large; both did at `main`'s
  `eb83424` too. All state lives in
  caller-owned structs.
- **One implementation of the format.** `b64z_encode` and `b64z_decode` are thin
  wrappers around the streaming coders. Don't add a second code path.
- **Chunking never changes output.** The encoder only decides a match at a position
  once it has a full `B64Z_MAX_COPY` bytes of lookahead (or at `finish`). Hash
  positions are indexed lazily, just before each search, for the same reason.
  The tests compare chunked streaming against one-shot output byte for byte, and
  joined streams (random `finish` points) against the reference encoder and
  against the one-shot encoding of each part. Where `finish` is called does
  change the output, by design: each stream encodes as it would alone.
- **The encoder searches every position,** even where a repeat copy will win,
  because the search is what indexes the hash chains, and the buffer slide in
  `b64z_encoder_write` relies on the unindexed positions being recent. Skipping
  the search when a repeat copy was as long as it could be (a 74-byte one, or
  the rest of the input) let `ins` fall more than a window behind during long
  runs and wrap on the slide: output stayed valid, but positions went missing
  from the chains, so the whole-chain search no longer matched brute force,
  and it saved little time. A test in `test.c` (375 bytes of period 5, then
  "cde") catches it.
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
  which 116 MB of repeat copies decode to; `wrap-check` reproduces it.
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
  Whatever follows a trailer is another, independent stream, at the owner's
  request ("copies shouldn't ever happen across joined streams"): `finish`
  resets the encoder's positions, previous offset, CRC and hash tables (not
  its lookahead buffer, which nothing reads before refilling: re-running
  `init` there cleared up to 64 KB per `finish` and, at `-O0`, put a copy of
  the struct on the stack), and the decoder resets
  its CRC, byte count, history count and previous offset after a trailer, so a
  copy or repeat copy reaching into an earlier stream is `B64Z_E_OFFSET`. Each
  stream encodes exactly as `b64z_encode` encodes its bytes alone. Until the
  repeat copy, the window ran on across trailers, so writing after `finish`
  produced copies into the previous stream.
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
  whole chain (up to 256 candidates) would equal brute force, but compress
  zero-heavy data much more slowly, with brute-force speed as the worst case.
  Don't make it configurable or raise it without asking. The reasoning and the
  current measurements are in the comment above `HASH_DEPTH` in `b64z.c`.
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
  literals and then the repeat copy were measured as a difference from
  `eb83424` by both methods, which agreed (−16, 0, −16, then −16, +16, −16),
  and the README's figures adjusted by it. The probe
  must fill and scan from inside the thread, with a plain loop: thread start
  and exit, and lazy symbol binding (6 KB), reach deeper than any b64z call.
- **Large streams:** the 4.5 GiB test pipes 4,831,838,208 bytes of generated data
  through the 32-bit CLI (`-c | -d`) and compares input and output checksums. The
  data alternates 1–8 random bytes (values 0–15) with copies of 3–75 bytes from
  1–256 back, so copies and long copies occur everywhere, including across the
  4 GiB mark. Last run on copies of 2–74 (`format/literal-packing`):
  identical, 81 s, ending in the length field `gggggwE` (also 81 s with the
  repeat copy of 3–66, 77 s with the long literal, 87 s on the trailer format at commit `47a22d8`, 70 s at commit
  `94c0c26`, before the trailer). The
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

- **`main`, from `format/literal-packing` (fast-forwarded):** packed literals and
  a repeat copy, with the trailer and copies of the entry below, and joined
  streams made independent. `sym[0]` 0–15 is a 2-byte literal (`00xxxx xxxxyy
  yyyyyy`, 3 symbols), 16–19 a 1-byte literal (`0100xx xxxxxx`), 20–22
  literals of 9, 12 and 15 bytes, and 23 a repeat copy (`010111 llllll`) of
  11–74 bytes from the offset of the stream's last ordinary copy, or 1 before
  any. Ordinary copies are 24–27 long (`0110oo oooooo llllll`, 11–74), 28–31
  length 10, 32–63 lengths 2–9 (`1llloo oooooo`). Every token is whole
  symbols, so there is no padding. The encoder writes each literal stretch (at
  most 15 bytes at a time) as its largest multiple of 3 if that is at least 9,
  then 2-byte tokens, then at most one 1-byte token. It takes a repeat copy
  when that is at least 11 bytes and covers at least as many bytes per symbol
  as the longest ordinary copy (repeat × 3 ≥ ordinary × 2); otherwise, when
  the match at the previous offset is as long as the longest, it copies from
  there, keeping the offset. It never writes a 2-byte copy after 5, 7 or 10
  pending literal bytes (see the worst case below). Both coders keep the
  previous offset as `uint8_t last` (offset − 1, so zeroed state means 1).
  - **Literal codes.** The owner noticed the old 2-byte run cost the same as
    two single bytes (4 symbols), and proposed this layout with 3-, 6- and
    9-byte codes and a long literal from 12. Simulated with the library's
    parse: 3 and 6 are redundant (2 + 1 and 2 + 2 + 2 cost the same), and an
    exhaustive search of the four free codes (fixed lengths 3–60, long bases
    3–60, a 4-code family for lengths 1 mod 3) put 9, 12, 15 and a long
    literal first. The owner reserved 2 bits of the long literal's count
    (18–63; commits `cd88d49` and `581071e`), then asked what dropping code 23
    would cost (+0.03 text, +0.09 binaries, +0.15 static libraries) and had it
    replaced with the repeat copy.
  - **Copies of 2–74.** The owner pointed out that the repeat copy of 3–66
    gained nothing over the 2-symbol ordinary copies of 3–11, so it should
    cover 12–75, and asked for copy lengths to shift down to 2–74 to save
    bits. Every copy length went down by one, so the repeat copy covers
    11–74 and 2-byte copies exist; the hash covers 2 bytes instead of 3.
    Measured on the same files in one batch against the repeat copy of
    3–66 (commit `9cf358d`), default build: text 43.40% → 40.86%, binaries
    52.64% → 51.24%, static libraries 48.74% → 47.97%; brute force 43.39 →
    40.84, 52.48 → 50.94, 47.85 → 46.92. Brute force compresses faster (1.11
    → 0.89 s on text, 2.20 → 1.94 s on binaries, 1.09 → 1.01 s on static
    libraries); the hash builds are unchanged within noise (default 0.21 →
    0.20 s and 0.48 → 0.48 s). Decompression unchanged (149 and 133 MB/s).
    No state changes in any build (`ENC_BUF` 331 → 330 falls in padding).
    Code and constants at `-Os` (after the eighth review's fixes): x86-64
    3,662 → 3,645 B, 32-bit x86 3,772 → 3,767, Cortex-M0 3,028 → 3,104,
    Cortex-M3 3,116 → 3,172, RISC-V 3,796 → 3,822. Stack unchanged by both methods. Hash tables: 4 bits 41.69 /
    51.83 / 48.31, 8 bits 40.85 / 51.19 / 47.94, 12 bits 40.85 / 51.17 /
    47.93. Depth 8 is 0.2 points worse on text and 0.4 on binaries, depth 4
    1.6 on both; depth 256 still equals brute force byte for byte, and
    compresses static libraries 1.9x as slowly as depth 16.
    - The 2-byte hash is where the gain comes from: the same code with
      the 3-byte hash measured 43.40 / 52.53 / 48.82 (default build), about
      where the 3–66 format was, so hash builds need to find 2-byte
      matches. It costs about 10% of compression speed (0.19 → 0.21 s on
      text, 0.45 → 0.50 s on binaries). Don't go back to 3 bytes.
    - At 16 bits the hash reaches 53,188 of the 65,536 slots. Knuth's
      hash at word size 16 (`(v * 40503 & 0xFFFF) >> (16 - bits)`), which
      reaches all of them, measured the same at 16 bits and 0.02 points
      worse on static libraries at 6, so the hash stayed.
    - The tie-break (an ordinary copy at the previous offset when it is as
      long as the longest) matters: without it, a repeat copy limited to
      11–74 measured 0.06–0.18 points worse than one of 3–66.
    - The skip rule keeps the worst case: a 2-byte copy after 5, 7 or 10
      literal bytes costs 10 symbols for 7 bytes, 13 for 9 or 17 for 12,
      over the 1.4 per byte of a full literal, and repeating such pairs
      would raise the bound to ⌊(13n + 8)/9⌋. With the rule, dynamic
      programming up to n = 20,000 keeps ⌊(21n + 18)/15⌋ (tight at 19,999).
      It costs no ratio: without it, output is 0.03–0.05 points larger.
  - **Joined streams,** at the same time: "copies shouldn't ever happen across
    joined streams." Both coders reset history and the previous offset at each
    trailer (see the invariant above); before, the window ran on.
  - **Measured** on the same files in one batch, default build, `main` (commit
    `eb83424`) → long literal (`581071e`) → repeat copy: text 43.96% → 43.42%
    → 43.40%, binaries 54.31% → 53.31% → 52.64%, static libraries 49.80% →
    49.08% → 48.74%; brute force 43.95 → 43.41 → 43.39, 54.09 → 53.10 →
    52.48, 48.69 → 48.00 → 47.85. Compression 0.19 → 0.21 s on text and 0.46
    → 0.50 s on binaries (default), 5–10% slower in every hash build, within
    the noise of a single row but consistent; brute force unchanged.
    Decompression unchanged (152 → 149 MB/s on text, 134 → 132 on binaries,
    100 and 200 MB of joined streams). Decoder state 296 → 304 B (32-bit 288
    → 292), encoder unchanged (the byte fits in padding). Code and constants
    at `-Os` (`main` → `581071e` → now): x86-64 3,378 → 3,498 → 3,662 B, 32-bit
    x86 3,522 → 3,627 → 3,772, Cortex-M0 2,924 → 2,971 → 3,028, Cortex-M3
    2,978 → 3,043 → 3,116, RISC-V 3,662 → 3,675 → 3,796, 28 B of it for
    resetting the encoder field by field in `finish`. Stack against
    `eb83424`: −16 B for `b64z_encode` and streaming encoding, +16 B for
    `b64z_decode` (its struct), by both methods. Hash depths compare as before
    (depth 8: 0.2 points worse on text and binaries, depth 4: 1.2; depth 256
    equals brute force byte for byte); 12- and 16-bit tables gain 0.03 on
    binaries over 8.
  - **Worst case.** A full 15-byte literal costs 21 symbols (1.4 per byte, 5%
    over base64). Short literals between copies add a constant: the most any
    mix of literals and copies the encoder can write takes is ⌊(21n + 18)/15⌋
    symbols plus the trailer, reached at every length but 0 and 2. Repeat
    copies cost no more than ordinary ones of the same length, so they don't
    change it. This needs the encoder's skip rule (above). It holds for every
    n: every literal stretch of 0–14 bytes followed by a copy the encoder can
    write costs at most 21 symbols per 15 bytes, and a final stretch at most
    18/15 of a symbol more (7 bytes for 11 symbols). `test.c` checks the bound
    by dynamic programming up to 2,000 bytes, with the reference encoder's
    literal costs, and requires it to be reached wherever it can be.
  - **Corruption.** With the trailer, 240,000 substitutions and 240,000
    truncations inside the tokens (100 B–10 KB pieces) were all rejected, as
    on `main`. Without it, the tokens would decode cleanly to wrong data more
    often than on `main`, since padding no longer catches anything:
    substitutions 97% (`main` 88–89%), truncations 38–40% (`main` 17–27%), same
    harness. Copies of 2–74 raised truncations from 25–34%.
  - **Found while implementing:** skipping the match search when a repeat copy
    was as long as it could be broke the hash chains (see the invariant on
    searching every position). The decoder's copy loop is shared by both kinds
    of copy: a separate copy function cost 48 B more stack in `b64z_decode`.
  - **Measured and not adopted,** in the same session, all keeping the 256
    window (on an earlier copy of the text file, so its percentages differ):
    lazy matching (−0.08 text, −0.10 binaries, +0.06 static libraries, 25–35%
    slower); trimming 12-byte copies to 11 (no gain); four repeat-offset codes
    of 3–6 bytes taken from the runs (+0.16, −0.53, −0.43).
- **The trailer format** (`main` until the entry above, commit `eb83424`): the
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
  slower, `ENC_BUF=1024` about 30% (0.29 → 0.37 s on binaries). Re-measured on
  copies of 2–74 by replacing `crc24` with a function returning its input, in
  one interleaved batch: decoding 34% longer on text and 30% on binaries,
  the default encoder 12% and 6%, `ENC_BUF=1024` 34% and 30%; the README
  gives these. Undetected corruption: 0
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
- **Branches:** `main` is the only branch. The owner had `format/literal-packing`
  deleted after it was fast-forwarded into `main`, so nothing was lost, and
  likewise the three earlier experiment branches:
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

The code has had ten reviews, nine of them adversarial ones written in the style
of Linus Torvalds at the owner's request. The first two were on the 1–32 / 3–18
format's code, the third on the 1–24 / 3–12 format's, the fourth on the format
before the trailer, the fifth to seventh on the trailer, while it was on
`experiment/crc24`, the eighth on copies of 2–74 on `format/literal-packing`, the
ninth on the tests, and the tenth on everything, for correctness, clarity and
simplicity. All their bugs and nits are fixed, and the fixes carried over to the
current format:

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
- **Eighth review** (`format/literal-packing`, copies of 2–74, commit
  `d768cb8`): found no code bugs; output is unchanged by the fixes, byte for
  byte. Fixed: the header said the size bound held for every mix of literals
  and copies, when it holds only because the encoder skips 2-byte copies after
  5, 7 or 10 pending literal bytes; those counts were bare numbers in an `if`
  (now the mask `NO_PAIR_COPY`, range-checked at compile time, with each bit
  shown to matter by mutation), and the comment justified the rule by ratio
  when it exists for the bound; the commit never said the 2-byte hash is what
  the gain needs (measured and recorded above); the hash comment claimed
  collisions cost only speed, when with a fixed depth they can cost ratio
  (the review's suggested 16-bit hash was measured and not adopted); a
  skip-rule test comment that didn't match its loop and an unused array tail;
  `wrap-check` building 174 MB of long copies where 116 MB of repeat copies
  do, and now cover the repeat path past 4 GiB; the repeat-copy meaning of
  `off == 0` undocumented. Code at `-Os` 4–12 B smaller on every target.
- **Ninth review** (`format/literal-packing`, the tests): judged by mutation
  analysis. 343 one-token changes to `b64z.c` (comparisons flipped, constants
  off by one, statements deleted), each run against the default and
  brute-force builds: 294 were caught, 44 survived. Of the survivors, 11 were
  real gaps, now each caught by a new test and checked against its mutant:
  - the hash finder was only tested for valid output, never good output:
    unlinked chains, a chain walk that never advances, or `base` not moved on
    a slide all passed. Now hash builds from 4 bits up must come within 0.5%
    of the reference encoder's total size over every round trip (measured
    0.18% at 4 bits, 0.04% from 6; those mutants 1.7–3.2%), and must match it
    on copies from exactly 256 back, which two other mutants broke;
  - the repeat copy's cost rule (`rep * 3 >= len * 2`) had no boundary test:
    three changes to it survived even brute force. Now 12 against 18 bytes
    must be a repeat copy and 11 against 17 an ordinary one;
  - nothing checked that `b64z_encoder_write` delivers its output before
    returning, that `finish` resets the encoder's previous offset (the
    joined-stream test's data never set one), or that no callback gets 0
    bytes.

  Also: the garbage-decoding loop checked nothing without sanitizers; it now
  compares one-shot decoding with streaming a character at a time (error,
  length and bytes). `cli-check` never sent a CR; it now decodes CRLF-wrapped
  output. The zero-run sample's expected length, a number pinning the
  reference encoder that was updated by hand at every format change, is
  gone, with its history comment. Runtime unchanged (6 s default, 22 s brute
  force, under sanitizers). The other 33 survivors are left: 19 change
  nothing observable; 9 only change how far or how well the hash finder
  searches (depth 15, 17 or unbounded, the hash multiplier, its staleness
  checks): depth 15 or 17 moves the total by 0.002%, and catching these would
  mean pinning the hash function's exact output; 5
  leave stale hash tables after `finish`, which the distance check makes
  almost unreachable. Some of the equivalent ones are code with no
  observable effect (the decoder clearing `acc` and `bits` at each token,
  `b64z_decoder_finish` flushing after `write` already has), left for the
  owner to decide.
- **Tenth review** (`main`, everything, for correctness, clarity and
  simplicity): found no code bugs. Before it, the size bound was re-verified
  for every length (see Worst case above) and its test made to require
  tightness; `B64Z_MAX_ENCODED_LEN` now converts its argument to `size_t`, as
  an `int` above about 1.5 billion overflowed. Fixed in the review: documents
  that disagreed about measured numbers. The checksum's cost was given as up
  to 5% (README) and up to 11% (here) for the default encoder, and the hash
  depth's cost here as 0.2 points and 1.5x where `b64z.c` had 0.3 and 1.9x;
  this file's worst-case note called the bound tight at 80% of lengths and
  mentioned a long literal the format no longer has. The checksum's cost was
  re-measured, and this file now points to `b64z.c` for the hash depth.
  Also: `b64z_decoder_finish` tested `!d->err` three times (now returns
  early; 2 B more code on x86, none on Arm or RISC-V); the README's `realloc`
  example lost the buffer on failure; the note on the previous offset's
  history sat in the function comment, away from the condition it explains;
  the encoder's reset comment called `count` 0 even after an error; and
  misaligned enum comments and reflowed lines.
