# AGENTS.md: handoff notes

Notes for the next agent working on b64z. `README.md` is the user-facing reference;
this file covers how to work on the code, what not to break, and what is still
undecided.

## What this is

b64z is a small LZ77 compressor in C99 whose output uses only base64 characters,
one 6-bit symbol per character. The owner's priorities, in order: **memory use**,
then **clean, simple code**, then speed and compression ratio. Measure any change's
memory cost and report it alongside its gains.

## Layout

| File | Contents |
|---|---|
| `b64z.h` | Public API, the format description, compile-time options, the structs |
| `b64z.c` | The whole library: streaming encoder and decoder, plus one-shot wrappers |
| `b64z_cli.c` | `b64z -c` / `b64z -d` CLI; streams through a fixed 4 KB buffer |
| `test.c` | The test suite, including an independent reference encoder |
| `Makefile` | Build, `check`, `check-32`, link-mismatch and CLI checks |
| `README.md` | Format, API, options, measured memory and performance, portability |

## Build and verify

```bash
make            # CLI only
make check      # tests with the default hash finder and with brute force, under
                # ASan+UBSan, plus the link-mismatch and CLI checks
make check-32   # all of make check again as a 32-bit (-m32) build
make check SAN= # without sanitizers, for toolchains that lack their runtime
```

Before pushing:

- `make check` must pass.
- Run `make check-32` if you touch types, structs or anything that counts bytes.
- The library must build warning-free with `-std=c99 -Wall -Wextra -Wpedantic
  -Wconversion`, which includes sign conversions. Check C11 and C17 too if you touch
  the header.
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
  The tests compare chunked streaming against one-shot output byte for byte.
- **The reference encoder in `test.c` is the spec.** Brute-force output must match
  it byte for byte. If the format changes, change the reference encoder
  independently of the library, don't copy library code into it.
- **The decoder keeps no running byte count.** It keeps only ring indices and a
  history count that stops at the window size. An earlier `size_t` counter wrapped
  after 4 GiB on 32-bit targets and rejected valid streams; this was reproduced.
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
- **Callback batching:** the encoder delivers up to `B64Z_ENC_OUT` (64) characters
  per call, the decoder up to `B64Z_WINDOW` bytes, flushing when full and at the end
  of every `write`/`finish`. Callbacks must not call back into the coder that
  invoked them; this is documented in the header.
- **CLI behaviour:** encoded output ends with a newline; decoding skips CR and LF;
  read errors, write errors and format errors are reported separately.
  `make check` tests all of this.

## Conventions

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
  `/usr/include`, which changes `text10m`. After this session's installs, `main`'s
  format measures 54.35% on it instead of the README's 50.43%. Only compare figures
  measured on the same copy of the files: regenerate them and re-measure every row
  you compare.
- **Size** is reported as a percentage of plain base64 of the same input, excluding
  the CLI's trailing newline.
- **Time** is the best of three runs with `/usr/bin/time` (from the `time` package).
  Treat differences under about 5% as noise.
- **Heap:** `valgrind` for the allocation count. Without the CLI's glibc stdio, the
  library makes no allocations.
- **Stack:** GCC's `-fcallgraph-info=su` for the static worst case, confirmed by
  running each call on a thread stack pre-filled with a pattern.
- **Large streams:** the 4.5 GiB test pipes generated data, made of short random
  runs plus copies so that copies cross the 4 GiB mark, through the 32-bit CLI,
  and compares input and output checksums.

## Environment quirks seen in this container

- Packages installed during a session are gone in the next one unless they're added
  to the environment's setup script.
- **On Ubuntu, `gcc-multilib` conflicts with the cross-compilers**
  (`gcc-powerpc-linux-gnu`, `gcc-s390x-linux-gnu`). Install one set at a time.
  Removing `gcc-multilib` drops a header link that 32-bit builds need, so reinstall
  it before `make check-32`. That target's toolchain check catches a half-installed
  setup.
- AddressSanitizer does not run under QEMU user-mode emulation; use UBSan there.
  UBSan on 32-bit PowerPC needs `-latomic`.
- clang here has no sanitizer runtime: use `CC=clang make check SAN=`.
- `cli-check` writes to `/dev/full`, so it expects Linux.
- This environment's stop hook asks for uncommitted changes to be committed and
  pushed at the end of a turn.

## Branches

- **`main`:** the released format. Literal runs of 1–32 bytes, copies of 3–18 bytes
  up to 128 back, default hash-chain finder (`B64Z_HASH_BITS=8`, depth 16).
- **`experiment/literal-codes`:** an alternative format, fully implemented, tested
  and documented, but **not merged**. Literal runs of 1–16 bytes and copies of 3–8
  bytes up to 512 back, with first symbols 0–47 starting copies and 48–63 starting
  literals. Its streams are incompatible with `main`'s. Measured on the same files
  as `main`, it compresses about 7 points better on the README's text and 3.6 on its
  binaries, and up to 16 points better on less repetitive text. The cost is about
  3.5 times the memory: decoder 544 B instead of 160, default encoder 2,152 B
  instead of 624. Its `experiments/` directory holds
  the format simulators (`formatsim.c`, `copysim.c`) and `literal-codes.md`, which
  records every layout tried and why this one won.
- **`experiment/offset-256`:** a modest format change, fully implemented, tested
  and documented, but **not merged**. Copies of 3–12 bytes up to 256 back, with
  first symbols 0–39 (`sym[0]` bits 5–2 = length − 3, bits 1–0 = the top 2 offset
  bits), and literal runs of 1–24 bytes, with first symbols 40–63 (count =
  `sym[0]` − 39). A full 24-byte run packs into exactly 32 symbols, so the worst
  case stays 1.375 characters per byte. Hash chains keep 1-byte entries by
  reading a distance of 0 mod 256 as 256. Its streams are incompatible with
  `main`'s. Its default match finder is `B64Z_HASH_BITS=6` (`main`'s is 8), which
  on this format compresses within 0.1 points of 8 for 192 B less state. Measured
  against `main`'s defaults on the same files: 5.5 points better on the README's
  text and 1.9 on its binaries, for a decoder of 288 B instead of 160 and a
  default encoder of 680 B instead of 624, compressing about 25% slower. The
  branch's history also has the intermediate 1–32 / 3–10 coding (4.2 and 1.5
  points better).

## Open decisions: the owner's call, don't decide them yourself

1. **Whether to change the format, and to which window.** Evaluated in
   `experiments/literal-codes.md` on the branch:
   - `experiment/offset-256` (implemented): 5.5 points better on the README's
     text, for 288 B of decoder state instead of 160.
   - `experiment/literal-codes`, reaching 512 back (implemented): about 7 points
     better, for 544 B.

   Memory is the top priority, so this is a trade-off for the owner.
2. **A version marker.** Streams have no header, magic number or version. Any format
   change makes old and new streams indistinguishable. A one-symbol stream header
   was proposed, which could also carry a "short copies only" profile flag so that
   small decoders can reject streams they can't handle. Nothing is implemented.
3. **Long copies.** A 3-symbol long-copy token reaching 4 KB back was simulated:
   about half the size on text and 14 points less on binaries, but about 4.2 KB of
   decoder state and 13 KB of encoder state (estimates, never implemented). The
   owner chose to set it aside ("no long copies for now").
4. **Portability check in CI.** There is no CI. The 32-bit and big-endian checks
   are run by hand.

## Review history

The code has had two adversarial reviews, written in the style of Linus Torvalds at
the owner's request. All their bugs and nits are fixed on `main`:

- **First review:** the 32-bit counter wrap; layout-changing settings silently
  corrupting memory; a test that couldn't fail; one callback per token; field
  widths; a size macro that evaluated its argument several times; too-clever
  control flow; output dropped on error; CLI error reporting.
- **Second review:** the Makefile dropping its own flags; the README decoding twice;
  no trailing newline from the CLI; undocumented callback re-entry; the size helper
  wrapping.

Its one remaining design question is open decision 2 above.
