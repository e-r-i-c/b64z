# SPDX-License-Identifier: MIT

# Flags the code needs. User CPPFLAGS, CFLAGS and LDFLAGS are added to these,
# never substituted for them, so a CFLAGS from the environment cannot drop
# the language standard or the warnings.
B64Z_CFLAGS = -std=c99 -Wall -Wextra -Wpedantic -Wconversion
CFLAGS     ?= -O2
ALL_CFLAGS  = $(B64Z_CFLAGS) $(CPPFLAGS) $(CFLAGS)

# Sanitizers for make check. Set SAN= for a toolchain without their runtime.
SAN        ?= -fsanitize=address,undefined
# make check treats warnings as errors; plain make doesn't, so a newer
# compiler's warnings never break a user's build. Set WERROR= to allow them.
WERROR     ?= -Werror
TEST_CFLAGS = $(ALL_CFLAGS) $(WERROR) $(SAN) -g

all: b64z
b64z: b64z_cli.c b64z.c b64z.h
	$(CC) $(ALL_CFLAGS) $(LDFLAGS) -o $@ b64z_cli.c b64z.c
test: test.c b64z.c b64z.h
	$(CC) $(TEST_CFLAGS) $(LDFLAGS) -o $@ test.c b64z.c
test-brute: test.c b64z.c b64z.h
	$(CC) $(TEST_CFLAGS) -DB64Z_HASH_BITS=0 $(LDFLAGS) -o $@ test.c b64z.c
check: test test-brute config-check abi-check cli-check wrap-check
	./test && ./test-brute

# The tests in configurations the two builds above don't cover, as
# HASH_BITS,ENC_BUF pairs: the smallest and largest hash tables, and the
# largest encoder buffer with both finders. (The default ENC_BUF is already
# the smallest allowed.)
CONFIGS = 1,330 16,330 6,65535 0,65535

config-check:
	@for c in $(CONFIGS); do \
		b=$${c%,*}; e=$${c#*,}; \
		$(CC) $(TEST_CFLAGS) -DB64Z_HASH_BITS=$$b -DB64Z_ENC_BUF=$$e $(LDFLAGS) \
			-o test-cfg test.c b64z.c || exit 1; \
		out=$$(./test-cfg) || { echo "$$out"; \
			echo "config-check: FAIL with HASH_BITS=$$b ENC_BUF=$$e"; exit 1; }; \
	done; \
	echo "config-check: $(words $(CONFIGS)) more configurations passed"

# A caller built with different B64Z_HASH_BITS than the library must not link.
# Both settings are explicit so user CPPFLAGS cannot make them match. The
# files compile first, as steps of their own, and the caller must link with
# a matching library, so only the mismatch can make the last link fail. This
# is also where the CLI compiles with $(WERROR).
abi-check:
	@$(CC) $(B64Z_CFLAGS) $(WERROR) $(CFLAGS) -DB64Z_HASH_BITS=0 -c -o abi-lib.o b64z.c
	@$(CC) $(B64Z_CFLAGS) $(WERROR) $(CFLAGS) -DB64Z_HASH_BITS=8 -c -o abi-lib8.o b64z.c
	@$(CC) $(B64Z_CFLAGS) $(WERROR) $(CFLAGS) -DB64Z_HASH_BITS=8 -c -o abi-cli.o b64z_cli.c
	@$(CC) $(CFLAGS) $(LDFLAGS) -o abi-ok abi-cli.o abi-lib8.o || \
		{ echo "abi-check: FAIL, matching build didn't link"; rm -f abi-*.o abi-ok; exit 1; }
	@if $(CC) $(CFLAGS) $(LDFLAGS) -o abi-bad abi-cli.o abi-lib.o 2>/dev/null; then \
		echo "abi-check: FAIL, mismatched build linked"; rm -f abi-*.o abi-bad; exit 1; \
	fi; rm -f abi-*.o abi-ok; echo "abi-check: matching build linked, mismatched one refused"

# The CLI must print its version, end its output with a newline, round-trip
# through a pipe, decode concatenated outputs as one and input wrapped into
# CRLF lines, and tell read errors, write errors, bad input, a copy with no
# history, a cut-off token, a missing trailer, a wrong length and a bad or
# cut-off trailer apart.
cli-check: b64z
	@./b64z -V | grep -qx 'b64z [0-9]*\.[0-9]*\.[0-9]*' && \
	 printf 'hello' | ./b64z -c | wc -l | grep -q '^ *1$$' && \
	 printf 'hello' | ./b64z -c | ./b64z -d | grep -qx 'hello' && \
	 { printf 'hello' | ./b64z -c; printf 'world' | ./b64z -c; } | ./b64z -d | grep -qx 'helloworld' && \
	 printf 'hello' | ./b64z -c | fold -w 3 | sed 's/$$/\r/' | ./b64z -d | grep -qx 'hello' && \
	 printf 'XA' | ./b64z -d 2>&1 >/dev/null | grep -q 'before the start' && \
	 printf 'AA' | ./b64z -d 2>&1 >/dev/null | grep -q 'cut short' && \
	 printf 'RB' | ./b64z -d 2>&1 >/dev/null | grep -q 'without a checksum' && \
	 printf 'RB=BW385' | ./b64z -d 2>&1 >/dev/null | grep -q 'checksum mismatch' && \
	 printf 'RB=BW3' | ./b64z -d 2>&1 >/dev/null | grep -q 'checksum mismatch' && \
	 printf 'RB=CW384' | ./b64z -d 2>&1 >/dev/null | grep -q 'length' && \
	 ./b64z -c < / 2>&1 >/dev/null | grep -q 'read error' && \
	 ./b64z -c < b64z.c 2>&1 >/dev/full | grep -q 'write error' && \
	 echo "cli-check: version, newline, round trip, joined streams, CRLF and error reporting ok" || \
	 { echo "cli-check: FAIL"; exit 1; }

# The one-shot calls on a 4 GiB stream, whose length a 32-bit size_t can't
# hold. Skips itself where size_t is wider, so it runs under check-32.
# No sanitizers: it decodes 8 GiB, which takes about a minute.
wrap-check: test_wrap.c b64z.c b64z.h
	@$(CC) $(ALL_CFLAGS) $(WERROR) $(LDFLAGS) -o test-wrap test_wrap.c b64z.c
	@./test-wrap

# Run all of make check as a 32-bit (-m32) build. Needs a 32-bit toolchain,
# such as gcc-multilib; add SAN= if it lacks 32-bit sanitizer runtimes.
# Cleans before and after, even on failure, so 32-bit binaries are never
# picked up later by a normal make check.
check-32:
	@printf '#include <errno.h>\n#include <stdio.h>\n#include <stdint.h>\n#include <string.h>\nint main(void) { return 0; }\n' | \
	 $(CC) -m32 -x c -o /dev/null - 2>/dev/null || \
	 { echo "check-32: $(CC) cannot build 32-bit programs (on Debian/Ubuntu, install gcc-multilib)"; exit 1; }
	@$(MAKE) -s clean
	@$(MAKE) check CFLAGS="$(CFLAGS) -m32"; rc=$$?; $(MAKE) -s clean; exit $$rc

clean:
	rm -f b64z test test-brute test-cfg test-wrap abi-ok abi-bad *.o

.PHONY: all check check-32 config-check abi-check cli-check wrap-check clean
