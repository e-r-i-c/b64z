# SPDX-License-Identifier: MIT
CFLAGS ?= -std=c99 -O2 -Wall -Wextra -Wpedantic -Wconversion
TESTFLAGS = $(CFLAGS) -fsanitize=address,undefined -g

all: b64z
b64z: b64z_cli.c b64z.c b64z.h
	$(CC) $(CFLAGS) $(DEFS) -o $@ b64z_cli.c b64z.c
test: test.c b64z.c b64z.h
	$(CC) $(TESTFLAGS) -o $@ test.c b64z.c
test-brute: test.c b64z.c b64z.h
	$(CC) $(TESTFLAGS) -DB64Z_HASH_BITS=0 -o $@ test.c b64z.c
check: test test-brute abi-check cli-check
	./test && ./test-brute

# A caller built with different B64Z_HASH_BITS than the library must not link.
abi-check:
	@$(CC) $(CFLAGS) -DB64Z_HASH_BITS=0 -c -o abi-lib.o b64z.c
	@if $(CC) $(CFLAGS) -o abi-bad b64z_cli.c abi-lib.o 2>/dev/null; then \
		echo "abi-check: FAIL, mismatched build linked"; rm -f abi-lib.o abi-bad; exit 1; \
	fi; rm -f abi-lib.o; echo "abi-check: mismatched build refused to link"

# The CLI must tell read errors, write errors and bad input apart.
cli-check: b64z
	@printf 'gQR' | ./b64z -d 2>&1 >/dev/null | grep -q 'padding' && \
	 ./b64z -c < / 2>&1 >/dev/null | grep -q 'read error' && \
	 ./b64z -c < b64z.c 2>&1 >/dev/full | grep -q 'write error' && \
	 echo "cli-check: read, write and format errors reported correctly" || \
	 { echo "cli-check: FAIL"; exit 1; }

clean:
	rm -f b64z test test-brute abi-bad *.o

.PHONY: all check abi-check cli-check clean
