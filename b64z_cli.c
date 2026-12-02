/* SPDX-License-Identifier: MIT */
/* b64z -c < in > out   |   b64z -d < in > out   |   b64z -V
 * Streams in fixed memory: one 4 KB I/O buffer plus the coder state.
 * Encoded output ends with a newline, like any Unix text file. When
 * decoding, CR and LF are skipped, so that newline and line-wrapped input
 * both work. */
#include "b64z.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

static int put_chars(void *ctx, const char *data, size_t n)
{
    return fwrite(data, 1, n, ctx) != n;
}

static int put_bytes(void *ctx, const uint8_t *data, size_t n)
{
    return fwrite(data, 1, n, ctx) != n;
}

static int fail_io(const char *what)
{
    fprintf(stderr, "b64z: %s error: %s\n", what, strerror(errno));
    return 1;
}

int main(int argc, char **argv)
{
    static char buf[4096];
    size_t n;
    int rc = 0;

    if (argc == 2 && !strcmp(argv[1], "-V")) {
        if (puts("b64z " B64Z_VERSION) == EOF || fflush(stdout) == EOF)
            return fail_io("write");
        return 0;
    }
    if (argc != 2 || (strcmp(argv[1], "-c") && strcmp(argv[1], "-d"))) {
        fprintf(stderr, "usage: %s -c|-d < in > out, or %s -V for the version\n",
                argv[0], argv[0]);
        return 2;
    }

    if (argv[1][1] == 'c') {
        struct b64z_encoder e;
        b64z_encoder_init(&e, put_chars, stdout);
        while (!rc && (n = fread(buf, 1, sizeof buf, stdin)) > 0)
            rc = b64z_encoder_write(&e, (const uint8_t *)buf, n);
        if (ferror(stdin))
            return fail_io("read");
        if (!rc)
            rc = b64z_encoder_finish(&e);
        if (!rc && putchar('\n') == EOF)
            rc = B64Z_E_WRITE;
    } else {
        struct b64z_decoder d;
        b64z_decoder_init(&d, put_bytes, stdout);
        while (!rc && (n = fread(buf, 1, sizeof buf, stdin)) > 0) {
            size_t m = 0;
            for (size_t i = 0; i < n; i++)
                if (buf[i] != '\n' && buf[i] != '\r')
                    buf[m++] = buf[i];
            rc = b64z_decoder_write(&d, buf, m);
        }
        /* Before finish: a read error must not be reported as truncation. */
        if (ferror(stdin))
            return fail_io("read");
        if (!rc)
            rc = b64z_decoder_finish(&d);
    }

    /* Flush even after a format error: output decoded before it is kept. */
    if (fflush(stdout) == EOF || rc == B64Z_E_WRITE)
        return fail_io("write");
    if (rc) {
        fprintf(stderr, "b64z: %s\n", b64z_strerror(rc));
        return 1;
    }
    return 0;
}
