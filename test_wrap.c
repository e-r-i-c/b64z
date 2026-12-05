/* SPDX-License-Identifier: MIT */
/* make wrap-check: the one-shot calls on a stream whose decoded length a
 * 32-bit size_t can't hold. It is valid: 4,294,967,327 bytes of 'A', as a
 * literal byte, 58,040,099 repeat copies of 74 bytes (at offset 1, as
 * every stream starts with it), and its trailer, 116 MB in all,
 * computed with a bitwise CRC outside the library. The calls must report
 * B64Z_E_SPACE with length SIZE_MAX rather than wrap: a wrapped count once
 * made b64z_decode return B64Z_OK with length 100. A format error would be
 * reported first, so B64Z_E_SPACE also shows the stream is valid. Skips
 * itself where size_t is wider. About a minute without sanitizers. */
#include "b64z.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
#if SIZE_MAX > 0xFFFFFFFF
    printf("wrap-check: skipped, size_t is wider than 32 bits\n");
    return 0;
#else
    static const char trailer[] = "=/gggggEn4Ne";
    size_t copies = 58040099, n = 2 + 2 * copies + sizeof trailer - 1, len;
    uint8_t out[100];
    char *s = malloc(n);
    int ok;

    if (!s) {
        printf("wrap-check: out of memory\n");
        return 1;
    }
    memcpy(s, "RB", 2);
    for (size_t k = 0; k < copies; k++)
        memcpy(s + 2 + 2 * k, "X/", 2);
    memcpy(s + 2 + 2 * copies, trailer, sizeof trailer - 1);
    ok = b64z_decode(s, n, out, sizeof out, &len) == B64Z_E_SPACE && len == SIZE_MAX;
    if (!ok)
        printf("wrap-check: FAIL, b64z_decode gave length %zu\n", len);
    if (b64z_decoded_len(s, n, &len) != B64Z_E_SPACE || len != SIZE_MAX) {
        printf("wrap-check: FAIL, b64z_decoded_len gave length %zu\n", len);
        ok = 0;
    }
    free(s);
    if (ok)
        printf("wrap-check: 4 GiB stream reported as too big for size_t\n");
    return !ok;
#endif
}
