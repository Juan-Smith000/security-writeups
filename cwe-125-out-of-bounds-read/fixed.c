// fixed.c — same parser, bounds-checked read.
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int get_byte(const char *buf, size_t len, int idx, char *out) {
    if (idx < 0 || (size_t)idx >= len) {
        return -1;
    }
    *out = buf[idx];
    return 0;
}

// Parse argv[1] as an int, rejecting anything strtol cannot
// parse cleanly. atoi() would silently return 0 for "abc"
// and has undefined behaviour on overflow, so a huge
// out-of-range index could wrap into range and pass the
// bounds check below.
int parse_index(const char *s, int *out) {
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno == ERANGE || v < INT_MIN || v > INT_MAX) {
        return -1;
    }
    if (end == s || *end != '\0') {
        return -1;
    }
    *out = (int)v;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: %s <index>\n", argv[0]); return 1; }
    char buf[16];
    memcpy(buf, "0123456789ABCDEF", 16);
    int idx;
    if (parse_index(argv[1], &idx) != 0) {
        fprintf(stderr, "error: '%s' is not a valid index\n", argv[1]);
        return 1;
    }
    char c;
    if (get_byte(buf, sizeof(buf), idx, &c) != 0) {
        fprintf(stderr, "error: index %d out of range (0..15)\n", idx);
        return 1;
    }
    printf("buf[%d] = %c (0x%02x)\n", idx, c, (unsigned char)c);
    printf("returned normally\n");
    return 0;
}
