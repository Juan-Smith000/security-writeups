// vulnerable.c — CWE-125: packet parser, user-supplied index
// reads past a fixed 16-byte buffer, no bounds check.
// Educational lab, own code, no employer code.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char get_byte(const char *buf, int idx) {
    // BUG: no check that 0 <= idx < 16.
    // If idx is out of range, the read runs past buf
    // into adjacent stack memory.
    return buf[idx];
}

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: %s <index>\n", argv[0]); return 1; }
    char buf[16];
    memcpy(buf, "0123456789ABCDEF", 16);
    int idx = atoi(argv[1]);
    char c = get_byte(buf, idx);
    printf("buf[%d] = %c (0x%02x)\n", idx, c, (unsigned char)c);
    printf("returned normally\n");
    return 0;
}
