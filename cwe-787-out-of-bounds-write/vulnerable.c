// vulnerable.c — CWE-787: packet/config parser, user-supplied name
// into a fixed 64-byte stack buffer, no bounds check.
// Educational lab, own code, no employer code.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void handle_name(const char *name) {
    char buf[64];
    // BUG: strcpy copies until NUL, no check that strlen(name) < 64.
    // If name is longer, the write runs past buf into saved RBP / RIP.
    strcpy(buf, name);
    printf("name = %s\n", buf);
}

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: %s <name>\n", argv[0]); return 1; }
    handle_name(argv[1]);
    printf("returned normally\n");
    return 0;
}
