// fixed.c — same parser, bounded copy, truncation detected.
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void handle_name(const char *name) {
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%s", name);
    if (n >= (int)sizeof(buf)) {
        fprintf(stderr, "warning: name truncated (%d bytes wanted, %zu kept)\n",
                n, sizeof(buf) - 1);
    }
    printf("name = %s\n", buf);
}

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: %s <name>\n", argv[0]); return 1; }
    handle_name(argv[1]);
    printf("returned normally\n");
    return 0;
}
