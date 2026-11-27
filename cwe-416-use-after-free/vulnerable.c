// vulnerable.c — CWE-416: Use After Free
// A session object is freed on logout/error, then used again.
// Educational lab, own code, no employer code.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char name[32];
    int is_admin;
} Session;

Session *create_session(const char *name, int admin) {
    Session *s = malloc(sizeof(Session));
    if (!s) return NULL;
    snprintf(s->name, sizeof(s->name), "%s", name);
    s->is_admin = admin;
    return s;
}

void destroy_session(Session *s) {
    free(s);  // memory returned to the allocator
    // BUG: caller keeps the pointer, and it is used again below.
}

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: %s <name>\n", argv[0]); return 1; }
    Session *s = create_session(argv[1], 0);
    if (!s) return 1;
    printf("created session for %s, admin=%d\n", s->name, s->is_admin);

    destroy_session(s);
    // USE AFTER FREE: s points at freed memory.
    // The allocator may have reused it, or left the old data in place.
    printf("after free: name=%s admin=%d\n", s->name, s->is_admin);
    if (s->is_admin) {
        printf("ADMIN ACCESS GRANTED\n");
    }
    return 0;
}
