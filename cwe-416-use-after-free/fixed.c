// fixed.c — same session, pointer cleared on free, use checked.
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

void destroy_session(Session **sp) {
    if (sp && *sp) {
        free(*sp);
        *sp = NULL;  // dangling pointer is gone — any later use is a loud NULL deref, not a silent UAF
    }
}

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: %s <name>\n", argv[0]); return 1; }
    Session *s = create_session(argv[1], 0);
    if (!s) return 1;
    printf("created session for %s, admin=%d\n", s->name, s->is_admin);

    destroy_session(&s);
    if (s) {
        printf("after free: name=%s admin=%d\n", s->name, s->is_admin);
    } else {
        printf("session destroyed, pointer is NULL — no use after free\n");
    }
    return 0;
}
