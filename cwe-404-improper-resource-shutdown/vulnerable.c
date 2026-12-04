// vulnerable.c — CWE-404: config loader, resource opened then
// abandoned on the error path, never closed or freed.
// Educational lab, own code, no employer code.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>

// Returns 0 on success, -1 on parse error.
int load_record(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        return -1;
    }
    char *buf = malloc(128);
    if (!buf) {
        // BUG: f is open here and is never closed.
        return -1;
    }
    // Simulate a parse error: /dev/null has no records.
    if (fgets(buf, 128, f) == NULL) {
        // BUG: error path returns without fclose(f)
        // and without free(buf). Both resources leak.
        return -1;
    }
    fclose(f);
    free(buf);
    return 0;
}

int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') {
            n++;
        }
    }
    closedir(d);
    return n;
}

int main(int argc, char **argv) {
    int n = (argc > 1) ? atoi(argv[1]) : 100;
    int failed = 0;
    for (int i = 0; i < n; i++) {
        if (load_record("/dev/null") != 0) {
            failed++;
        }
    }
    printf("records: %d attempted, %d failed\n", n, failed);
    printf("open file descriptors: %d\n", count_open_fds());
    FILE *test = fopen("/dev/null", "r");
    if (!test) {
        printf("one more open failed: %s\n", strerror(errno));
    } else {
        printf("one more open succeeded\n");
        fclose(test);
    }
    return 0;
}
