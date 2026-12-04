// fixed.c — same loader, every path closes and frees.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>

int load_record(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        return -1;
    }
    char *buf = malloc(128);
    if (!buf) {
        fclose(f);
        return -1;
    }
    if (fgets(buf, 128, f) == NULL) {
        fclose(f);
        free(buf);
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
