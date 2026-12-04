CC = gcc
CFLAGS = -g -Wall -Wextra

all: vulnerable vulnerable_asan fixed fixed_asan

vulnerable: vulnerable.c
	$(CC) $(CFLAGS) vulnerable.c -o vulnerable

vulnerable_asan: vulnerable.c
	$(CC) $(CFLAGS) -fsanitize=address vulnerable.c -o vulnerable_asan

fixed: fixed.c
	$(CC) $(CFLAGS) fixed.c -o fixed

fixed_asan: fixed.c
	$(CC) $(CFLAGS) -fsanitize=address fixed.c -o fixed_asan

clean:
	rm -f vulnerable vulnerable_asan fixed fixed_asan

.PHONY: all clean
