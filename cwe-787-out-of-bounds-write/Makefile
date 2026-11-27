CC = gcc
CFLAGS = -g -Wall -Wextra

all: vulnerable_no_prot vulnerable_hard vulnerable_asan fixed fixed_asan

vulnerable_no_prot: vulnerable.c
	$(CC) $(CFLAGS) -fno-stack-protector -z execstack -no-pie vulnerable.c -o vulnerable_no_prot

vulnerable_hard: vulnerable.c
	$(CC) $(CFLAGS) -fstack-protector-strong -z noexecstack -pie -D_FORTIFY_SOURCE=2 vulnerable.c -o vulnerable_hard

vulnerable_asan: vulnerable.c
	$(CC) $(CFLAGS) -fsanitize=address vulnerable.c -o vulnerable_asan

fixed: fixed.c
	$(CC) $(CFLAGS) -fstack-protector-strong -z noexecstack -pie fixed.c -o fixed

fixed_asan: fixed.c
	$(CC) $(CFLAGS) -fsanitize=address fixed.c -o fixed_asan

clean:
	rm -f vulnerable_no_prot vulnerable_hard vulnerable_asan fixed fixed_asan

.PHONY: all clean
