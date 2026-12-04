# CWE-125: Out-of-bounds Read

A packet parser reads a byte at a user-supplied index from a fixed 16-byte buffer without checking the index. An attacker can read adjacent stack memory, whatever happens to sit next to the buffer, and the program prints it as if it were legitimate data. Unlike an out-of-bounds write, this one does not crash. It silently leaks.

All code here is my own, written for this lab. Reproduce everything with `make` in this directory.

## Background

CWE-125 is an out-of-bounds read: a program reads past the end (or before the start) of a buffer, and the extra bytes come from whatever is next to it in memory. It is on the MITRE Top 25 Most Dangerous Software Weaknesses, and it is the read-side sibling of CWE-787, the out-of-bounds write in the first writeup in this repo.

It is common in the same places: parsers, protocol handlers, and embedded code that takes an index, offset, or length from input and trusts it. A length field in a packet, an index into a table, or a field offset in a file format can all do it if nothing checks them against the real buffer size. The read does not need to be large. One byte past the buffer is a leak; a length-controlled loop past the buffer is a bulk leak.

## The vulnerable code

`vulnerable.c` is a small parser function:

```c
char get_byte(const char *buf, int idx) {
    // BUG: no check that 0 <= idx < 16.
    return buf[idx];
}
```

`buf` holds 16 bytes (`"0123456789ABCDEF"`). `idx` comes from `argv[1]` via `atoi`. In production it would come from a packet field, a config value, or a file field. Nothing checks it before the read. Index 16 is one past the end; index -1 is one before the start. Both read memory the program does not own for this buffer.

## Root cause

The index was trusted from input. The code that chose the buffer size (16) and the code that does the read never agree on a limit, because there is no limit in the code at all. That is a review failure, not just a coding slip. A reviewer should ask, for every indexed read: where does the index come from, who controls it, and what is the buffer size?

The read side is easier to miss than the write side, because it usually does not crash. An out-of-bounds write overwrites a return address and segfaults; an out-of-bounds read just returns a byte. If that byte is a secret, a key, a pointer, or a flag, the program hands it to the caller and carries on.

## Detection

Three ways to find it, with real output from this repo.

### 1. Compiler warnings

```bash
gcc -Wall -Wextra -D_FORTIFY_SOURCE=2 -O2 -c vulnerable.c -o /tmp/vuln.o
# exit 0, no warning
```

`-Wall -Wextra` and `_FORTIFY_SOURCE=2` fire for some unsafe calls, but not for an indexed read whose index is only known at runtime. Do not rely on the compiler to catch this class.

### 2. AddressSanitizer

```bash
make vulnerable_asan
./vulnerable_asan 16
```

```
==7578==ERROR: AddressSanitizer: stack-buffer-overflow
READ of size 1
    #0 in get_byte vulnerable.c:12
    #1 in main vulnerable.c:20
  This frame has 1 object(s):
    [32, 48) 'buf' (line 17) <== Memory access at offset 48 overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow in get_byte
```

ASan reports the error type, the read size (1 byte), the exact sink (`get_byte`, line 12), and the buffer (`buf`, 16 bytes). A negative index is the mirror image:

```bash
./vulnerable_asan -1
# ERROR: AddressSanitizer: stack-buffer-underflow
# READ of size 1
#   #0 in get_byte vulnerable.c:12
#   [32, 48) 'buf' (line 17) <== Memory access at offset 31 underflows this variable
```

That is why ASan belongs in CI and fuzzing: it turns a silent leak into a loud, located failure. It is a detector, not a production mitigation.

### 3. Static analysis

A SAST rule for this class looks for an indexed read (`buf[idx]`, `memcpy` with a length, a pointer offset) whose index or length is externally controlled, with no preceding bounds check against the buffer size. The triage questions are always the same: is the index reachable from untrusted input, is there a check on the path, and what is next to the buffer? On your own code, `cppcheck` or `clang-tidy` will flag the unchecked index. The rule is simple to state, and that is why it is automatable.

## Impact and mitigations

Run the program as built (`make` does this):

| Build | Result |
|---|---|
| `./vulnerable 5` | `buf[5] = 5 (0x35)`, exit 0, in range, normal |
| `./vulnerable 15` | `buf[15] = F (0x46)`, exit 0, last valid byte |
| `./vulnerable 16` | `buf[16] = <garbage> (0xe0)`, exit 0, silently reads past the buffer |
| `./vulnerable 20` | `buf[20] = <garbage> (0xfe)`, exit 0, same, further out |
| `./vulnerable -1` | `buf[-1] = <garbage> (0xff)`, exit 0, reads before the buffer |
| `./vulnerable_asan 16` | `stack-buffer-overflow`, aborts, exact read site |
| `./fixed 16` | `error: index 16 out of range (0..15)`, exit 1 |
| `./fixed_asan 16` | Same, clean exit, no ASan report |

The garbage bytes (0xe0, 0xfe, 0xff above) vary by build and run. The program is reading whatever happens to be on the stack next to `buf`: a saved register, a pointer, part of another variable. In this lab it is junk. In production, the bytes next to a buffer can be a session token, a key, a password, or an address that defeats ASLR. The leak is silent, so it looks like normal behaviour. Before deciding severity, ask what is next to the buffer and who receives the output.

What changes the outcome:

- **ASan / Valgrind:** detect the read at runtime, in testing. They do not ship in production.
- **Stack canaries / ASLR / NX:** they do not help here. The read does not overwrite anything, so there is no canary to trip, no return address to corrupt, and no code to execute. ASLR makes the leaked addresses harder to use, but it does not stop the leak, and a leaked pointer is exactly what defeats ASLR.
- **Bounds checking:** the only fix that removes the class.

## The fix

`fixed.c`, the diff is the read function and the call site:

```diff
-char get_byte(const char *buf, int idx) {
-    return buf[idx];
+int get_byte(const char *buf, size_t len, int idx, char *out) {
+    if (idx < 0 || (size_t)idx >= len) {
+        return -1;
+    }
+    *out = buf[idx];
+    return 0;
 }

-    char c = get_byte(buf, idx);
-    printf("buf[%d] = %c (0x%02x)\n", idx, c, (unsigned char)c);
+    char c;
+    if (get_byte(buf, sizeof(buf), idx, &c) != 0) {
+        fprintf(stderr, "error: index %d out of range (0..15)\n", idx);
+        return 1;
+    }
+    printf("buf[%d] = %c (0x%02x)\n", idx, c, (unsigned char)c);
```

Why it works: the check uses the real buffer size (`sizeof(buf)`, passed in as `len`), covers both directions (negative and too large), and fails closed: an out-of-range index returns an error instead of a byte. The caller handles the error instead of printing whatever the read returned. Verified:

```bash
./fixed 5    # buf[5] = 5 (0x35), returned normally
./fixed 16   # error: index 16 out of range (0..15), exit 1
./fixed -1   # error: index -1 out of range (0..15), exit 1
./fixed_asan 16  # same, no ASan report, clean exit
```

Three details matter. First, the check is `idx < 0` before the cast to `size_t`: casting a negative `int` to `size_t` first would turn -1 into a huge positive number and pass the upper-bound check. Second, the size passed in is the destination size, not a length from input; same rule as the CWE-787 fix. A length from input is the thing being validated, so it cannot also be the limit. Third, `fixed.c` parses the index with `strtol`, not `atoi`: `atoi("abc")` silently returns 0, and `atoi` on overflow is undefined behaviour, so a huge index could wrap into range and pass the bounds check. `strtol` rejects non-numeric input, trailing junk, and out-of-range values before the check ever runs.

In C++, the better alternative is to avoid the raw index entirely: `std::array` with `.at()`, which throws on an out-of-range index, or `std::span` with a bounds-checked access. The tradeoff is the same in every case: the safe API must take the buffer size, and the caller must handle the out-of-range case.

## Preventing the whole class

Stopping CWE-125 takes more than fixing one unchecked index:

- **Validate every index and length from input before use.** Every index gets a `0 <= idx < size` check, every length gets a check against the real buffer size, and the check happens before the read, not after. If a reviewer cannot answer "where does the index come from, and what is the buffer size?" the change does not merge.
- **Pass the size with the buffer.** A function that takes a pointer should take its length too, and use that length as the limit. A bare pointer with no size is a bug waiting for an index.
- **Use bounds-checked types by default.** `std::array::at()`, `std::span`, `std::string::at()` in C++; slices with bounds checks in Rust and Go. Make the safe access the easy access, so the next engineer does not have to remember the rule.
- **A CI check that would have caught this before merge.** A SAST rule for unchecked indexed reads, plus an ASan run in the test pipeline on parser and input-handling code, with a failing gate on any new finding. Fuzz the parser with random indices and lengths, a fuzzer finds an out-of-bounds read in seconds, because every bad index is a crash under ASan. The gate is what stops the bug coming back next month.
- **Treat reads like writes in triage.** An out-of-bounds read that does not crash is not a low-severity finding. Ask what is next to the buffer and who receives the output before deciding severity, the Heartbleed case below is a read, and it leaked private keys.

## References

- MITRE CWE-125: Out-of-bounds Read: https://cwe.mitre.org/data/definitions/125.html
- MITRE CWE-787: Out-of-bounds Write: https://cwe.mitre.org/data/definitions/787.html
- MITRE Top 25 Most Dangerous Software Weaknesses: https://cwe.mitre.org/top25/
- Real-world example, same class: CVE-2014-0160 (Heartbleed): an out-of-bounds read in OpenSSL's heartbeat extension: a length field from the peer was trusted without checking it against the actual payload, so the server returned up to 64KB of adjacent memory, including private keys. The bug class is the same; the impact depends on what is next to the buffer and who receives the output.

## Reproduce it

```bash
make
./vulnerable 5    # buf[5] = 5, returned normally
./vulnerable 15   # buf[15] = F, last valid byte
./vulnerable 16   # silently reads past the buffer, garbage byte
./vulnerable -1   # silently reads before the buffer, garbage byte
./vulnerable_asan 16  # ASan: stack-buffer-overflow, get_byte vulnerable.c:12
./vulnerable_asan -1  # ASan: stack-buffer-underflow, get_byte vulnerable.c:12
./fixed 5         # buf[5] = 5, returned normally
./fixed 16        # error: index 16 out of range (0..15), exit 1
./fixed abc       # error: 'abc' is not a valid index, exit 1
./fixed 99999999999999999999  # error: '99999999999999999999' is not a valid index, exit 1
./fixed_asan 16   # same, ASan clean
```
