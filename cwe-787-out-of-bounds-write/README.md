# CWE-787: Out-of-bounds Write — Stack Buffer Overflow

A command-line tool copies a user-supplied name into a fixed 64-byte stack buffer without checking the length. An attacker can overwrite adjacent stack memory, including the saved return address. Compiled without mitigations this gives control-flow hijack, and with mitigations it still gives a reliable crash.

All code here is my own, written for this lab. Nothing comes from an employer. Reproduce everything with `make` in this directory.

## Background

CWE-787 is an out-of-bounds write: a program writes more bytes than the destination buffer can hold, and the extra bytes overwrite whatever is next to it in memory. It is on the MITRE Top 25 Most Dangerous Software Weaknesses, and it is the parent of the classic stack overflow (CWE-121).

It is common in embedded and firmware code for a simple reason: that code is full of `strcpy`, `memcpy`, and `sprintf`, and many targets run without ASLR or stack canaries, or with them only partly enabled. A length that is trusted from input, an allocation size and a copy size that drift apart over time, or a missing bounds check in a parser — any of those is enough.

## The vulnerable code

`vulnerable.c` — a small, realistic parser function, not a toy `gets()` call:

```c
void handle_name(const char *name) {
    char buf[64];
    // BUG: strcpy copies until NUL, no check that strlen(name) < 64.
    strcpy(buf, name);   // <-- the missing bounds check is here
    printf("name = %s\n", buf);
}
```

`strcpy` has no length argument. It copies until it sees a NUL byte, however long the input is. `buf` holds 63 characters plus a terminator. Nothing checks the input length first.

## Root cause

The bug is not "someone used `strcpy`." The bug is that the length was trusted from input. The caller controls `name` — here via `argv[1]`, in production via a packet field, a config value, or a file field — and the copy trusts that length. The allocation size (64) and the copy size (unbounded) drifted apart: the code that chose the buffer size and the code that does the copy never agree on a limit, because there is no limit in the code at all. That is a review failure, not just a coding slip. A reviewer should ask, for every copy: where does the length come from, who controls it, and what is the destination size?

## Detection

Three ways to find it, with real output from this repo.

### 1. Compiler warnings — they do not save you here

```bash
gcc -Wall -Wextra -D_FORTIFY_SOURCE=2 -O2 -c vulnerable.c -o /tmp/vuln.o
# exit 0, no warning
```

That is the point. `-Wall -Wextra` and `_FORTIFY_SOURCE=2` fire for some unsafe calls, but not reliably for a `strcpy` into a stack buffer whose size the compiler cannot prove is exceeded at compile time. Do not rely on the compiler to catch this class.

### 2. AddressSanitizer — the exact sink, immediately

```bash
make vulnerable_asan
./vulnerable_asan $(python3 -c "print('A'*80)")
```

```
==9528==ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 81
    #0 in strcpy
    #1 in handle_name vulnerable.c:12
    #2 in main vulnerable.c:18
  This frame has 1 object(s):
    [32, 96) 'buf' (line 9) <== Memory access at offset 96 overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow in strcpy
```

ASan reports the error type, the write size (81 bytes: 80 As plus the terminator), the exact sink (`strcpy`, line 12), and the buffer (`buf`, 64 bytes). That is why ASan belongs in CI and fuzzing: it turns a silent overflow into a loud, located failure. It is a detector, not a production mitigation.

### 3. Static analysis — what a SAST rule looks for

A SAST rule for this class looks for an unbounded copy (`strcpy`, `strcat`, `sprintf`, `gets`) whose source length is externally controlled, with no preceding bounds check on the destination size. In my production work I triage this pattern at scale, and the triage questions are always the same: is the source reachable from untrusted input, is there a check on the path, and what is next to the buffer? Do not use Coverity or Fortify output from work here; on your own code, `cppcheck` or `clang-tidy` will flag the unbounded copy. The rule is simple to state, and that is why it is automatable.

## Impact and mitigations

Build the same program three ways (`make` does this) and run it with 80 As:

| Build | Result, 80 As | What changed |
|---|---|---|
| No protections (`-fno-stack-protector -no-pie -z execstack`) | Segmentation fault, exit 139 | RIP overwritten, no canary |
| Stack canary enabled (`-fstack-protector-strong`, PIE, NX) | `*** stack smashing detected ***`, Aborted, exit 134 | Canary kills it before return |
| Full defaults (canary, PIE, NX, ASLR) | Same abort, exit 134 | Same, plus randomised addresses |

Verified thresholds for this 64-byte buffer: 63 As returns normally; 64 As already segfaults on the no-protection build (the terminator overwrites the saved frame pointer); 80 As overwrites the saved return address. The buffer-to-RIP distance is 64 + 8 (saved RBP) = 72 bytes.

Check the protections with `checksec` (or `readelf -h -l -s` if `checksec` is not installed):

| Binary | Type | Stack | Canary (`__stack_chk_fail`) |
|---|---|---|---|
| `vulnerable_no_prot` | EXEC (no PIE) | RWE (executable) | absent |
| `vulnerable_hard` | DYN (PIE) | RW (non-executable) | present |

**Stack canary:** a random value placed between the buffer and the saved return address, checked before return. Overwriting the buffer overwrites the canary first, and the program aborts. It turns RCE into a crash. It does not fix the bug, and it can be bypassed with a leak of the canary value or a write that skips it.

**NX / DEP:** the stack is marked non-executable, so injected shellcode on the stack will not run. It does not stop return-oriented programming (ROP) or hijacking an existing function pointer.

**ASLR + PIE:** code and stack addresses are randomised per run, so a hardcoded return address is wrong. It does not stop the overflow, and with an information leak the attacker recalculates the address and the exploit works again.

Showing the crash and the overwritten return address in gdb is enough for a defensive writeup — you do not need a working exploit. Use the earlier 32-byte lab for the gdb trace if you want it: at 48 bytes the saved RIP is fully controlled (`0x4141414141414141`).

## The fix

`fixed.c` — the diff is one function:

```diff
-    strcpy(buf, name);
+    int n = snprintf(buf, sizeof(buf), "%s", name);
+    if (n >= (int)sizeof(buf)) {
+        fprintf(stderr, "warning: name truncated (%d bytes wanted, %zu kept)\n",
+                n, sizeof(buf) - 1);
+    }
```

Why it works: `snprintf` takes the destination size, always NUL-terminates, and returns the length it *would* have written, so truncation is detected, not silent. Verified:

```bash
./fixed $(python3 -c "print('A'*80)")
# warning: name truncated (80 bytes wanted, 63 kept)
# name = AAA... (63 As)
# returned normally

./fixed_asan $(python3 -c "print('A'*80)")
# same, no ASan report, clean exit
```

Alternative: `strncpy(dst, src, sizeof(dst)-1); dst[sizeof(dst)-1] = '\0';`. It works, but only if the size is the *destination* size — `strncpy(dst, src, len(src))` is a real mistake I made once, and it does not fix anything, because it uses the source length and does not guarantee termination. In C++, the better alternative is to avoid the raw buffer entirely: `std::string`, `std::array` with `.at()`, or `std::span` with a bounds-checked copy. The tradeoff is the same in every case: the safe API must take the destination size, and the caller must handle truncation.

## Preventing the whole class

This is the differentiator, and it matches my resume summary. Fixing one `strcpy` is remediation; stopping CWE-787 is:

- **Safer APIs and types by default.** `std::span`, `std::array`, `std::string`, bounds-checked access. Make the safe call the easy call, so the next engineer does not have to remember the rule.
- **Hardening flags by default.** Stack protector, PIE, NX, `_FORTIFY_SOURCE=2`, and RELRO in the standard build. They do not fix bugs, but they turn RCE into a crash while the fix ships.
- **A CI check that would have caught this before merge.** A SAST rule for unbounded copies, plus an ASan run in the test pipeline on parser and input-handling code, with a failing gate on any new `strcpy` / `sprintf` / `gets`. The gate is what stops the bug coming back next month.
- **A coding rule for reviewers.** Every copy takes a destination size. Every length from input is validated before allocation and before the copy. If a reviewer cannot answer "where does the length come from, and what is the destination size?" the change does not merge.

Write this from general experience, and keep it generic — no employer process specifics.

## References

- MITRE CWE-787: Out-of-bounds Write — https://cwe.mitre.org/data/definitions/787.html
- MITRE CWE-121: Stack-based Buffer Overflow — https://cwe.mitre.org/data/definitions/121.html
- MITRE Top 25 Most Dangerous Software Weaknesses — https://cwe.mitre.org/top25/
- Real-world example, same class: CVE-2021-3156 (Baron Samedit) — a heap-based buffer overflow in sudo, exploitable for privilege escalation. The bug class is the same; the impact depends on what is next to the buffer and what mitigations are on.

## Reproduce it

```bash
make
./vulnerable_no_prot $(python3 -c "print('A'*63)")  # returns normally
./vulnerable_no_prot $(python3 -c "print('A'*64)")  # segfault
./vulnerable_no_prot $(python3 -c "print('A'*80)")  # segfault, RIP overwritten
./vulnerable_hard   $(python3 -c "print('A'*80)")  # stack smashing detected, abort
./vulnerable_asan   $(python3 -c "print('A'*80)")  # ASan report, see above
./fixed             $(python3 -c "print('A'*80)")  # truncates safely, returns normally
```
