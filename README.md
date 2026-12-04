# Security Writeups

Small vulnerable C/C++ programs produced by me, analyzed the way I triage them: detect, triage, fix, and stop the class.

No CTF spoilers, no employer code. Every writeup is reproducible: code, Makefile, and the real output are in the repo.

## Writeups

- [CWE-787: Out-of-bounds Write — Stack Buffer Overflow](cwe-787-out-of-bounds-write/README.md), 64-byte stack buffer, `strcpy`, ASan, canary / PIE / NX, `snprintf` fix, class prevention.
- [CWE-416: Use After Free](cwe-416-use-after-free/README.md), session object freed then used, ASan heap-use-after-free, NULL-after-free fix, ownership discipline.
- [CWE-125: Out-of-bounds Read](cwe-125-out-of-bounds-read/README.md), user-supplied index reads past a 16-byte buffer, ASan stack-buffer-overflow / underflow, bounds-checked fix, validate-every-index rule.
- [CWE-404: Improper Resource Shutdown or Release](cwe-404-improper-resource-shutdown/README.md), config loader abandons a file handle and a buffer on the error path, descriptor exhaustion, LeakSanitizer, cleanup-on-every-path fix.
