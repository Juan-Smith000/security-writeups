[![CI](https://github.com/juan-s001/security-writeups/actions/workflows/ci.yml/badge.svg)](https://github.com/juan-s001/security-writeups/actions/workflows/ci.yml)

# Security Writeups

Small vulnerable C/C++ programs produced by me, analyzed the way I triage them: detect, triage, fix, and stop the class.

No CTF spoilers, no employer code. Every writeup is reproducible — code, Makefile, and the real output are in the repo.

## Writeups

- [CWE-787: Out-of-bounds Write — Stack Buffer Overflow](cwe-787-out-of-bounds-write/README.md) — 64-byte stack buffer, `strcpy`, ASan, canary / PIE / NX, `snprintf` fix, class prevention.
- [CWE-416: Use After Free](cwe-416-use-after-free/README.md) — session object freed then used, ASan heap-use-after-free, NULL-after-free fix, ownership discipline.
