# CWE-416: Use After Free

A session object is freed on logout, then used again. The program reads freed memory as if it were still valid — and if the allocator has handed that memory to something else, the program reads attacker-controlled data instead. In the worst case, a freed object that contains a function pointer or a privilege flag is reused to hijack control flow or escalate privilege.

All code here is my own, written for this lab. Reproduce everything with `make` in this directory.

## Background

CWE-416 is use after free: a program continues to use a pointer after the memory it points to has been freed. `free()` does not erase the memory and does not change the pointer — it only returns the block to the allocator. The pointer becomes dangling. Using it is undefined behaviour: sometimes it reads the old data, sometimes garbage, sometimes data that now belongs to a different object.

It is on the MITRE Top 25 Most Dangerous Software Weaknesses, and it is common in C and C++ code that manages lifetimes by hand — sessions, connections, parsers, and caches, especially on error paths. The free usually happens in one place (logout, error handling, cleanup) and the use happens in another, often much later, which is why the bug survives code review: neither site looks wrong on its own.

## The vulnerable code

`vulnerable.c` — a small session object, freed then used:

```c
typedef struct {
    char name[32];
    int is_admin;
} Session;

void destroy_session(Session *s) {
    free(s);  // memory returned to the allocator
    // BUG: caller keeps the pointer, and it is used again below.
}

int main(int argc, char **argv) {
    Session *s = create_session(argv[1], 0);
    printf("created session for %s, admin=%d\n", s->name, s->is_admin);

    destroy_session(s);
    // USE AFTER FREE: s points at freed memory.
    printf("after free: name=%s admin=%d\n", s->name, s->is_admin);
    if (s->is_admin) {
        printf("ADMIN ACCESS GRANTED\n");
    }
    return 0;
}
```

The bug is the gap between `destroy_session(s)` and the next use of `s`. `free()` does not set `s` to NULL, and nothing in `main` checks whether the session is still alive. The `is_admin` field is the dangerous part: it is a privilege flag, read after free, from memory the program no longer owns.

## Root cause

The bug is not "someone called `free()`." The bug is that ownership and lifetime were never agreed on. Who owns the session? Who is allowed to free it, and who must stop using it afterwards? In this code, `destroy_session` takes a copy of the pointer, frees the memory, and returns — the caller's pointer is unchanged, still pointing at the freed block. That is a design failure, not just a coding slip.

It usually happens on one of three paths: an error path that frees early and then falls through to code that assumes success; a cleanup path that frees an object another part of the program still holds; or a double ownership, where two owners both think they are responsible for freeing it — which gives you a double free (CWE-415) as well as a use after free. A reviewer should ask, for every `free()`: who else holds this pointer, and what stops them using it afterwards?

## Detection

Three ways to find it, with real output from this repo.

### 1. Compiler warnings — they do not save you here

```bash
gcc -Wall -Wextra -g -c vulnerable.c -o /tmp/vuln.o
# exit 0, no warning
```

The compiler cannot see that `s` is used after `destroy_session(s)` frees it, because the free is hidden behind a function call. Static lifetime analysis helps in simple cases, but not across functions. Do not rely on the compiler to catch this class.

### 2. AddressSanitizer — the exact use, free, and allocation

```bash
make vulnerable_asan
./vulnerable_asan alice
```

```
==3822==ERROR: AddressSanitizer: heap-use-after-free
READ of size 4
    #0 in main vulnerable.c:35
0x504000000030 is located 32 bytes inside of 36-byte region
freed by thread T0 here:
    #1 in destroy_session vulnerable.c:22
    #2 in main vulnerable.c:32
previously allocated by thread T0 here:
    #1 in create_session vulnerable.c:14
    #2 in main vulnerable.c:28
SUMMARY: AddressSanitizer: heap-use-after-free vulnerable.c:35 in main
```

ASan reports all three sites you need: where the memory was allocated (line 14), where it was freed (line 22), and where it was used after free (line 35, a 4-byte read — the `is_admin` field). That is why ASan belongs in CI and fuzzing: it turns a silent, intermittent bug into a loud, located failure. It is a detector, not a production mitigation.

### 3. Static analysis — what a SAST rule looks for

A SAST rule for this class tracks a pointer from allocation to free to use, and flags any use after the free on any path — including error paths. In production I triage this pattern the same way I triage CWE-787: reachability first (is the freed object reachable from untrusted input, or does untrusted input control what gets allocated next?), then attacker control (can the attacker get their data into the freed block?), then exploitability (what is in the freed object — a flag, a pointer, a vtable?). Do not use Coverity or Fortify output from work here; on your own code, `cppcheck` or `clang-tidy` will flag the use after free. The rule is simple to state, and that is why it is automatable.

## Impact and mitigations

Run the program as built (`make` does this):

| Build | Result, `./vulnerable alice` |
|---|---|
| No sanitizer | `after free: name=<garbage> admin=0`, exit 0 — silently reads freed memory |
| ASan | `heap-use-after-free`, aborts — exact allocation / free / use sites |
| Fixed, no sanitizer | `session destroyed, pointer is NULL — no use after free`, exit 0 |
| Fixed, ASan | Same, clean exit, no ASan report |

The no-sanitizer run is the scary one. It does not crash. It prints garbage for `name` — the freed memory had already been partly overwritten by the allocator — and `admin=0` only by luck. If the allocator had handed that 36-byte block to another allocation, and that allocation was attacker-controlled, `name` and `is_admin` would be attacker-controlled too. That is the exploit path: free the session, spray the heap with a new object you control, then trigger the use after free and read or write your own data as if it were the session.

What changes the outcome:

- **ASan / Valgrind:** detect the use at runtime, in testing. They do not ship in production.
- **Allocator hardening:** modern allocators quarantine freed blocks, delay reuse, and poison freed memory, which makes exploitation harder and noisier — but they do not fix the bug.
- **Ownership discipline:** the only fix that removes the class. See §7.

A use after free is not always exploitable, and a crash is not the worst outcome — a silent read of attacker-controlled data is worse, because it looks like normal behaviour. That is why the triage question is not "does it crash?" but "what is in the freed object, and who controls what gets allocated next?"

## The fix

`fixed.c` — the diff is the destroy function and the use site:

```diff
-void destroy_session(Session *s) {
-    free(s);
+void destroy_session(Session **sp) {
+    if (sp && *sp) {
+        free(*sp);
+        *sp = NULL;  // dangling pointer is gone
+    }
 }

-    destroy_session(s);
-    printf("after free: name=%s admin=%d\n", s->name, s->is_admin);
+    destroy_session(&s);
+    if (s) {
+        printf("after free: name=%s admin=%d\n", s->name, s->is_admin);
+    } else {
+        printf("session destroyed, pointer is NULL — no use after free\n");
+    }
```

Why it works: `destroy_session` now takes a pointer to the pointer, frees the memory, and sets the caller's pointer to NULL. Any later use is either guarded by the `if (s)` check, or a loud NULL dereference — not a silent read of freed memory. Setting a pointer to NULL after free is not a cure-all (other copies of the pointer can still dangle), but it removes the most common case: the single owner using the object after destroying it.

Alternatives, with tradeoffs:

- **Smart pointers (C++):** `std::unique_ptr<Session>` — ownership is explicit, the object is freed exactly once, and moving it transfers ownership. Best in C++, but it requires the codebase to use RAII consistently; a raw pointer that escapes the `unique_ptr` reintroduces the bug.
- **Reference counting:** `shared_ptr` / manual refcounts — the object lives until the last owner releases it. Good for shared ownership, but a reference cycle leaks, and a missed release is still a bug.
- **Arena / pool allocation:** free the whole pool at once, never individual objects. Simple and effective for short-lived request handling, but it does not fit long-lived sessions.

The real fix is the ownership rule, not the NULL assignment: one owner, one free, and no use after the free is announced. The NULL assignment is how you enforce that rule in C.

## Preventing the whole class

Fixing one dangling pointer is remediation; stopping CWE-416 is:

- **Own it in one place.** Every heap object has one owner, and the owner is the only code that frees it. If two parts of the program need the object, one owns it and the other borrows it — and the borrower must not outlive the owner.
- **Make the lifetime visible.** In C, take a pointer-to-pointer in destroy functions and NULL the caller's pointer. In C++, use `unique_ptr` / `shared_ptr` and never store a raw pointer that outlives its owner. If a function takes a raw pointer, document whether it borrows or takes ownership.
- **Test the error paths.** Most use-after-free bugs live on error and cleanup paths, not the happy path. Fuzz those paths, run ASan in CI, and write a test that destroys the object and then tries to use it — the test should fail loudly before the fix and pass after it.
- **A CI check that would have caught this before merge.** A SAST rule for use after free, plus an ASan run in the test pipeline, with a failing gate on any new finding. The gate is what stops the bug coming back next month.
- **A coding rule for reviewers.** Every `free()` gets the question: who else holds this pointer, and what stops them using it afterwards? If the reviewer cannot answer that, the change does not merge.

## References

- MITRE CWE-416: Use After Free — https://cwe.mitre.org/data/definitions/416.html
- MITRE CWE-415: Double Free — https://cwe.mitre.org/data/definitions/415.html
- MITRE CWE-404: Improper Resource Shutdown or Release — https://cwe.mitre.org/data/definitions/404.html
- MITRE Top 25 Most Dangerous Software Weaknesses — https://cwe.mitre.org/top25/
- Real-world example, same class: CVE-2024-1086 — a use-after-free in the Linux kernel netfilter subsystem, exploitable for local privilege escalation. The bug class is the same; the impact depends on what is in the freed object and who controls what gets allocated next.

## Reproduce it

```bash
make
./vulnerable alice        # silently reads freed memory, garbage name
./vulnerable_asan alice   # ASan: heap-use-after-free, vulnerable.c:35
./fixed alice             # session destroyed, pointer is NULL
./fixed_asan alice        # same, ASan clean
```
