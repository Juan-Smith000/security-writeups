# CWE-404: Improper Resource Shutdown or Release

A config loader opens a file and allocates a buffer, then hits a parse error and returns without closing either one. One leaked record is nothing. A long-running process that hits the same error path thousands of times runs out of file descriptors, and then it cannot open anything at all, including the files it needs to report the problem.

All code here is my own, written for this lab. Reproduce everything with `make` in this directory.

## Background

CWE-404 is improper resource shutdown or release: a program does not release a resource before it is made available for reuse. The resource can be a file handle, a socket, a database connection, a lock, or allocated memory. The common consequence is resource exhaustion, and if an attacker can trigger the leaking path repeatedly, it is a denial of service.

The leak usually lives on an error path, not the happy path. The happy path closes everything, because that is the path the author tested. An error path returns early, and the cleanup that sits after the error check never runs. That is why the bug survives code review: the open and the close are both in the function, and neither site looks wrong on its own. The missing piece is a path between them.

It is common in the same places as the other writeups in this repo: parsers, protocol handlers, and long-lived services that open a resource per request. A short-lived command line tool can leak on every run and nobody notices, because the operating system reclaims everything at exit. A daemon does the same thing for weeks.

## The vulnerable code

`vulnerable.c` is a small config loader. It opens a file, allocates a 128-byte buffer, and reads a record:

```c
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
    if (fgets(buf, 128, f) == NULL) {
        // BUG: error path returns without fclose(f)
        // and without free(buf). Both resources leak.
        return -1;
    }
    fclose(f);
    free(buf);
    return 0;
}
```

`main` calls `load_record("/dev/null")` repeatedly. `/dev/null` has no records, so `fgets` returns NULL every time, and every call takes the error path. Each call leaks one `FILE` and one 128-byte buffer. There are two leaks in the same function, and two different detectors catch them: the file descriptor leak shows up in the descriptor count, the memory leak shows up in LeakSanitizer.

## Root cause

Ownership was never agreed on for the error path. The happy path has a clear rule: open, use, close, free. The error paths have no rule at all. They return early, and the person who wrote them was thinking about the error, not about what was already open.

A reviewer should ask, for every `return` in a function that opens something: what is open at this point, and what closes it? If the answer is "the caller" or "the code after this return", the resource leaks. The fix is to make cleanup happen on every path, not to add a close to one path and hope the next error path remembers it.

## Detection

Three ways to find it, with real output from this repo.

### 1. Compiler warnings

```bash
gcc -Wall -Wextra -D_FORTIFY_SOURCE=2 -O2 -c vulnerable.c -o /tmp/vuln.o
# exit 0, no warning
```

The compiler cannot see that `f` and `buf` are abandoned on the error path, because the leak is a missing call, not a wrong one. Do not rely on the compiler to catch this class.

### 2. Counting file descriptors, and LeakSanitizer

The descriptor count is the direct measurement. Run 10 records with the default limit:

```bash
./vulnerable 10
```

```
records: 10 attempted, 10 failed
open file descriptors: 14
one more open succeeded
```

14 is 3 standard descriptors, plus 1 for the `opendir` used to count them, plus 10 leaked files. Now run 100 records with a 64-descriptor limit, the way a constrained service would run:

```bash
bash -c 'ulimit -n 64; ./vulnerable 100'
```

```
records: 100 attempted, 100 failed
open file descriptors: -1
one more open failed: Too many open files
```

The count itself returns -1, because even `opendir("/proc/self/fd")` cannot open a descriptor once the table is full. That is the failure mode: the process cannot open a file, a socket, or a directory, and the code that would diagnose it cannot run either.

LeakSanitizer catches the memory half. It does not see file descriptors, only heap allocations:

```bash
./vulnerable_asan 10
```

```
==8578==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 1280 byte(s) in 10 object(s) allocated from:
    #0 in malloc
    #1 in load_record vulnerable.c:16
    #2 in main vulnerable.c:52

SUMMARY: AddressSanitizer: 1280 byte(s) leaked in 10 allocation(s).
```

1280 bytes is 10 calls times 128 bytes, allocated at line 16, called from line 52. That is why ASan belongs in CI: it turns a leak that would take weeks to notice into a loud, located failure at test time. It is a detector, not a production mitigation. For the descriptor half, the equivalent check is counting descriptors in a test, or running under `strace` and watching `open` calls without matching `close` calls.

### 3. Static analysis

A SAST rule for this class tracks a resource from acquisition to release, and flags any path where the resource is acquired and the function returns without releasing it, including error paths. The triage questions are the same as for the other writeups: is the leaking path reachable from untrusted input, can an attacker trigger it repeatedly, and what resource is exhausted? On your own code, `cppcheck` will flag a file handle that is not closed on all paths. The rule is simple to state, and that is why it is automatable.

## Impact and mitigations

Run the program as built (`make` does this):

| Build | Result |
|---|---|
| `./vulnerable 10` | `open file descriptors: 14`, one more open succeeded |
| `ulimit -n 64; ./vulnerable 100` | `open file descriptors: -1`, `one more open failed: Too many open files` |
| `./vulnerable_asan 10` | `1280 byte(s) leaked in 10 allocation(s)`, load_record vulnerable.c:16 |
| `ulimit -n 64; ./fixed 100` | `open file descriptors: 4`, one more open succeeded |
| `./fixed_asan 10` | Same as fixed, clean exit, no leak report |

The fixed count of 4 is 3 standard descriptors plus the 1 used to count them. The vulnerable count grows by 1 per failed record, so the time to exhaustion is the descriptor limit divided by the leak rate. With a 64-descriptor limit and one leaked record per request, the process is dead after about 60 requests. With the default 4096 limit on this machine, it takes about 4000. Either way, the failure is total: no new files, no new sockets, no new directories, and the error handling that needs to open a log file cannot do that either.

What changes the outcome:

- **ASan / LeakSanitizer:** detect the memory leak at runtime, in testing. They do not see file descriptors and do not ship in production.
- **Descriptor counting in tests:** open and close a resource on every path, including error paths, and assert the count returns to baseline. That is the test that would have caught this before merge.
- **Cleanup on every path:** the only fix that removes the class.

## The fix

`fixed.c` is the same loader, with cleanup on both error paths:

```diff
     char *buf = malloc(128);
     if (!buf) {
+        fclose(f);
         return -1;
     }
     if (fgets(buf, 128, f) == NULL) {
+        fclose(f);
+        free(buf);
         return -1;
     }
```

Why it works: every `return` in `load_record` now releases everything that was acquired before it. The `malloc` failure path closes `f`, and the parse failure path closes `f` and frees `buf`. The happy path is unchanged. Verified:

```bash
bash -c 'ulimit -n 64; ./fixed 100'
# records: 100 attempted, 100 failed
# open file descriptors: 4
# one more open succeeded

./fixed_asan 10
# same, no leak report, clean exit
```

The diff is small, and that is the risk. A third error path added later, without its own cleanup, reintroduces the bug. That is why the fix below matters more than this diff.

In C++, the better alternative is to avoid manual cleanup entirely: `std::ifstream` and `std::unique_ptr` release their resources when they go out of scope, on every path, including exceptions. In C, the equivalent is a single cleanup label at the end of the function, with every error path jumping to it. The tradeoff is the same in every case: cleanup must be tied to scope or to a single exit point, not repeated by hand on each path.

## Preventing the whole class

Stopping CWE-404 takes more than closing two handles in one function:

- **One exit point, or scope-based cleanup.** In C, use a `cleanup:` label at the end of the function and `goto cleanup` from every error path, with each resource released once there. In C++, use RAII types and never hold a raw owning pointer. If a function has more than one `return` after an acquisition, a reviewer should ask what is open at each one.
- **Test the error paths.** Most resource leaks live on error and cleanup paths, not the happy path. Write a test that triggers the error path in a loop and asserts the descriptor and allocation counts return to baseline. Fuzz those paths, run ASan in CI, and fail the build on any new leak.
- **A CI check that would have caught this before merge.** A SAST rule for unreleased resources, plus an ASan run in the test pipeline, with a failing gate on any new finding. The gate is what stops the bug coming back next month.
- **Treat a leak as a denial of service in triage.** A leak that needs 4000 requests to matter is still a leak, and an attacker who can trigger it repeatedly does not need to be fast. Ask how often the path can be triggered and what the limit is before deciding severity. The dbus case below is a file descriptor leak, and it denied service to every D-Bus client on the system.

## References

- MITRE CWE-404: Improper Resource Shutdown or Release: https://cwe.mitre.org/data/definitions/404.html
- MITRE CWE-772: Missing Release of Resource after Effective Lifetime: https://cwe.mitre.org/data/definitions/772.html
- MITRE CWE-401: Missing Release of Memory after Effective Lifetime: https://cwe.mitre.org/data/definitions/401.html
- Real-world example, same class: CVE-2020-12049, dbus: the D-Bus server leaked file descriptors when a message exceeded the per-message file descriptor limit. A local attacker could make a system service reach its file descriptor limit, denying service to subsequent D-Bus clients. The bug class is the same; the impact depends on what resource leaks and who can trigger the leaking path.
- Real-world example, same pattern: CVE-2026-98453, Linux kernel SMB client: `SMB2_open` returned on a create-context parsing failure without closing the handle it had just created, leaving the server-side handle open. The fix closes the handle on that error path.

## Reproduce it

```bash
make
./vulnerable 10
# records: 10 attempted, 10 failed
# open file descriptors: 14
bash -c 'ulimit -n 64; ./vulnerable 100'
# open file descriptors: -1
# one more open failed: Too many open files
./vulnerable_asan 10
# LeakSanitizer: 1280 byte(s) leaked in 10 allocation(s), load_record vulnerable.c:16
bash -c 'ulimit -n 64; ./fixed 100'
# open file descriptors: 4
# one more open succeeded
./fixed_asan 10
# same, ASan clean
```
