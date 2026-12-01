# ANOTA interpreter

ANOTA is CPython 3.10.13 with four annotation primitives for finding business-logic
vulnerabilities at run time ("Anota: Identifying Business Logic Vulnerabilities via
Annotation-Based Sanitization", NDSS 2026). A developer states what a piece of code must not do;
the interpreter reports every execution that breaks the annotation:

- `ANOTA_EXECUTION`: a program point that must not be reached (under a condition);
- `ANOTA_WATCH`: which reads, writes and calls of an object are allowed;
- `ANOTA_TAINT`: data that must not reach a sink unless it passed a sanitizer;
- `ANOTA_SYSCALL`: the files, programs and network addresses a region may use.

The annotations are builtins; no import is needed. `syscall-module/` holds an optional eBPF
daemon that applies `ANOTA_SYSCALL` rules to native code and child processes as well.

## Build

```bash
sudo apt install build-essential libbz2-dev libffi-dev libgdbm-dev liblzma-dev \
    libncursesw5-dev libreadline-dev libsqlite3-dev libssl-dev tk-dev uuid-dev zlib1g-dev
./configure --with-ensurepip=install     # optional: --prefix=DIR, then make install
make -j"$(nproc)"
samples/run_samples.sh ./python
```

An out-of-tree build works the same way (run `configure` from an empty directory). The
interpreter keeps CPython's object layout, so binary wheels from PyPI work.

## Annotations

### Handles, `CLEAR` and `with`

Every `ALLOW`, `BLOCK` and `ANOTA_TAINT` call installs one annotation and returns its handle.

```python
rule = ANOTA_SYSCALL.READ.BLOCK(PATH="/etc/")            # statement form: annotate ...
load_settings()
CLEAR(rule)                                              # ... and remove it afterwards

CLEAR(ANOTA_SYSCALL.READ.BLOCK(PATH="/etc/"))            # the same, restating the annotation

with ANOTA_SYSCALL.FILE.ALLOW(PATH=static_dir + "/"):    # removed when the block ends
    send_file(name)

ANOTA_SYSCALL.NETWORK.CLEAR()                            # every rule of one scope
CLEAR()                                                  # every annotation
```

`CLEAR` is also available as `ANOTA_CLEAR`, and a handle has `.clear()` and `.active`.

### `ANOTA_EXECUTION`

```python
ANOTA_EXECUTION.BLOCK(user.type != "admin")     # violation if the condition is true
ANOTA_EXECUTION.BLOCK()                         # violation whenever this line runs
ANOTA_EXECUTION.REQUIRE(user.is_admin)          # violation if the condition is false
```

All three take an optional `msg=`.

### `ANOTA_WATCH`

```python
ANOTA_WATCH.ALLOW(admin_data, "r")                       # reads only: writes are violations
ANOTA_WATCH.BLOCK(admin_api, "x")                        # calling it is a violation
ANOTA_WATCH.BLOCK(account, "W", member=ANOTA_WATCH.ATTR("balance"))
ANOTA_WATCH.BLOCK(ANOTA_WATCH.INSTANCES(User, member=ANOTA_WATCH.ATTR("email")), "R",
                  when=lambda user: user.id != session["user_id"])
ANOTA_WATCH.CON(passwd_cmp, fixed_args, random_args)    # timing side channel test
ANOTA_WATCH.CLEAR(target)
ANOTA_WATCH.CLEAR_ALL()
```

- Modes are `R`, `W` and `X`, in any combination and case.
- Selectors: an object, `ATTR(obj, "name")`, `ITEM(container, key)`, `CELL(function, "var")`,
  `CODE_SLOT(function, "var")`, `FRAME_SLOT(frame, "var")`. `member=ATTR("name")` or
  `member=ITEM(key)` selects a member of the target.
- `INSTANCES(T, member=...)` covers every instance of class `T`, including those created later.
- `when=f` (BLOCK only) reports an access only when `f(obj)` is true. `obj` is the instance, the
  owner of the attribute or the container of the item.
- `CON(callable, fixed_args, random_args, number_measurements=5000, threshold=4.5)` calls the
  callable alternately with the two argument tuples and reports a violation if its timing depends
  on which one it got.

### `ANOTA_TAINT`

```python
ANOTA_TAINT(pwd, sanitization=[hash], Sink=[print])
ANOTA_TAINT(get_credential, Sink=[print])              # the function's results are sources
ANOTA_TAINT(result, Sink=[print], deep=True)           # every str/bytes value inside result
ANOTA_TAINT(ANOTA_TAINT.ENVIRON, Sink=[eval, exec])    # environment values the process inherited
ANOTA_TAINT(os.environ, Sink=[eval, exec])             # every value read through os.environ
ANOTA_TAINT.IS_TAINTED(obj)
ANOTA_TAINT.CLEAR(obj)
ANOTA_TAINT.CLEAR_ALL()
```

- Taint follows values through operations, formatting, containers and function results. A sanitizer
  clears it from its result.
- Without `Sink=`, the sinks are `print`, `write` and `writelines`.
- `deep=True` makes every non-empty `str`, `bytes` and `bytearray` inside a dict, list, tuple or
  set a source; the container itself is not one.
- `ANOTA_TAINT.ENVIRON` makes the environment values the process started with sources. Values the
  program writes into `os.environ` itself are not sources.
- A singleton or an interned string (such as the literal `"token"`) stands for unrelated values,
  so it is not tainted: the annotation is logged and ignored.

### `ANOTA_SYSCALL`

```python
ANOTA_SYSCALL.BLOCK("execve", "execveat")                   # syscalls by name
ANOTA_SYSCALL.READ.BLOCK(PATH="/etc/")                      # a directory ends in "/"
ANOTA_SYSCALL.EXECVE.ALLOW(PATH="/bin/ls")                  # anything else is a violation
ANOTA_SYSCALL.READ.BLOCK(BASENAME="*.pem", ICASE=True)
ANOTA_SYSCALL.READ.BLOCK.BASENAME("*.pem", "*.key")         # field-call form
ANOTA_SYSCALL.WRITE.BLOCK(PATH="/run/key", MODE_ANY=0o077)  # only when these mode bits are requested
ANOTA_SYSCALL.NETWORK.BLOCK.SCHEME("file", "php")           # URLs opened by urllib and http.client
ANOTA_SYSCALL.NETWORK.BLOCK(HOST=["video.example"])
ANOTA_SYSCALL.NETWORK.BLOCK(IP=ANOTA_SYSCALL.INTERNAL)      # loopback, private and link-local addresses
ANOTA_SYSCALL.CONNECT.BLOCK(IP="10.0.0.0/8")
ANOTA_SYSCALL.SOCKET.BLOCK(PROTOCOL="UDP")
ANOTA_SYSCALL.TOCTOU.BLOCK(PATH="/srv/uploads/")            # eBPF daemon only
```

- A scope is a syscall name (`OPENAT`, `EXECVE`, `CONNECT`, ...) or a group: `FILE`, `OPEN`,
  `READ`, `WRITE`, `NETWORK`, `URL`.
- The fields are `PATH`, `BASENAME`, `DOMAIN`, `IP`, `PROTOCOL`, `SCHEME` and `HOST`, one per call.
  A list value gives alternatives.
- A matching `BLOCK` is a violation. If a scope has `ALLOW` rules, a target must match one of them.
- `ANOTA_POLICY_VERSION=1` (default): `*` in a path also matches `/`, and `IP` is compared as text.
  With `2`: `*` stays within one path segment, `**` matches any number of segments, `IP` takes
  addresses and CIDRs, and a `PATH` must be absolute.
- Without the daemon, rules are checked in-process, in the interpreter's file, process, socket and
  URL functions.

## Violations

By default a violation is reported and the program continues. The report is one line on stderr:

```
ANOTA_SYSCALL violation: READ OPEN PATH /etc/passwd (target blocked)
```

With `raise`, the operation fails with `AnotaViolation` (a `RuntimeError`) before it takes effect.
With `abort`, the process aborts after the report.

## Run-time options

Environment variables, read at start-up:

| Variable | Meaning |
|---|---|
| `ANOTA_ON_VIOLATION` | `log` (default), `raise` or `abort` |
| `ANOTA_ON_VIOLATION_<KIND>` | the same for one kind: `TAINT`, `WATCH`, `EXECUTION`, `SYSCALL`, `URL` |
| `ANOTA_REPORT_FILE` | also append one JSON record per violation to this file |
| `ANOTA_REPORT_PREVIEW=1` | add the first 32 characters of a `str`/`bytes` value to reports |
| `ANOTA_TAINT_TRACE=1` | print every taint propagation step |
| `ANOTA_TAINT_MODE` | `explicit` (default): explicit data flow; `implicit`: every argument flows into every result |
| `ANOTA_TAINT_FIELD_DEPTH` | object-field depth checked at named sinks (default 2, 0 = off) |
| `ANOTA_TAINT_WALK_LIMIT` | references examined per container walk (default 1000000) |
| `ANOTA_ANNOTATION_ERRORS=raise` | raise on an annotation that cannot be installed (default: log it and ignore it) |
| `ANOTA_COMPAT=1` | `ANOTA_EXECUTION.BLOCK(cond)` reports when `cond` is false, with a `DeprecationWarning` |
| `ANOTA_POLICY_VERSION` | `ANOTA_SYSCALL` pattern semantics, `1` (default) or `2` |
| `ANOTA_SYSCALL_IGNORE_IMPORTS=1` | path rules skip the file reads of the import system |
| `ANOTA_SYSCALL_BACKEND=ebpf` | send `ANOTA_SYSCALL` rules to the eBPF daemon |
| `ANOTA_SYSCALL_SOCKET` | daemon socket (default `/tmp/anota_syscall.sock`) |
| `ANOTA_TOCTOU_SENSITIVE` | eBPF: files written with tainted data get TOCTOU checks (`1`, `check-then-use`, `create-then-restrict`) |
| `ANOTA_BUILTIN_RULES` | eBPF: built-in rules for the whole session (`create-then-restrict`, `lost-race`) |
| `ANOTA_DFSAN_CLANG`, `ANOTA_DFSAN_RUNTIME`, `ANOTA_DFSAN_EMBEDDED_RUNTIME` | building C extensions with DataFlowSanitizer (`Lib/anota_native.py`) |

At run time, `ANOTA_CONFIG(...)` changes the same settings and returns the effective
configuration as a dict. Its keywords are `on_violation`, `per_kind` (e.g. `{"TAINT": "raise"}`),
`report_file`, `trace`, `toctou_sensitive`, `builtin_rules` and `syscall_ignore_imports`.

## eBPF daemon

The daemon in `syscall-module/` observes the syscalls of the annotated process, its threads and
its children in the kernel. Build and start it as described in
[syscall-module/README.md](syscall-module/README.md), then run the application with:

```bash
ANOTA_SYSCALL_BACKEND=ebpf ./python app.py
```

`ANOTA_SYSCALL_SIGNAL_START()` and `ANOTA_SYSCALL_SIGNAL_STOP()` start and stop monitoring from
inside a program instead.

## Samples

`samples/` holds the paper's annotation examples as small programs. Each one runs with
`on_violation="raise"` and prints `violation` or `ok` per step:

| Sample | Shows |
|---|---|
| `execution.py` | `EXECUTION.BLOCK(cond)`, `EXECUTION.BLOCK()` |
| `watch.py` | `WATCH.ALLOW(.., 'r')`, `WATCH.BLOCK(.., 'x')`, `INSTANCES`, `with`, `WATCH.CON` |
| `watch_when.py` | `WATCH.BLOCK(..., when=...)` |
| `taint.py` | sources, sanitizers, sinks, a source function, the default sinks |
| `taint_deep.py` | `ANOTA_TAINT(..., deep=True)` |
| `taint_environ.py` | `ANOTA_TAINT(ANOTA_TAINT.ENVIRON, ...)` |
| `syscall.py` | exec, path, glob and basename rules, `with`, `CLEAR`, `NETWORK.CLEAR()` |
| `syscall_internal.py` | `NETWORK.BLOCK(IP=ANOTA_SYSCALL.INTERNAL)` |
| `url_opener.py` | `NETWORK.BLOCK.SCHEME/HOST` on a URL filter that can be bypassed |

`samples/run_samples.sh [PYTHON]` runs them all and checks every outcome.
