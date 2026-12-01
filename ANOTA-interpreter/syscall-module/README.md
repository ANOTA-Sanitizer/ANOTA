# syscall-tracepoint

The eBPF daemon for `ANOTA_SYSCALL`. The interpreter sends its rules over a Unix socket; the daemon
checks the syscalls of the annotated process, its threads and its child processes in the kernel,
native code included, and prints each violation on its own stderr.

## Requirements

- Linux x86_64, kernel 5.8 or later, root to load the eBPF program.
- Rust stable for the daemon.
- For the eBPF program: Rust nightly with `rust-src`, and
  [bpf-linker](https://github.com/aya-rs/bpf-linker):

  ```bash
  rustup toolchain install nightly --profile minimal --component rust-src
  cargo install bpf-linker
  ```

## Build

From `syscall-module/`:

```bash
cargo xtask build-ebpf --release                       # target/bpfel-unknown-none/release/syscall-tracepoint
cargo build --locked --release -p syscall-tracepoint   # target/release/syscall-tracepoint
```

## Run

```bash
sudo target/release/syscall-tracepoint \
    --bpf target/bpfel-unknown-none/release/syscall-tracepoint \
    --socket /tmp/anota_syscall.sock
```

Then start the annotated program with the ANOTA interpreter:

```bash
ANOTA_SYSCALL_BACKEND=ebpf python app.py
```

or call `ANOTA_SYSCALL_SIGNAL_START()` in the program. A different socket path is passed to the
interpreter in `ANOTA_SYSCALL_SOCKET`.

Options:

| Option | Meaning |
|---|---|
| `--bpf PATH` | the eBPF object |
| `--socket PATH` | control socket (default `$ANOTA_SYSCALL_SOCKET`, else `/tmp/anota_syscall.sock`) |
| `--uid UID` | the user whose interpreters may connect (default `$SUDO_UID`) |
| `--ring-bytes N` | kernel event ring size, a power of two (default 64 MiB) |
| `--control-only` | no kernel capture, only the control socket (also `ANOTA_SYSCALL_SKIP_EBPF=1`) |

`ANOTA_SYSCALL_TRACE=1` prints every event the daemon evaluates.

## Tests

```bash
cargo test --locked --release -p syscall-tracepoint
```
