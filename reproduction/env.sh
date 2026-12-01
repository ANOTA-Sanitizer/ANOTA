# Source from a row's run.sh:  source ../../env.sh
# Settings shared by every row. Pre-set values win.
REPRO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The eBPF syscall daemon and its BPF object, built in ANOTA-interpreter/syscall-module (README.md).
: "${ANOTA_DAEMON:=$REPRO/../ANOTA-interpreter/syscall-module/target/release/syscall-tracepoint}"
: "${ANOTA_BPF:=$REPRO/../ANOTA-interpreter/syscall-module/target/bpfel-unknown-none/release/syscall-tracepoint}"
# Daemon sockets and logs. Keep the path short: a Unix socket path has at most 108 bytes.
: "${ANOTA_RUN_DIR:=/tmp/anota-run-$(id -u)}"

# The annotations use policy version 2: '*' within one path segment or host label, '**'
# recursive, numeric IP/CIDR, absolute PATH only.
ANOTA_POLICY_VERSION=2
