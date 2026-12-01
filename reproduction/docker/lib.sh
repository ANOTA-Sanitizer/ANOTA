# Source after ../env.sh. Helpers to run an application with the ANOTA interpreter in a Docker
# container. Everything created here is named anota-*; nothing else on the Docker daemon is touched.
ANOTA_DOCKER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Set ANOTA_DOCKER=docker if your account may use Docker without sudo.
: "${ANOTA_DOCKER:=sudo -n docker}"
: "${ANOTA_BASE_IMAGE:=anota-base:latest}"

anota_docker() { $ANOTA_DOCKER "$@"; }

# ANOTA's violation response is its default, log: the program goes on and the report goes to stderr.
ANOTA_DOCKER_ENV=(-e ANOTA_POLICY_VERSION="$ANOTA_POLICY_VERSION"
                  -e HOME=/work/home -e PIP_DISABLE_PIP_VERSION_CHECK=1 -e PYTHONDONTWRITEBYTECODE=1
                  -e OPENBLAS_NUM_THREADS=1 -e OMP_NUM_THREADS=1 -e MKL_NUM_THREADS=1)

# anota_container_up <name> <row-dir> [docker-run options...]
#   Starts the idle container anota-<name> from the base image, running as the calling user,
#   with <row-dir> mounted read-write at /row (PoC, patches, setup scripts, logs) and this
#   folder read-only at /anota-docker. ANOTA_PIP_CACHE=<dir> (optional) is mounted as pip's cache.
anota_container_up() {
  local name="anota-$1" row cache=(); row="$(cd "$2" && pwd)"; shift 2
  if [ -n "${ANOTA_PIP_CACHE:-}" ]; then
    mkdir -p "$ANOTA_PIP_CACHE" && cache=(-v "$ANOTA_PIP_CACHE":/pipcache -e PIP_CACHE_DIR=/pipcache)
  fi
  anota_docker rm -f "$name" >/dev/null 2>&1
  anota_docker run -d --name "$name" --user "$(id -u):$(id -g)" "${ANOTA_DOCKER_ENV[@]}" "${cache[@]}" \
      -v "$row":/row -v "$ANOTA_DOCKER_DIR":/anota-docker:ro "$@" \
      "$ANOTA_BASE_IMAGE" sleep infinity >/dev/null
}

# Options for a container whose interpreter is monitored by the eBPF daemon running on the host
# (start it first with anota_ebpf_start):
#   --pid=host   the daemon sees host PIDs; in a PID namespace of its own the interpreter would
#                announce a PID the daemon never observes
#   socket dir   mounted at the same path, so ANOTA_SYSCALL_SOCKET means the same on both sides
anota_container_ebpf_opts() {
  : "${ANOTA_SYSCALL_SOCKET:?start the eBPF daemon first (anota_ebpf_start)}"
  local dir; dir="$(dirname "$ANOTA_SYSCALL_SOCKET")"
  echo --pid=host -v "$dir":"$dir" -e ANOTA_SYSCALL_SOCKET="$ANOTA_SYSCALL_SOCKET" -e ANOTA_SYSCALL_BACKEND=ebpf
}

anota_container_exec() { local name="anota-$1"; shift; anota_docker exec "$name" "$@"; }        # as the user
anota_container_root() { local name="anota-$1"; shift; anota_docker exec -u 0 "$name" "$@"; }   # as root
# Remove the container and with it the installed application (the base image stays).
anota_container_down() { anota_docker rm -f "anota-$1" >/dev/null 2>&1; }

# anota_container_setup <name> <row-dir>: run the row's setup-root.sh (optional, as root) and
# setup.sh (as the user) in the container; the output goes to docker-setup.log in the row folder,
# the installed packages to pip-freeze.txt (if /work/venv exists).
anota_container_setup() {
  local name="$1" row="$2" rc=0
  if [ -f "$row/setup-root.sh" ]; then
    anota_container_root "$name" bash /row/setup-root.sh || return 1
  fi
  anota_container_exec "$name" bash -c "mkdir -p /work/home && bash /row/setup.sh > /row/docker-setup.log 2>&1" || rc=$?
  anota_container_exec "$name" bash -c '[ -x /work/venv/bin/pip ] && /work/venv/bin/pip freeze > /row/pip-freeze.txt 2>/dev/null; true'
  [ $rc = 0 ] || { echo "docker setup of $name failed (see docker-setup.log in the row folder)" >&2; return 1; }
}

# eBPF syscall daemon on the host (needs sudo; one daemon per row, with its own socket).
# anota_ebpf_start <name>: sets ANOTA_SYSCALL_SOCKET and ANOTA_EBPF_LOG.
# ANOTA_EBPF_RING_BYTES (a power of two, default 256 MiB): the kernel event ring. A session that
# loses events is reported "incomplete", never clean.
anota_ebpf_start() {
  local name="$1"
  export ANOTA_SYSCALL_SOCKET=$ANOTA_RUN_DIR/$name.sock
  export ANOTA_EBPF_LOG=$ANOTA_RUN_DIR/$name.daemon.log
  mkdir -p "$ANOTA_RUN_DIR"; rm -f "$ANOTA_SYSCALL_SOCKET"
  sudo -n "$ANOTA_DAEMON" --bpf "$ANOTA_BPF" --socket "$ANOTA_SYSCALL_SOCKET" --uid "$(id -u)" \
    --ring-bytes "${ANOTA_EBPF_RING_BYTES:-268435456}" > "$ANOTA_EBPF_LOG" 2>&1 &
  for _ in $(seq 1 30); do [ -S "$ANOTA_SYSCALL_SOCKET" ] && return 0; sleep 1; done
  echo "eBPF daemon failed to start; see $ANOTA_EBPF_LOG" >&2; return 1
}
anota_ebpf_stop() {
  [ -n "${ANOTA_SYSCALL_SOCKET:-}" ] && sudo -n pkill -f -- "--socket $ANOTA_SYSCALL_SOCKET"
  sleep 1
}
