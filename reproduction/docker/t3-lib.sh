# Source after ../env.sh and lib.sh. Helpers for the rows of known-vulns/ (Table III).
#   t3_begin <name> <row-dir> [noebpf] : start the eBPF daemon (host) and a container joined to it,
#                                        then install the application; noebpf: in-process only
#   t3_in <command...>                 : run in the container, cwd /row, 10-min limit, output merged,
#                                        followed by a line "[exit=N]"
#   t3_poc <command...>                : run the PoC in the container like t3_in (without the exit
#                                        line); on the eBPF backend, then the daemon's reports for it
#   t3_end                             : remove the container and stop the daemon
# ANOTA_DOCKER_KEEP=1 keeps the container for debugging.
t3_begin() {
  T3_NAME="t3-$1"; T3_EBPF=1; [ "${3:-}" = noebpf ] && T3_EBPF=0
  local opts=()
  if [ "$T3_EBPF" = 1 ]; then
    anota_ebpf_start "$T3_NAME" >/dev/null || { echo "eBPF daemon failed" >&2; return 1; }
    read -r -a opts <<<"$(anota_container_ebpf_opts)"
  fi
  opts+=(-v "$REPRO/known-vulns":/apps:ro)                     # other rows' files (a patch two rows share)
  { anota_container_up "$T3_NAME" "$2" "${opts[@]}" && anota_container_setup "$T3_NAME" "$2"; } ||
    { anota_container_down "$T3_NAME"; [ "$T3_EBPF" = 1 ] && anota_ebpf_stop; return 1; }
}
t3_in() { anota_container_exec "$T3_NAME" timeout -s KILL 600 env -C /row "$@" 2>&1; echo "[exit=$?]"; }
t3_poc() {
  local off=0
  [ "$T3_EBPF" = 1 ] && off=$(stat -c %s "$ANOTA_EBPF_LOG")
  anota_container_exec "$T3_NAME" timeout -s KILL 600 env -C /row PYTHONUNBUFFERED=1 "$@" 2>&1
  [ "$T3_EBPF" = 1 ] || return 0
  sleep 2   # the daemon reports asynchronously
  tail -c +$((off + 1)) "$ANOTA_EBPF_LOG" | grep -a -E '^ANOTA_SYSCALL (violation|incomplete|session end)' | cut -c1-400
}
t3_end() { [ "${ANOTA_DOCKER_KEEP:-0}" = 1 ] || anota_container_down "$T3_NAME"; [ "${T3_EBPF:-1}" = 1 ] && anota_ebpf_stop; return 0; }
