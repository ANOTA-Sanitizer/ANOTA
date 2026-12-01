#!/usr/bin/env bash
# Row 10 (xtts-api-server SNYK-6398416), eBPF backend: poc.py -> result.log. The engine option
# ANOTA_SYSCALL_IGNORE_IMPORTS=1 keeps the import system's own reads (lazy imports during the first
# request) out of the annotation's read allow list.
cd "$(dirname "$0")"
source ../../env.sh
source ../../docker/lib.sh
source ../../docker/t3-lib.sh
trap t3_end EXIT
t3_begin 10-xtts "$PWD" || exit 1
t3_poc env ANOTA_SYSCALL_IGNORE_IMPORTS=1 /work/venv/bin/python poc.py | tee result.log
