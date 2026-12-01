#!/usr/bin/env bash
# Row 13 (label-studio SNYK-6347239), eBPF backend: poc.py -> result.log.
cd "$(dirname "$0")"
source ../../env.sh
source ../../docker/lib.sh
source ../../docker/t3-lib.sh
trap t3_end EXIT
t3_begin 13-label-studio "$PWD" || exit 1
t3_poc /work/venv/bin/python poc.py | tee result.log
