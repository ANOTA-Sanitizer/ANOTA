#!/usr/bin/env bash
# Row 01 (internetarchive SNYK-6141253), eBPF backend: poc.py -> result.log.
cd "$(dirname "$0")"
source ../../env.sh
source ../../docker/lib.sh
source ../../docker/t3-lib.sh
trap t3_end EXIT
t3_begin 01-internetarchive "$PWD" || exit 1
t3_poc /work/venv/bin/python poc.py | tee result.log
