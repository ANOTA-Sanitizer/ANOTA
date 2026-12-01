#!/usr/bin/env bash
# Row 28 (omise SNYK-6138437), in-process backend: poc.py (drives the stand-in shop.py, which
# carries the annotation) -> result.log.
cd "$(dirname "$0")"
source ../../env.sh
source ../../docker/lib.sh
source ../../docker/t3-lib.sh
trap t3_end EXIT
t3_begin 28-omise "$PWD" noebpf || exit 1
t3_poc /work/venv/bin/python -W ignore poc.py | tee result.log
