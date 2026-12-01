#!/usr/bin/env bash
# Row 08 (gradio SNYK-6141123), in-process backend: poc.py -> result.log.
cd "$(dirname "$0")"
source ../../env.sh
source ../../docker/lib.sh
source ../../docker/t3-lib.sh
trap t3_end EXIT
t3_begin 08-gradio "$PWD" noebpf || exit 1
t3_poc /work/venv/bin/python poc.py | tee result.log
