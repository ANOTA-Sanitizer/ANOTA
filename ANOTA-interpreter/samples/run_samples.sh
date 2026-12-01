#!/bin/bash
# usage: samples/run_samples.sh [PYTHON]    (default: the in-tree build, ./python)
here=$(cd "$(dirname "$0")" && pwd)
python=${1:-$here/../python}
case $python in */*) python=$(cd "$(dirname "$python")" && pwd)/$(basename "$python") ;; esac
unset $(compgen -e | grep '^ANOTA_')
export PYTHONDONTWRITEBYTECODE=1
cd "$here" || exit 1
err=$(mktemp)
trap 'rm -f "$err"' EXIT
failed=0
for sample in execution.py watch.py watch_when.py taint.py taint_deep.py taint_environ.py \
              syscall.py syscall_internal.py url_opener.py; do
    echo "== $sample"
    if ! "$python" -u "$sample" 2>"$err"; then
        failed=$((failed + 1))
        cat "$err"
    fi
done
if [ "$failed" -ne 0 ]; then
    echo "$failed sample(s) did not behave as expected"
    exit 1
fi
echo "All samples behave as expected."
