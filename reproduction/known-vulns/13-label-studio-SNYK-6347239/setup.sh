#!/usr/bin/env bash
# Table III row 13 (label-studio SNYK-6347239) in a container: label-studio 1.7.3 (< 1.8.0, vulnerable)
# -> /work/venv, with this row's annotation. The packages are row 06's pinned 1.7.3 set
# (../06-label-studio-CVE-2023-47116/requirements.txt; see the notes in that row's setup.sh),
# installed with --no-deps.
set -euo pipefail
python3.10 -m venv /work/venv
PIP="/work/venv/bin/pip -q"
$PIP install -U -c /anota-docker/bootstrap-pins.txt -c /anota-docker/bootstrap-packaging.txt pip setuptools wheel
$PIP install --no-deps --only-binary label-studio,label-studio-converter \
     -r /apps/06-label-studio-CVE-2023-47116/requirements.txt
SP=$(/work/venv/bin/python -c "import site; print(site.getsitepackages()[0])")
patch -p1 -F0 -d "$SP" < /row/anota.patch
F="$SP/label_studio/data_import/uploader.py"
# the statement form: the rule line before label-studio's own store lines, CLEAR(rule) after them
grep -qxF '    rule = ANOTA_SYSCALL.WRITE.BLOCK(PATH=os.path.join(settings.MEDIA_ROOT, settings.UPLOAD_DIR) + "/**")' "$F"
grep -qxF '    CLEAR(rule)' "$F"
if grep -q 'with ANOTA_SYSCALL' "$F"; then echo "unexpected with-block form of the annotation in $F" >&2; exit 1; fi
echo "annotated function as installed ($F):"; nl -ba "$F" | sed -n '/\tdef create_file_upload(/,/\t    return instance$/p'
/work/venv/bin/python -c "import label_studio, django, pandas, lxml, psycopg2; from cryptography.fernet import Fernet; print('label-studio', label_studio.__version__, 'ok')"
/work/venv/bin/pip check || true   # informational
echo "setup ok"
