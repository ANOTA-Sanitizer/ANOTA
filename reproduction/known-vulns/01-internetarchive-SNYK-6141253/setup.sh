#!/usr/bin/env bash
# Table III row 01 (internetarchive SNYK-PYTHON-INTERNETARCHIVE-6141253, CWE-362) in a container.
# The vulnerable internetarchive 3.0.2 (< 3.1.0) -> /work/venv, installed from the PyPI sdist with
# the row's anota.patch (ANOTA_SYSCALL.TOCTOU.BLOCK(PATH=<destdir>) at the start of
# File.download()). The dependencies are pinned.
set -euo pipefail
DEPS="certifi==2026.10.23 charset-normalizer==3.5.2 docopt==0.6.2 idna==3.20 jsonpatch==1.41
      jsonpointer==3.8 packaging==26.3 requests==2.34.2 schema==0.7.8 tqdm==4.70.1 urllib3==2.8.0"
mkdir -p /work/src
V=/work/venv
python3.10 -m venv "$V"
"$V/bin/pip" -q install -U -c /anota-docker/bootstrap-pins.txt -c /anota-docker/bootstrap-packaging.txt pip setuptools wheel
"$V/bin/pip" -q download --no-deps --no-binary :all: "internetarchive==3.0.2" -d /work/src
tar xzf "/work/src/internetarchive-3.0.2.tar.gz" -C /work/src
patch -p1 -d "/work/src/internetarchive-3.0.2" < /row/anota.patch
"$V/bin/pip" -q install $DEPS "/work/src/internetarchive-3.0.2"
SP=$("$V/bin/python" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
grep -qF 'ANOTA_SYSCALL.TOCTOU.BLOCK(PATH=os.path.abspath(destdir or "."))' "$SP/internetarchive/files.py"
/work/venv/bin/python -c "import internetarchive as ia; print('vulnerable internetarchive', ia.__version__)"
