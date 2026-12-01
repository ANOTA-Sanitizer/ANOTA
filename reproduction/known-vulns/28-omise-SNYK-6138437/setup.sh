#!/usr/bin/env bash
# Table III row 28 (omise-python SNYK-PYTHON-OMISE-6138437, secret key logged) in a container:
# the vulnerable omise 0.11.0 in /work/venv, from the PyPI sdist. No anota.patch: omise is a client
# library, and the annotation is in the row's stand-in application shop.py, which poc.py drives.
# Dependency versions are pinned; HTTP is mocked by poc.py.
set -euo pipefail
mkdir -p /work/dl /work/src
python3.10 -m pip download -q --no-deps --no-binary :all: omise==0.11.0 -d /work/dl
tar xzf /work/dl/omise-0.11.0.tar.gz -C /work/src
PINS=("requests==2.34.2" "urllib3==2.8.0" "certifi==2026.10.23" "charset-normalizer==3.5.2"
      "idna==3.20" "packaging==26.3")
V=/work/venv
python3.10 -m venv "$V"
"$V/bin/pip" -q install -U -c /anota-docker/bootstrap-pins.txt -c /anota-docker/bootstrap-packaging.txt pip setuptools wheel
"$V/bin/pip" -q install "/work/src/omise-0.11.0" "${PINS[@]}"
/work/venv/bin/python -c "import omise, omise.version as v; print('vulnerable omise', v.__VERSION__)"
grep -q "logger.debug('Authorization: %s', self.api_key)" /work/venv/lib/python3.10/site-packages/omise/request.py
echo "setup ok"
