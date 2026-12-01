#!/usr/bin/env bash
# Table III row 10 (xtts-api-server SNYK-6398416, directory traversal) in a container.
# The real vulnerable server (xtts-api-server 0.8.4, fix landed in 0.8.5) runs on the real
# FastAPI/uvicorn stack; its /sample/ handler is the vulnerable path. The coqui TTS model stack
# (torch + multi-GB weights + a GPU) is off that path and cannot run here, so model loading is
# stubbed by the row's xtts_stubs.py.
set -euo pipefail
python3.10 -m venv /work/venv
PIP="/work/venv/bin/pip -q"
$PIP install -U -c /anota-docker/bootstrap-pins.txt -c /anota-docker/bootstrap-packaging.txt pip setuptools wheel
$PIP install "fastapi==0.109.0" "pydantic<2" "uvicorn==0.27.0" "loguru" "requests==2.31.0" \
             "tqdm" "packaging" "python-dotenv" "httpx==0.27.0"
mkdir -p /work/src
URL=$(/work/venv/bin/python - <<'PY'
import json, urllib.request
d = json.load(urllib.request.urlopen("https://pypi.org/pypi/xtts-api-server/0.8.4/json"))
print([u["url"] for u in d["urls"] if u["packagetype"] == "sdist"][0])
PY
)
curl -sfL "$URL" | tar xz -C /work/src
patch -p1 -d /work/src/xtts_api_server-0.8.4 < /row/anota.patch
$PIP install --no-deps --force-reinstall /work/src/xtts_api_server-0.8.4
# server.py imports the TTS model stack at top level; that stack is stubbed at run time by the
# row's xtts_stubs.py (off the vulnerable path). Verify the real FastAPI stack and the patched file.
/work/venv/bin/python -c 'import fastapi, uvicorn; print("fastapi", fastapi.__version__, "ok")'
grep -q 'ANOTA_SYSCALL' /work/venv/lib/python3.10/site-packages/xtts_api_server/server.py && echo "xtts server patched ok"
