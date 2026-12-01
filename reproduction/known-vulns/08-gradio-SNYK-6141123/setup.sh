#!/usr/bin/env bash
# Table III row 08 (gradio SNYK-6141123) in a container: gradio 4.9.1 (last release before the
# 4.10.0 fix) with every package at a pinned version (constraints.txt), anota.patch installed into
# site-packages.
set -euo pipefail
python3.10 -m venv /work/venv
PIP="/work/venv/bin/pip -q"
C=/row/constraints.txt
# constrained too: wheel pulls in packaging, which must stay at the pinned version
$PIP install -U -c /anota-docker/bootstrap-pins.txt -c "$C" pip setuptools wheel
# gradio 4.x needs pydantic 2 (pydantic-core), orjson and, via jsonschema, rpds-py: PyO3
# extensions, pinned to releases of the gradio 4.9 era (pyo3-ffi 0.20.0). The interpreter has the
# stock object ABI (label side table), so their PyPI wheels are used.
$PIP install -c "$C" --no-deps pydantic-core==2.14.6 rpds-py==0.16.2 orjson==3.9.10
# gradio / gradio-client are pure-Python wheels that ship the pre-built frontend (the sdist
# would require the JS toolchain).
PINS="gradio==4.9.1 gradio-client==0.7.3 pydantic==2.5.3 pydantic-core==2.14.6 orjson==3.9.10 rpds-py==0.16.2
      fastapi==0.108.0 starlette==0.32.0.post1 httpx==0.26.0 huggingface-hub==0.20.1 uvicorn==0.25.0
      altair==5.2.0 jsonschema==4.20.0 pandas==2.1.4 matplotlib==3.8.2 pillow==10.1.0 numpy==1.26.4
      typer==0.9.0 websockets==11.0.3"
$PIP install -c "$C" --only-binary gradio,gradio-client,ninja,cmake,patchelf,maturin $PINS
# the gradio 4.9.1 wheel, for reading the vulnerable source
mkdir -p /work/src
$PIP download --no-deps --only-binary :all: -d /work/src gradio==4.9.1
SP=$(/work/venv/bin/python -c "import site; print(site.getsitepackages()[0])")
patch -p1 -d "$SP" < /row/anota.patch
grep -q 'with ANOTA_SYSCALL.NETWORK.BLOCK(IP=ANOTA_SYSCALL.INTERNAL):' "$SP/gradio/routes.py"
/work/venv/bin/python -c "import pydantic_core, rpds, orjson; orjson.dumps(orjson.Fragment(b'1'))"
GRADIO_ANALYTICS_ENABLED=False /work/venv/bin/python -c "import gradio, gradio.routes"
echo "setup ok"
