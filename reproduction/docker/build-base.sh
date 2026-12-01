#!/usr/bin/env bash
# Build the base image "anota-base:latest": Ubuntu 24.04 + the ANOTA interpreter in /opt/anota.
#
# usage: reproduction/docker/build-base.sh
#
# The interpreter is built from this release's ANOTA-interpreter/ folder (mounted read-only; the
# build runs out of tree, so the folder must not hold an in-tree build), in a throwaway container,
# and the result is saved with `docker commit`. No `docker build` is used, so nothing is left in
# the daemon's shared build cache. The samples (ANOTA-interpreter/samples/run_samples.sh) run
# inside the image with its interpreter as the acceptance test before it is tagged.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/../env.sh"
source "$HERE/lib.sh"
SRC="$(cd "$HERE/../../ANOTA-interpreter" && pwd)"
NAME=anota-base-build
anota_docker rm -f $NAME >/dev/null 2>&1 || true
anota_docker run --name $NAME -e ANOTA_BUILD_JOBS="${ANOTA_BUILD_JOBS:-32}" \
    -v "$SRC":/src/ANOTA-interpreter:ro -v "$HERE":/anota-docker:ro ubuntu:24.04 bash /anota-docker/base/setup.sh
anota_docker commit -c 'ENV PATH=/opt/anota/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
    -c 'WORKDIR /work' -c 'CMD ["bash"]' $NAME anota-base:build >/dev/null
anota_docker rm -f $NAME >/dev/null
# acceptance: every sample behaves as expected with the image's interpreter
anota_docker run --rm --name anota-base-accept -v "$SRC":/src/ANOTA-interpreter:ro anota-base:build \
    bash /src/ANOTA-interpreter/samples/run_samples.sh /opt/anota/bin/python3.10 | tail -1
anota_docker tag anota-base:build anota-base:latest
anota_docker rmi anota-base:build >/dev/null
echo "built anota-base:latest"
