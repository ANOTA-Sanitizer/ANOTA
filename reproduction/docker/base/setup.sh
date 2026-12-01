#!/usr/bin/env bash
# Runs INSIDE an ubuntu:24.04 container, as root (started by ../build-base.sh).
# Builds the ANOTA interpreter from the source tree mounted read-only at /src
# and installs it under /opt/anota. Nothing else is added to the image except
# the compiler and the libraries applications commonly need to build wheels.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    build-essential pkg-config ca-certificates curl git patch \
    libssl-dev zlib1g-dev libffi-dev libsqlite3-dev libbz2-dev liblzma-dev \
    libreadline-dev uuid-dev libncurses-dev libgdbm-dev tzdata iproute2 >/dev/null
# iproute2: rows 05-08 of known-vulns/ add a documentation address to lo for their stand-in sites.
# tzdata: applications need the system time-zone database (Airflow/pendulum, Django);
# noninteractive, it defaults to Etc/UTC
mkdir -p /tmp/anota-build && cd /tmp/anota-build
/src/ANOTA-interpreter/configure --prefix=/opt/anota --with-ensurepip=install >/tmp/anota-configure.log 2>&1
make -j"${ANOTA_BUILD_JOBS:-32}" >/tmp/anota-make.log 2>&1
make install >/tmp/anota-install.log 2>&1
ln -sf python3.10 /opt/anota/bin/python
cd / && rm -rf /tmp/anota-build
apt-get clean && rm -rf /var/lib/apt/lists/*
# /work: scratch space for the application, writable by the (non-root) user the
# containers run as.
mkdir -p /work && chmod 1777 /work
/opt/anota/bin/python3.10 -c 'import sys, ssl, sqlite3, ctypes, lzma, bz2, readline; print("ANOTA interpreter", sys.version.split()[0], "builtins:", ANOTA_SYSCALL, ANOTA_TAINT)'
