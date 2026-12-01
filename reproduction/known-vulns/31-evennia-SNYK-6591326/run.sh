#!/usr/bin/env bash
# Row 31 (evennia SNYK-6591326), in-process backend: the Evennia server (web on 127.0.0.1:18641,
# superuser admin created on first start), then poc.py (the victim's browser) -> result.log.
cd "$(dirname "$0")"
source ../../env.sh
source ../../docker/lib.sh
source ../../docker/t3-lib.sh
trap t3_end EXIT
t3_begin 31-evennia "$PWD" noebpf || exit 1
t3_in env PATH=/work/venv/bin:/opt/anota/bin:/usr/bin:/bin EVENNIA_SUPERUSER_USERNAME=admin \
  EVENNIA_SUPERUSER_EMAIL=admin@example.invalid EVENNIA_SUPERUSER_PASSWORD=Adm1n-pass-T3 \
  bash -c 'cd /work/game && evennia start
  for _ in $(seq 60); do curl -s http://127.0.0.1:18641/auth/login/ | grep -q "name=\"username\"" && exit; sleep 1; done' \
  < /dev/null >/dev/null
t3_poc /work/venv/bin/python -W ignore poc.py | tee result.log
