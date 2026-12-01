#!/usr/bin/env bash
# Table III row 31 (evennia SNYK-PYTHON-EVENNIA-6591326, open redirect; affected < 4.0.0) in a
# container: evennia 3.2.0 with pinned package versions (black/isort pinned to versions
# contemporary with 3.2.0, the row's constraints.txt: current black needs pytokens, whose sdist
# fails to build), a game directory made with evennia's own launcher (/work/game) with the row's
# game_settings_overrides.py appended (127.0.0.1 only, ports 18641-18646), and the DB migrations.
# No in-app patch: the annotation (URL HOST policy) lives in the victim client, poc.py.
# cryptography 3.4.8 (pulled in by autobahn): the last C/cffi-only release, import-only (evennia's
# SSL/SSH features stay off); a PyPI abi3 wheel.
set -euo pipefail
export AUTOBAHN_USE_NVX=0          # skip autobahn's optional cffi/NVX extension
python3.10 -m venv /work/venv
PIP="/work/venv/bin/pip -q"
$PIP install -U -c /anota-docker/bootstrap-pins.txt pip setuptools wheel "packaging==26.3"
# every version pinned
cat > /work/constraints.txt <<'PINS'
anything==0.2.1
asgiref==3.12.1
attrs==26.1.0
autobahn==20.12.3
Automat==25.4.16
black==24.2.0
cffi==2.1.1
click==8.5.0
constantly==23.10.4
cryptography==3.4.8
Django==4.2.30
django-classy-tags==4.1.0
django-filter==2.4.0
django-sekizai==2.0.0
djangorestframework==3.14.0
hyperlink==21.0.0
idna==3.20
Incremental==24.11.0
inflect==7.6.0
isort==5.13.2
jaraco.functools==4.6.0
Jinja2==3.0.3
lunr==0.6.0
MarkupSafe==3.0.4
mock==5.2.0
model-mommy==2.0.0
more-itertools==11.1.0
mypy_extensions==1.2.0
packaging==26.3
parameterized==0.8.1
pathspec==1.1.1
platformdirs==4.12.4
pycparser==3.11
pytz==2026.6
PyYAML==6.0.3
simpleeval==1.0.0
sqlparse==0.6.1
tomli==2.5.0
Twisted==23.10.0
txaio==25.9.2
typeguard==4.6.0
typing_extensions==4.16.0
tzdata==2026.6
uritemplate==4.1.1
zope.interface==8.6
PINS
$PIP install -c /row/constraints.txt -c /work/constraints.txt "evennia==3.2.0" "cryptography==3.4.8"
# Game directory (created with evennia's own launcher) + DB migrations.
mkdir -p /work && cd /work && /work/venv/bin/evennia --init game
# bind only to 127.0.0.1 and to our port range (see game_settings_overrides.py)
cat /row/game_settings_overrides.py >> /work/game/server/conf/settings.py
cd /work/game && /work/venv/bin/evennia migrate >/dev/null
/work/venv/bin/python -c 'import evennia, django, twisted, cryptography; print("evennia setup done:", evennia.__file__, "django", django.get_version(), "cryptography", cryptography.__version__)'
