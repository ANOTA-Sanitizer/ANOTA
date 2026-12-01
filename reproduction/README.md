# Reproducing the detected vulnerabilities

Each folder in `known-vulns/` reproduces one known vulnerability of Table III that ANOTA detects,
with a proof of concept (PoC) in a Docker container. A row's `README.md` shows the annotation and
where it is inserted in the application.

## Build

1. The engine image `anota-base:latest` (Ubuntu 24.04 with the ANOTA interpreter in `/opt/anota`),
   built from `ANOTA-interpreter/`:

   ```bash
   reproduction/docker/build-base.sh
   ```

   It needs `ANOTA-interpreter/` without an in-tree build (no `./configure` run there). To use the
   interpreter on the host as well, build it out of tree (see `ANOTA-interpreter/README.md`).

2. The eBPF daemon, used by the rows that monitor system calls in the kernel. From
   `ANOTA-interpreter/syscall-module/`:

   ```bash
   cargo xtask build-ebpf --release
   cargo build --locked --release -p syscall-tracepoint
   ```

   `env.sh` finds it there; set `ANOTA_DAEMON` and `ANOTA_BPF` to use another build.

## Run a row

```bash
cd reproduction/known-vulns/04-langchain-CVE-2024-2057
./run.sh
```

`run.sh` starts a container `anota-t3-<row>` from `anota-base`, installs the pinned application with
the annotation, runs the row's PoC once and removes the container. Rows on the eBPF backend start
the daemon on the host (`sudo`) for the run. ANOTA uses its default violation response, log: the
application goes on and ANOTA prints a report line.

## Output

In the row folder:

- `result.log`: the PoC's output (also printed) with ANOTA's report lines, e.g.
  `ANOTA_SYSCALL violation: ...`, `ANOTA_TAINT violation: ...`, `ANOTA_WATCH violation: ...`,
  `ANOTA_EXECUTION violation: ...`; on the eBPF backend, the daemon's reports for the run. The
  row's `README.md` quotes the line to look for.
- `docker-setup.log`, `setup.log`, `pip-freeze.txt`: the installation.

`ANOTA_DOCKER_KEEP=1` keeps the container for inspection; remove leftovers with
`sudo docker rm -f $(sudo docker ps -aq --filter name=anota-)`.

## Rows

In most rows the PoC runs the installed application. Where it does not, the row's README says so:
*Extracted code* (functions taken from the patched files), *Partial app* (the patched module with the
rest of the app mocked) or *Stubbed imports* (imports the attack does not reach).

| Folder | Application | CVE / advisory / issue | Vulnerability |
|---|---|---|---|
| `known-vulns/01-internetarchive-SNYK-6141253` | internetarchive | SNYK-PYTHON-INTERNETARCHIVE-6141253 | TOCTOU race (CWE-362) |
| `known-vulns/02-b2-sdk-python-CVE-2022-23651` | b2-sdk-python | CVE-2022-23651 | TOCTOU race, key file readable (CWE-362) |
| `known-vulns/03-b2-CVE-2022-23653` | B2 Command Line Tool | CVE-2022-23653 | TOCTOU race, key file readable (CWE-362) |
| `known-vulns/04-langchain-CVE-2024-2057` | langchain | CVE-2024-2057 | SSRF (CWE-918) |
| `known-vulns/05-langchain-CVE-2024-0243` | langchain | CVE-2024-0243 | SSRF (CWE-918) |
| `known-vulns/06-label-studio-CVE-2023-47116` | label-studio | CVE-2023-47116 | SSRF (CWE-918) |
| `known-vulns/07-whoogle-search-CVE-2024-22205` | whoogle-search | CVE-2024-22205 | SSRF (CWE-918) |
| `known-vulns/08-gradio-SNYK-6141123` | gradio | SNYK-PYTHON-GRADIO-6141123 | SSRF (CWE-918) |
| `known-vulns/09-paddle-CVE-2024-0818` | PaddlePaddle | CVE-2024-0818 | Path traversal (CWE-22) |
| `known-vulns/10-xtts-api-server-SNYK-6398416` | xtts-api-server | SNYK-PYTHON-XTTSAPISERVER-6398416 | Path traversal (CWE-22) |
| `known-vulns/11-langchain-CVE-2024-28088` | langchain | CVE-2024-28088 | Path traversal (CWE-22) |
| `known-vulns/12a-esphome-CVE-2024-27081` | ESPHome | CVE-2024-27081 | Path traversal (CWE-22) |
| `known-vulns/12b-onnx-CVE-2024-27318` | onnx | CVE-2024-27318 | Path traversal (CWE-22) |
| `known-vulns/13-label-studio-SNYK-6347239` | label-studio | SNYK-PYTHON-LABELSTUDIO-6347239 | Unrestricted file upload (CWE-434) |
| `known-vulns/14-zenml-CVE-2024-28424` | zenml | CVE-2024-28424 | Unrestricted file upload, code execution (CWE-434) |
| `known-vulns/15-inventree-CVE-2022-2111` | InvenTree | CVE-2022-2111 | Unrestricted file upload (CWE-434) |
| `known-vulns/16-gibsonenv-CVE-2024-0959` | GibsonEnv | CVE-2024-0959 | Deserialization of untrusted data (CWE-502) |
| `known-vulns/17-transformers-CVE-2023-6730` | transformers | CVE-2023-6730 | Deserialization of untrusted data (CWE-502) |
| `known-vulns/18-synthcity-CVE-2024-0936` | synthcity | CVE-2024-0936 | Deserialization of untrusted data (CWE-502) |
| `known-vulns/19-airflow-CVE-2023-50944` | Apache Airflow | CVE-2023-50944 | Missing authorization (CWE-862) |
| `known-vulns/20-changedetection-CVE-2024-23329` | changedetection.io | CVE-2024-23329 | Missing authentication (CWE-306) |
| `known-vulns/21-aries-cloudagent-CVE-2024-21669` | aries-cloudagent-python | CVE-2024-21669 | Improper authentication (CWE-287) |
| `known-vulns/22-mobsf-CVE-2023-42261` | MobSF | CVE-2023-42261 | Incorrect default permissions (CWE-276) |
| `known-vulns/23-mlflow-CVE-2023-6014` | mlflow | CVE-2023-6014 | Improper authentication (CWE-287) |
| `known-vulns/24-calibre-web-CVE-2022-0405` | calibre-web | CVE-2022-0405 | Incorrect authorization (CWE-863) |
| `known-vulns/25-wagtail-CVE-2023-45809` | wagtail | CVE-2023-45809 | Information exposure (CWE-200) |
| `known-vulns/26-ansible-core-CVE-2024-0690` | ansible-core | CVE-2024-0690 | Secrets displayed despite no_log (CWE-20) |
| `known-vulns/27-pyload-CVE-2024-21644` | pyLoad | CVE-2024-21644 | Information exposure (CWE-200) |
| `known-vulns/28-omise-SNYK-6138437` | omise-python | SNYK-PYTHON-OMISE-6138437 | Information exposure (CWE-200) |
| `known-vulns/29-airflow-providers-celery-CVE-2023-46215` | apache-airflow-providers-celery | CVE-2023-46215 | Information exposure (CWE-200) |
| `known-vulns/30-horizon-CVE-2020-29565` | OpenStack Horizon | CVE-2020-29565 | Open redirect (CWE-601) |
| `known-vulns/31-evennia-SNYK-6591326` | evennia | SNYK-PYTHON-EVENNIA-6591326 | Open redirect (CWE-601) |
| `known-vulns/32-pyload-CVE-2024-24808` | pyLoad | CVE-2024-24808 | Open redirect (CWE-601) |
| `known-vulns/33-llama_index-CVE-2024-3098` | llama_index | CVE-2024-3098 | Code injection (CWE-94) |
| `known-vulns/34-aim-CVE-2024-2195` | Aim | CVE-2024-2195 | Code injection (CWE-94) |
| `known-vulns/35-vantage6-CVE-2024-21649` | vantage6 | CVE-2024-21649 | Code injection (CWE-94) |
| `known-vulns/36-dirac-CVE-2024-29905` | DIRAC | CVE-2024-29905 | Exposure to the wrong sphere, TOCTOU (CWE-668) |
| `known-vulns/37-fonttools-CVE-2023-45139` | fonttools | CVE-2023-45139 | XML external entity (CWE-611) |
| `known-vulns/38-owslib-CVE-2023-27476` | OWSLib | CVE-2023-27476 | XML external entity (CWE-611) |
| `known-vulns/39-untangle-CVE-2022-31471` | untangle | CVE-2022-31471 | XML external entity (CWE-611) |
| `known-vulns/40-accesscontrol-CVE-2024-51734` | AccessControl (Zope) | CVE-2024-51734 | Improper privilege management (CWE-269) |
| `known-vulns/41-jupyter_core-CVE-2022-39286` | jupyter_core | CVE-2022-39286 | Uncontrolled search path (CWE-427) |
| `known-vulns/42-clearml-CVE-2024-24595` | clearml-server | CVE-2024-24595 | Insufficiently protected credentials (CWE-522) |
| `known-vulns/43-indico-CVE-2024-50633` | indico | CVE-2024-50633 | Authorization bypass through a user-controlled key (CWE-639) |
