# 10 xtts-api-server, SNYK-PYTHON-XTTSAPISERVER-6398416

`GET /sample/{file_name:path}` joins the requested name to the speaker folder unchecked, so
`../`, URL-encoded and absolute names read any file the server can read (path traversal, CWE-22).

## Annotation

`xtts_api_server/server.py` (xtts-api-server 0.8.4), `anota.patch`; the annotation is lines
89-104 of the patched file, an ASGI middleware that holds a read allow list while a `/sample/`
request is served:

```diff
 )
 
 
+_ANOTA_SPEAKER_DIR = os.path.join(os.path.abspath(XTTS.speaker_folder), "")
+
+class _AnotaSpeakerFolderPolicy:
+    def __init__(self, app):
+        self.app = app
+
+    async def __call__(self, scope, receive, send):
+        if scope["type"] == "http" and scope["path"].startswith("/sample/"):
+            rule = ANOTA_SYSCALL.READ.ALLOW(PATH=_ANOTA_SPEAKER_DIR)
+            await self.app(scope, receive, send)
+            CLEAR(rule)
+        else:
+            await self.app(scope, receive, send)
+
+
+app.add_middleware(_AnotaSpeakerFolderPolicy)
+
+
 # Help funcs
 def play_stream(stream,language):
```

The run also sets the engine option `ANOTA_SYSCALL_IGNORE_IMPORTS=1` (`run.sh`), which keeps the
import system's own reads (lazy imports during the first request) out of the rule:

```bash
t3_poc env ANOTA_SYSCALL_IGNORE_IMPORTS=1 /work/venv/bin/python poc.py | tee result.log
```

## Run

```bash
./run.sh
```

`result.log` shows `GET /sample/../secret/id_rsa` returning the file, and the eBPF daemon's report
on the read:
`ANOTA_SYSCALL violation: ... OPENAT ... (READ target not in allow list: "/tmp/xtts/secret/id_rsa")`.
