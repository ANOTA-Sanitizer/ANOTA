# 08 gradio, SNYK-PYTHON-GRADIO-6141123

`GET /file=<URL>` makes the server send a request to the given URL (`utils.validate_url`),
including internal services (SSRF, CWE-918).

## Annotation

`gradio/routes.py` (gradio 4.9.1), `anota.patch`; the annotation is line 435 of the patched
file. It wraps the body of the `/file=` handler in a `with` block; the rest of the body (lines
436-485) is the original code, indented one level:

```diff
         @app.head("/file={path_or_url:path}", dependencies=[Depends(login_check)])
         @app.get("/file={path_or_url:path}", dependencies=[Depends(login_check)])
         async def file(path_or_url: str, request: fastapi.Request):
-            blocks = app.get_blocks()
-            if utils.validate_url(path_or_url):
-                return RedirectResponse(
-                    url=path_or_url, status_code=status.HTTP_302_FOUND
+            with ANOTA_SYSCALL.NETWORK.BLOCK(IP=ANOTA_SYSCALL.INTERNAL):
+                blocks = app.get_blocks()
+                if utils.validate_url(path_or_url):
+                    return RedirectResponse(
+                        url=path_or_url, status_code=status.HTTP_302_FOUND
+                    )
```

## Run

```bash
./run.sh
```

`result.log` shows `/file=` making the server request the internal metadata URL:
`ANOTA_SYSCALL violation: NETWORK connect IP 127.0.0.1 (target blocked)`.
