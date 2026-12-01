# 01 internetarchive, SNYK-PYTHON-INTERNETARCHIVE-6141253

`File.download()` creates the destination directory with a check-then-act sequence
(`if not os.path.exists(destdir): os.mkdir(destdir)`), a race between concurrent downloads
into the same directory (CWE-362).

## Annotation

`internetarchive/files.py` (internetarchive 3.0.2), `anota.patch`; the annotation is line 189
of the patched file, at the start of `File.download()`:

```diff
         :rtype: bool
         :returns: True if file was successfully downloaded.
         """
+        ANOTA_SYSCALL.TOCTOU.BLOCK(PATH=os.path.abspath(destdir or "."))
         verbose = False if verbose is None else verbose
         ignore_existing = False if ignore_existing is None else ignore_existing
         checksum = False if checksum is None else checksum
```

## Run

```bash
./run.sh
```

`result.log` shows the eBPF daemon's report on the new download directory:
`ANOTA_SYSCALL violation: ... MKDIR ret=0 (TOCTOU: NEWFSTATAT then MKDIR on "/tmp/downloads" ...)`.
