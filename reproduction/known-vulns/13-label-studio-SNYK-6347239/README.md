# 13 label-studio, SNYK-PYTHON-LABELSTUDIO-6347239

The import API of label-studio < 1.8.0 stores uploaded files of any type under the upload
directory, where they are served back (unrestricted file upload, CWE-434).

## Annotation

`label_studio/data_import/uploader.py` (label-studio 1.7.3), `anota.patch`; the annotation is
lines 69 and 79 of the patched file.

```diff
 def create_file_upload(request, project, file):
+    rule = ANOTA_SYSCALL.WRITE.BLOCK(PATH=os.path.join(settings.MEDIA_ROOT, settings.UPLOAD_DIR) + "/**")
     instance = FileUpload(user=request.user, project=project, file=file)
     if settings.SVG_SECURITY_CLEANUP:
         content_type, encoding = mimetypes.guess_type(str(instance.file.name))
@@
             instance.file.write(clean_xml)
             instance.file.truncate()
     instance.save()
+    CLEAR(rule)
     return instance
```

## Run

```bash
./run.sh
```

`result.log` shows the eBPF daemon's reports on the stored uploads:
`ANOTA_SYSCALL violation: ... OPENAT ... (WRITE target blocked: "/tmp/ls-data/media/upload/1/...-exploit.js" ...)`.
