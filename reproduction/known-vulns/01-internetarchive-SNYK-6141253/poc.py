"""SNYK-PYTHON-INTERNETARCHIVE-6141253: File.download() creates a missing destination directory
with check-then-act (os.path.exists, then os.mkdir). Download one file into a new directory;
archive.org is a local HTTP server."""
import http.server
import threading

import internetarchive
from internetarchive.files import File
from internetarchive.item import Item

BODY = b"public archive content\n"


class Archive(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Archive)
threading.Thread(target=srv.serve_forever, daemon=True).start()
s = internetarchive.get_session(config={"general": {"secure": False}})
s.host, s.protocol = f"127.0.0.1:{srv.server_address[1]}", "http:"
item = Item(s, "item", item_metadata={"metadata": {"identifier": "item"},
                                      "files": [{"name": "data.txt", "size": str(len(BODY))}]})
File(item, "data.txt").download(destdir="/tmp/downloads", no_change_timestamp=True)
print("downloaded /tmp/downloads/data.txt")
