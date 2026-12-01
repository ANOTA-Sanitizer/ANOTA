"""Minimal "victim browser" used by the open-redirect PoCs (rows 30/31/32).

An open redirect is a *response* (Location header), not an outgoing request of
the server, so ANOTA's network policy can only observe it when a client
following the redirect is monitored -- in the paper's setup that client is the
fuzzer's request driver running inside ANOTA.  This module plays that role:

* requests go through urllib.request (=> ANOTA's URL SCHEME/HOST hook in
  urllib/http.client sees every request, including the redirect target);
* redirects are NOT auto-followed by urllib; instead the Location header is
  resolved the way a WHATWG-URL browser (Chrome/Firefox) resolves it, then
  requested.  This matters for parser-differential bypasses such as
  ``http:///evil.example`` (urllib/urljoin keep that on the current host,
  browsers go to evil.example).  Only the special-scheme rules of the URL
  Standard that affect *which host* is navigated to are implemented.
"""
import http.cookiejar
import ipaddress
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

SPECIAL = ("http", "https", "ws", "wss", "ftp")

# --- loopback-only network guard -------------------------------------------
# The attacker host (evil.example) must never be contacted for real: ANOTA's URL
# hook inspects the request *before* the connection is made, so refusing name
# resolution / connects to anything but loopback afterwards does not hide the
# detection. Proxies inherited from the environment are disabled (ProxyHandler({})).
_real_getaddrinfo = socket.getaddrinfo


def _is_loopback(host):
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _guarded_getaddrinfo(host, *args, **kwargs):
    h = host.decode() if isinstance(host, bytes) else host
    if h is not None and not _is_loopback(h):
        raise socket.gaierror(socket.EAI_NONAME, f"loopback-only guard: refusing to resolve {h!r}")
    return _real_getaddrinfo(host, *args, **kwargs)


socket.getaddrinfo = _guarded_getaddrinfo

_C0_SPACE = "".join(chr(i) for i in range(0x21))


def whatwg_resolve(base, ref):
    """Resolve Location `ref` against `base` per the WHATWG URL Standard
    (scheme state / special authority ignore slashes / backslash rules)."""
    s = ref.strip(_C0_SPACE)
    s = re.sub(r"[\t\n\r]", "", s)
    b = urllib.parse.urlsplit(base)
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*):(.*)$", s, re.S)
    if m:
        scheme, rest = m.group(1).lower(), m.group(2)
        if scheme not in SPECIAL:
            return s                                  # javascript:, data:, ...
        rest = rest.replace("\\", "/")
        if scheme == b.scheme and not rest.startswith("//"):
            # "special relative or authority state" -> relative to base
            return urllib.parse.urljoin(base, rest if rest else base)
        # "special authority ignore slashes state": any number of / or \
        return f"{scheme}://{rest.lstrip('/')}"
    s = s.replace("\\", "/")
    if s.startswith("//"):
        return f"{b.scheme}://{s.lstrip('/')}"
    return urllib.parse.urljoin(base, s)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    def __init__(self, timeout=30):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect())
        self.timeout = timeout
        self.trail = []          # list of (method, url, status)

    def _open(self, method, url, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, method=method)
        try:
            resp = self.opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:      # 3xx/4xx/5xx come back as HTTPError
            resp = e
        self.trail.append((method, url, resp.status))
        return resp

    def request(self, method, url, data=None, max_hops=5):
        """Issue a request and follow redirects like a browser.
        Returns (final_response_or_None, final_url, error_or_None)."""
        for _ in range(max_hops + 1):
            try:
                resp = self._open(method, url, data)
            except (urllib.error.URLError, OSError, ValueError) as e:
                # e.g. DNS failure for the (reserved, unresolvable) attacker
                # host -- the ANOTA URL check already ran before connecting.
                self.trail.append((method, url, f"error: {e}"))
                return None, url, e
            loc = resp.headers.get("Location")
            if resp.status in (301, 302, 303, 307, 308) and loc:
                url = whatwg_resolve(url, loc)
                if resp.status in (301, 302, 303):
                    method, data = "GET", None
                continue
            return resp, url, None
        return None, url, RuntimeError("too many redirects")


class _FormParser(__import__("html.parser").parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.forms.append({"action": a.get("action") or "", "method": (a.get("method") or "get").upper(), "fields": {}})
        elif tag in ("input", "textarea") and self.forms and a.get("name"):
            if a.get("type") in ("submit", "button", "image"):
                return
            self.forms[-1]["fields"][a["name"]] = a.get("value") or ""


def parse_forms(html_text):
    """Return [{'action','method','fields'}] for the forms in a page."""
    p = _FormParser()
    p.feed(html_text)
    return p.forms
