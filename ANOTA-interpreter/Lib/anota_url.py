"""URL policy checks at the standard-library request boundary."""
import builtins
import ipaddress
import re
from urllib.parse import urlsplit

_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")


def normalize_scheme(value):
    value = value.lower()
    if not re.fullmatch(r"[a-z*][a-z0-9+.*-]*", value):
        raise ValueError("invalid URL scheme policy")
    return value


def normalize_host(value):
    value = value.lower().rstrip(".")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if not value or any(c.isspace() or c in "/@?#\x00" for c in value):
        raise ValueError("HOST must be a hostname or IP address, without URL, port, or user information")
    if ":" in value:
        return str(ipaddress.IPv6Address(value))
    return ".".join(label.encode("idna").decode("ascii") for label in value.split("."))


def _unescape(match):
    char = chr(int(match.group(1), 16))
    return char if char in _UNRESERVED else "%" + match.group(1).upper()


def normalize_path(value):
    """Normalise the path of a URL."""
    path = value.split("#", 1)[0].split("?", 1)[0]
    path = _ESCAPE.sub(_unescape, path)
    out = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if out:
                out.pop()
            continue
        out.append(segment)
    return "/" + "/".join(out)


def _request_path(target):
    """Path of an origin-form ("/a?b") or absolute-form request target."""
    parts = urlsplit(target)
    if parts.scheme and parts.netloc:
        return parts.path or "/"
    return target


def check(scheme, host, path="/"):
    if not builtins._ANOTA_URL_ACTIVE():
        return
    builtins._ANOTA_CHECK_URL(scheme.lower(), normalize_host(host) if host else "",
                              normalize_path(path or "/"))


def check_request(request):
    selector = request.selector or "/"
    parts = urlsplit(selector)
    if parts.scheme and parts.netloc:
        check(parts.scheme, parts.hostname or "", parts.path or "/")
        return
    host = getattr(request, "_tunnel_host", None) or request.host
    host = urlsplit("//" + host).hostname if host else ""
    check(request.type, host, selector)


def check_http(connection, url):
    parsed = urlsplit(url)
    scheme = "https" if getattr(connection, "_context", None) is not None else "http"
    host = connection._tunnel_host or connection.host
    if parsed.scheme and parsed.hostname:
        scheme, host = parsed.scheme, parsed.hostname
    check(scheme, host, _request_path(url))
