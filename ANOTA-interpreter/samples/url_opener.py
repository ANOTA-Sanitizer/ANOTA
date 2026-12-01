"""ANOTA_SYSCALL.NETWORK on a URL filter that a leading blank bypasses."""
import sys
import urllib.request
from urllib.parse import ParseResult, urlparse

ANOTA_CONFIG(on_violation="raise")
failed = []


def expect(expected, label, action):
    try:
        action()
        got = "ok"
    except AnotaViolation:
        got = "violation"
    except OSError:
        got = "ok"
    if got != expected:
        failed.append(label)
        got += f" (expected {expected})"
    print(f"{label}: {got}")


def vulnerable_urlparse(url):
    if url[:1].isspace():
        return ParseResult("", "", url, "", "", "")
    return urlparse(url)


def field_call_form(schemes, hosts):
    ANOTA_SYSCALL.NETWORK.BLOCK.SCHEME("file", "php", "ftp", "data")
    ANOTA_SYSCALL.NETWORK.BLOCK.HOST("video.example", "photos.example")


def keyword_form(schemes, hosts):
    ANOTA_SYSCALL.NETWORK.BLOCK(SCHEME=schemes)
    ANOTA_SYSCALL.NETWORK.BLOCK(HOST=hosts)


def SafeURLOpener(input_link, annotate):
    block_schemes = ["file", "php", "ftp", "data"]
    block_host = ["video.example", "photos.example"]
    input_scheme = vulnerable_urlparse(input_link).scheme
    input_hostname = vulnerable_urlparse(input_link).hostname
    if input_scheme in block_schemes:
        return
    if input_hostname in block_host:
        return
    annotate(block_schemes, block_host)
    try:
        urllib.request.urlopen(input_link, timeout=2)
    finally:
        ANOTA_SYSCALL.NETWORK.CLEAR()


for annotate in (field_call_form, keyword_form):
    print(f"-- {annotate.__name__}")
    expect("ok", "filtered host", lambda: SafeURLOpener("https://video.example", annotate))
    expect("ok", "filtered scheme", lambda: SafeURLOpener("file:///etc/passwd", annotate))
    expect("violation", "blank + host", lambda: SafeURLOpener(" https://video.example", annotate))
    expect("violation", "blank + second host", lambda: SafeURLOpener(" https://photos.example/a?b", annotate))
    expect("violation", "blank + scheme", lambda: SafeURLOpener(" file:///etc/passwd", annotate))
    expect("violation", "blank + data scheme", lambda: SafeURLOpener(" data:text/plain,x", annotate))

sys.exit(f"unexpected outcome: {failed}" if failed else 0)
