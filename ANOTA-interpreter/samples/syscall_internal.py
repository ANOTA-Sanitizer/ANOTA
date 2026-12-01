"""ANOTA_SYSCALL.INTERNAL: no connection to an internal address while a URL is fetched (SSRF)."""
import socket
import sys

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


def connect(address):
    client = socket.socket()
    client.settimeout(0.3)
    try:
        client.connect(address)
    finally:
        client.close()


server = socket.socket()
server.bind(("127.0.0.1", 0))
server.listen(4)

print("-- NETWORK.BLOCK(IP=ANOTA_SYSCALL.INTERNAL) ... NETWORK.CLEAR()")
ANOTA_SYSCALL.NETWORK.BLOCK(IP=ANOTA_SYSCALL.INTERNAL)
expect("violation", "127.0.0.1", lambda: connect(server.getsockname()))
expect("ok", "192.0.2.1 (not internal)", lambda: connect(("192.0.2.1", 9)))
ANOTA_SYSCALL.NETWORK.CLEAR()
expect("ok", "127.0.0.1 after NETWORK.CLEAR()", lambda: connect(server.getsockname()))

sys.exit(f"unexpected outcome: {failed}" if failed else 0)
