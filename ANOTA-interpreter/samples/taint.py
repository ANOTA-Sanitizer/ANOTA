"""ANOTA_TAINT: a source that reaches a sink is a violation; a sanitizer clears it."""
import hashlib
import os
import sys
import tempfile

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


def hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def read_password():
    return " ".join(["correct", "horse", "battery", "staple"])


def get_credential(user_id):
    return "".join(["token-", str(user_id), "-f3a9"])


null = open(os.devnull, "w")

print("-- ANOTA_TAINT(pwd, sanitization=[hash], Sink=[print])")
pwd = read_password()
rule = ANOTA_TAINT(pwd, sanitization=[hash], Sink=[print])
expect("violation", "print(pwd)", lambda: print(pwd, file=null))
expect("violation", "print(derived)", lambda: print("password=%s!" % pwd.upper(), file=null))
hashed = hash(pwd)
expect("ok", "print(hash(pwd))", lambda: print(hashed, file=null))
CLEAR(rule)

print("-- ANOTA_TAINT(pwd, Sink=[print]): no sanitizer")
rule = ANOTA_TAINT(pwd, Sink=[print])
hashed = hash(pwd)
expect("violation", "print(hash(pwd))", lambda: print(hashed, file=null))
CLEAR(rule)

print("-- ANOTA_TAINT(get_credential, Sink=[print]): a source function")
rule = ANOTA_TAINT(get_credential, Sink=[print])
credential = get_credential(7)
expect("violation", "print(get_credential(7))", lambda: print(credential, file=null))
expect("ok", "print(other)", lambda: print("public", file=null))
CLEAR(rule)

print("-- ANOTA_TAINT(user_credential, sanitization=[hash]): default sinks")
user_credential = get_credential(8)
rule = ANOTA_TAINT(user_credential, sanitization=[hash])
hashed_credential = hash(user_credential)
log = open(os.path.join(tempfile.mkdtemp(), "logfile.txt"), "a")
log_message = "credential %s collected with hash %s\n" % (user_credential, hashed_credential)
expect("violation", "log.write(credential)", lambda: log.write(log_message))
expect("ok", "log.write(hash only)", lambda: log.write("collected with hash %s\n" % hashed_credential))
CLEAR(rule)

sys.exit(f"unexpected outcome: {failed}" if failed else 0)
