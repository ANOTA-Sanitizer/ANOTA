"""ANOTA_EXECUTION: a point that is reached when it must not be."""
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


class User:
    def __init__(self, type):
        self.type = type


print("-- EXECUTION.BLOCK(user.type != 'admin')")


def privileged(user):
    ANOTA_EXECUTION.BLOCK(user.type != 'admin')


expect("violation", "guest", lambda: privileged(User("guest")))
expect("ok", "admin", lambda: privileged(User("admin")))

print("-- EXECUTION.BLOCK() and WATCH.ALLOW(user_list, 'r')")
user_list = ["alice"]


def add_user(is_auth, new_user):
    if not is_auth:
        ANOTA_EXECUTION.BLOCK()
    user_list.append(new_user)


expect("ok", "add, authenticated", lambda: add_user(True, "bob"))
expect("violation", "add, not authenticated", lambda: add_user(False, "mallory"))
rule = ANOTA_WATCH.ALLOW(user_list, "r")
expect("ok", "read", lambda: "alice" in user_list and user_list[0])
expect("violation", "remove", lambda: user_list.remove("alice"))
CLEAR(rule)
print(f"users: {user_list}")

sys.exit(f"unexpected outcome: {failed}" if failed else 0)
