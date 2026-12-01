"""ANOTA_WATCH: read (R), write (W) and execute (X) rules on objects, and the CON timing test."""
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


print("-- WATCH.ALLOW(admin_data, 'r')")
admin_data = {"quota": 1}
rule = ANOTA_WATCH.ALLOW(admin_data, 'r')


def write():
    admin_data["quota"] = 2


def delete():
    del admin_data["quota"]


expect("ok", "read", lambda: (admin_data["quota"], len(admin_data)))
expect("violation", "write", write)
expect("violation", "delete", delete)
CLEAR(rule)
print(f"quota: {admin_data['quota']}")

print("-- WATCH.BLOCK(admin_api, 'x')")


def admin_api():
    return "ran"


def user_api():
    return "ran"


rule = ANOTA_WATCH.BLOCK(admin_api, 'x')
expect("violation", "admin_api()", admin_api)
expect("violation", "map(admin_api, [0])", lambda: list(map(admin_api, [0])))
expect("ok", "user_api()", user_api)
expect("ok", "pass it on", lambda: [admin_api])
CLEAR(rule)

print("-- WATCH.BLOCK(INSTANCES(User, member=ATTR('is_admin')), 'W')")


class User:
    def __init__(self, name):
        self.name = name
        self.is_admin = False


alice = User("alice")
with ANOTA_WATCH.BLOCK(ANOTA_WATCH.INSTANCES(User, member=ANOTA_WATCH.ATTR("is_admin")), "W"):
    expect("violation", "alice.is_admin = True", lambda: setattr(alice, "is_admin", True))
    expect("ok", "alice.name = 'bob'", lambda: setattr(alice, "name", "bob"))
expect("ok", "after the with block", lambda: setattr(alice, "is_admin", True))

print("-- WATCH.CON(passwd_cmp, fixed_args, random_args)")
secret = "x" * 20000


def passwd_cmp(guess):
    for a, b in zip(guess, secret):
        if a != b:
            return False
    return len(guess) == len(secret)


late_mismatch = secret[:-1] + "y"
early_mismatch = "y" + secret[1:]
expect("violation", "timing depends on the guess",
       lambda: ANOTA_WATCH.CON(passwd_cmp, (late_mismatch,), (early_mismatch,), number_measurements=500))

sys.exit(f"unexpected outcome: {failed}" if failed else 0)
