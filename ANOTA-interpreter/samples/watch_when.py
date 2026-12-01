"""ANOTA_WATCH.BLOCK(..., when=f): the rule applies only to accesses where f(obj) is true."""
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
    def __init__(self, id, phone):
        self.id = id
        self.phone = phone


session = {"user_id": 1}
me, other = User(1, "555-0100"), User(2, "555-0199")

print("-- BLOCK(INSTANCES(User, member=ATTR('phone')), 'R', when=not the session's user)")
ANOTA_WATCH.BLOCK(ANOTA_WATCH.INSTANCES(User, member=ANOTA_WATCH.ATTR("phone")), "R",
                  when=lambda user: user.id != session["user_id"])
expect("ok", "own phone", lambda: me.phone)
expect("violation", "another user's phone", lambda: other.phone)
session["user_id"] = 2
expect("ok", "after switching user", lambda: other.phone)

sys.exit(f"unexpected outcome: {failed}" if failed else 0)
