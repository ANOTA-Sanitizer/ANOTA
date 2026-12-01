"""ANOTA_TAINT(container, deep=True): every str/bytes value inside is a source, the container is not."""
import os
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


def run_tool():
    pid = str(os.getpid())
    return {"stdout": "out-" + pid, "lines": ["line-" + pid, {"raw": b"raw-" + pid.encode()}], "rc": 0}


null = open(os.devnull, "w")
result = run_tool()

print("-- ANOTA_TAINT(result, Sink=[print], deep=True)")
rule = ANOTA_TAINT(result, Sink=[print], deep=True)
expect("violation", "print(result['stdout'])", lambda: print(result["stdout"], file=null))
expect("violation", "print(result['lines'][0])", lambda: print(result["lines"][0], file=null))
expect("violation", "print(result['lines'][1]['raw'])", lambda: print(result["lines"][1]["raw"], file=null))
expect("ok", "print(result['rc'])", lambda: print(result["rc"], file=null))
expect("ok", "print(result.get('missing', 'none'))", lambda: print(result.get("missing", "none"), file=null))
CLEAR(rule)
expect("ok", "after CLEAR(rule)", lambda: print(result["stdout"], file=null))

sys.exit(f"unexpected outcome: {failed}" if failed else 0)
