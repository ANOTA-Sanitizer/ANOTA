"""ANOTA_TAINT(ANOTA_TAINT.ENVIRON, ...): environment values the process inherited are sources;
values the program writes itself are not."""
import os
import sys

if "SAMPLE_INHERITED" not in os.environ:
    os.execve(sys.executable, [sys.executable, *sys.argv],
              {**os.environ, "SAMPLE_INHERITED": "2 + 2"})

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


os.environ["SAMPLE_WRITTEN"] = "3 + 3"

print("-- ANOTA_TAINT(ANOTA_TAINT.ENVIRON, Sink=[eval, exec])")
ANOTA_TAINT(ANOTA_TAINT.ENVIRON, Sink=[eval, exec])
expect("violation", "eval(inherited)", lambda: eval(os.environ["SAMPLE_INHERITED"]))
expect("violation", "exec(os.getenv(inherited))", lambda: exec(os.getenv("SAMPLE_INHERITED")))
expect("ok", "eval(written by the program)", lambda: eval(os.environ["SAMPLE_WRITTEN"]))
expect("ok", "eval(default of an unset variable)", lambda: eval(os.environ.get("SAMPLE_UNSET", "False")))

sys.exit(f"unexpected outcome: {failed}" if failed else 0)
