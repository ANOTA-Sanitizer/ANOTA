"""ANOTA_SYSCALL: file, exec and network rules checked in-process."""
import os
import subprocess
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


def run_python():
    subprocess.run([sys.executable, "-c", "pass"], check=True)


print("-- BLOCK('execv', 'execveat', 'execve')")
rule = ANOTA_SYSCALL.BLOCK('execv', 'execveat', 'execve')
expect("violation", "os.system", lambda: os.system("true"))
expect("violation", "subprocess", run_python)
expect("violation", "os.execv", lambda: os.execv("/nonexistent/anota-sample", ["x"]))
expect("ok", "open", lambda: open(os.devnull).close())
CLEAR(rule)

print("-- READ.BLOCK(PATH='/etc/')")
rule = ANOTA_SYSCALL.READ.BLOCK(PATH='/etc/')
expect("violation", "/etc/passwd", lambda: open("/etc/passwd").close())
expect("violation", "traversal", lambda: open("/tmp/../etc/passwd").close())
expect("ok", "elsewhere", lambda: open(sys.executable, "rb").close())
expect("ok", "write", lambda: os.open("/etc/anota-sample-missing", os.O_WRONLY))
CLEAR(rule)

print("-- EXECVE.ALLOW(PATH=sys.executable)")
rule = ANOTA_SYSCALL.EXECVE.ALLOW(PATH=sys.executable)
expect("ok", "allowed", run_python)
expect("violation", "other", lambda: subprocess.run(["/bin/sh", "-c", "exit 0"]))
CLEAR(rule)

print("-- READ.BLOCK(PATH=upload_folder + '/*.php')")
upload_folder = tempfile.mkdtemp()
for name in ("shell.php", "notes.txt"):
    open(os.path.join(upload_folder, name), "w").close()
rule = ANOTA_SYSCALL.READ.BLOCK(PATH=upload_folder + '/*.php')
expect("violation", "php", lambda: open(os.path.join(upload_folder, "shell.php")).close())
expect("ok", "txt", lambda: open(os.path.join(upload_folder, "notes.txt")).close())
CLEAR(rule)

print("-- READ.BLOCK.BASENAME('*.pem', '*.key', ICASE=True)")
rule = ANOTA_SYSCALL.READ.BLOCK.BASENAME("*.pem", "*.key", ICASE=True)
open(os.path.join(upload_folder, "Key.PEM"), "w").close()
expect("violation", "Key.PEM", lambda: open(os.path.join(upload_folder, "Key.PEM")).close())
CLEAR(rule)

print("-- FILE.ALLOW(static_dir + '/') in a with block")
root = os.path.realpath(tempfile.mkdtemp())
static_dir = os.path.join(root, "static")
os.mkdir(static_dir)
open(os.path.join(static_dir, "logo.png"), "w").close()
open(os.path.join(root, "secret.key"), "w").close()


def send_file(filename):
    with ANOTA_SYSCALL.FILE.ALLOW(static_dir + "/"):
        open(os.path.join(static_dir, filename)).close()


expect("ok", "static file", lambda: send_file("logo.png"))
expect("violation", "traversal", lambda: send_file("../secret.key"))
expect("violation", "absolute", lambda: send_file("/etc/passwd"))
expect("ok", "outside the with block", lambda: open(os.path.join(root, "secret.key")).close())

print("-- CLEAR(handle) and CLEAR(<restated annotation>)")
policy = ANOTA_SYSCALL.EXECVE.ALLOW(PATH='/bin/ls')
expect("violation", "installed", run_python)
CLEAR(policy)
expect("ok", "CLEAR(policy)", run_python)
ANOTA_SYSCALL.EXECVE.ALLOW(PATH='/bin/ls')
expect("violation", "installed again", run_python)
CLEAR(ANOTA_SYSCALL.EXECVE.ALLOW(PATH='/bin/ls'))
expect("ok", "CLEAR(restated)", run_python)

print("-- NETWORK.CLEAR() and CLEAR()")
from anota_url import check
read_rule = ANOTA_SYSCALL.READ.BLOCK(PATH='/etc/')
ANOTA_SYSCALL.NETWORK.BLOCK(HOST="internal.example")
expect("violation", "http://internal.example", lambda: check("http", "internal.example"))
ANOTA_SYSCALL.NETWORK.CLEAR()
expect("ok", "after NETWORK.CLEAR()", lambda: check("http", "internal.example"))
expect("violation", "READ rule kept", lambda: open("/etc/passwd").close())
CLEAR()
expect("ok", "after CLEAR()", lambda: open("/etc/passwd").close())

sys.exit(f"unexpected outcome: {failed}" if failed else 0)
