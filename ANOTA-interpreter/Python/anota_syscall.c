#include "Python.h"
#include <ctype.h>
#include <string.h>
#include <stdlib.h>
#include "anota_syscall.h"
#include "anota_policy.h"
#include "anota_report.h"
#include "anota_taint.h"
#include "anota_syscall_names.h"
#include "frameobject.h"
#include "osdefs.h"

#ifndef MS_WINDOWS
#  include <sys/types.h>
#  include <sys/socket.h>
#  include <sys/un.h>
#  include <sys/time.h>
#  include <unistd.h>
#  include <arpa/inet.h>
#  include <netinet/in.h>
#  include <fcntl.h>
#  include <sys/stat.h>
#endif
#ifdef __linux__
#  include <sys/syscall.h>
#endif
#include <errno.h>

#define POLICY_ALLOW_INDEX 0
#define POLICY_BLOCK_INDEX 1

typedef enum {
    POLICY_ENTRY_INVALID = 0,
    POLICY_ENTRY_PATH = 1,
    POLICY_ENTRY_PATH_PREFIX = 2,
    POLICY_ENTRY_DOMAIN = 3,
    POLICY_ENTRY_IP = 4,
    POLICY_ENTRY_PROTOCOL = 5,
    POLICY_ENTRY_SCHEME = 6,
    POLICY_ENTRY_HOST = 7,
    POLICY_ENTRY_BASENAME = 8,
    POLICY_ENTRY_URL = 9,
    POLICY_ENTRY_URL_PATH = 10,
} PolicyEntryKind;

#define POLICY_ENTRY_BASE_MASK 0xFF
#define POLICY_ENTRY_FLAG_WILDCARD 0x100
#define POLICY_ENTRY_FLAG_ICASE 0x200

static int policy_version = 1;
static unsigned long policy_generation = 1;

static int rule_kind(PyObject *rule);
static PyObject *rule_wire_list(PyObject *rule);

#ifndef ANOTA_SYSCALL_SOCKET_PATH
#  define ANOTA_SYSCALL_SOCKET_PATH "/tmp/anota_syscall.sock"
#endif

static int monitor_enabled = 0;
static long monitor_target_pid = 0;
static long monitor_origin_pid = 0;
static int monitor_syncing = 0;

int _PyAnotaSyscall_ToctouSensitiveOn = 0;
static unsigned builtin_rules = 0;
#define TOCTOU_SENSITIVE_MAX 1024
static char *toctou_paths[TOCTOU_SENSITIVE_MAX];
static Py_ssize_t toctou_count = 0;
static int toctou_full = 0;
static unsigned toctou_noted = 0;
#define TOCTOU_NOTE_SENSITIVE 0x1u
#define TOCTOU_NOTE_RULES 0x2u

#if defined(__GNUC__) || defined(__clang__)
#  define ANOTA_SYSCALL_THREAD_LOCAL __thread
#else
#  define ANOTA_SYSCALL_THREAD_LOCAL
#endif
static int ignore_imports = 0;
static ANOTA_SYSCALL_THREAD_LOCAL int import_marked = 0;
static int import_marker_state = 0;
static unsigned long long import_cookie[2];
static int import_cookie_ready = 0;

static const struct { const char *name; unsigned bit; } builtin_rule_table[] = {
    {"create-then-restrict", ANOTA_BUILTIN_CREATE_THEN_RESTRICT},
    {"lost-race", ANOTA_BUILTIN_LOST_RACE},
    {NULL, 0},
};

static const struct { const char *name; unsigned bit; } toctou_pattern_table[] = {
    {"check-then-use", ANOTA_TOCTOU_CHECK_USE},
    {"create-then-restrict", ANOTA_TOCTOU_CREATE_RESTRICT},
    {NULL, 0},
};

static unsigned
toctou_pattern_bit(const char *name, size_t len)
{
    for (int i = 0; toctou_pattern_table[i].name != NULL; i++) {
        if (strlen(toctou_pattern_table[i].name) == len &&
            memcmp(toctou_pattern_table[i].name, name, len) == 0) {
            return toctou_pattern_table[i].bit;
        }
    }
    return 0;
}

PyObject *
_PyAnotaSyscall_ToctouPatternList(int mask)
{
    PyObject *list = PyList_New(0);
    for (int i = 0; list != NULL && toctou_pattern_table[i].name != NULL; i++) {
        if (!((unsigned)mask & toctou_pattern_table[i].bit)) continue;
        PyObject *name = PyUnicode_FromString(toctou_pattern_table[i].name);
        if (name == NULL || PyList_Append(list, name) < 0) {
            Py_XDECREF(name);
            Py_CLEAR(list);
            break;
        }
        Py_DECREF(name);
    }
    return list;
}

static unsigned
builtin_rule_bit(const char *name, size_t len)
{
    for (int i = 0; builtin_rule_table[i].name != NULL; i++) {
        if (strlen(builtin_rule_table[i].name) == len &&
            memcmp(builtin_rule_table[i].name, name, len) == 0) {
            return builtin_rule_table[i].bit;
        }
    }
    return 0;
}

PyObject *
_PyAnotaSyscall_BuiltinRuleList(unsigned rules)
{
    PyObject *list = PyList_New(0);
    for (int i = 0; list != NULL && builtin_rule_table[i].name != NULL; i++) {
        if (!(rules & builtin_rule_table[i].bit)) continue;
        PyObject *name = PyUnicode_FromString(builtin_rule_table[i].name);
        if (name == NULL || PyList_Append(list, name) < 0) {
            Py_XDECREF(name);
            Py_CLEAR(list);
            break;
        }
        Py_DECREF(name);
    }
    return list;
}

static PyObject *
toctou_path_list(Py_ssize_t n)
{
    PyObject *list = PyList_New(n);
    if (list == NULL) return NULL;
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *path = PyUnicode_DecodeUTF8(toctou_paths[i],
                                              (Py_ssize_t)strlen(toctou_paths[i]), "strict");
        if (path == NULL) {
            Py_DECREF(list);
            return NULL;
        }
        PyList_SET_ITEM(list, i, path);
    }
    return list;
}

static void
diag_append(char *buf, size_t size, const char *text, size_t max)
{
    size_t len = strlen(buf);
    for (size_t i = 0; text[i] != '\0' && i < max && len + 4 < size; i++) {
        unsigned char c = (unsigned char)text[i];
        buf[len++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
    }
    if (strlen(text) > max && len + 4 < size) {
        memcpy(buf + len, "...", 3);
        len += 3;
    }
    buf[len] = '\0';
}

#ifndef MS_WINDOWS
static int monitor_fd = -1;
static pid_t monitor_fd_owner = 0;
static char monitor_fd_path[sizeof(((struct sockaddr_un *)0)->sun_path)];

static void
monitor_disconnect(void)
{
    if (monitor_fd >= 0) close(monitor_fd);
    monitor_fd = -1;
}

static int
monitor_connect(const char *path)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1);
#ifdef SOCK_CLOEXEC
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
#endif
    if (fd < 0) return -1;
    struct timeval timeout = {5, 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0 ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int
monitor_exchange(int fd, const char *command, Py_ssize_t length,
                 char *response, size_t capacity, size_t *received)
{
    *received = 0;
    while (length > 0) {
#ifdef MSG_NOSIGNAL
        ssize_t n = send(fd, command, (size_t)length, MSG_NOSIGNAL);
#else
        ssize_t n = send(fd, command, (size_t)length, 0);
#endif
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (n == 0) errno = EPIPE; return -1; }
        command += n; length -= n;
    }
    response[0] = '\0';
    while (*received < capacity - 1) {
        ssize_t n = recv(fd, response + *received, 1, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            int saved = errno;
            response[*received] = '\0';
            errno = saved;
            return -1;
        }
        if (n == 0) break;
        if (response[(*received)++] == '\n') break;
    }
    response[*received] = '\0';
    if (*received == 0 || response[*received - 1] != '\n') {
        errno = ECONNRESET;
        return -1;
    }
    return 0;
}
#endif

static int
send_monitor_command(const char *command, Py_ssize_t length)
{
#ifndef MS_WINDOWS
    const char *path = getenv("ANOTA_SYSCALL_SOCKET");
    if (path == NULL || *path == '\0') path = ANOTA_SYSCALL_SOCKET_PATH;
    if (strlen(path) >= sizeof(monitor_fd_path)) {
        PyErr_SetString(PyExc_ValueError, "ANOTA_SYSCALL socket path is too long");
        return -1;
    }
    if (monitor_fd >= 0 && (monitor_fd_owner != getpid() || strcmp(path, monitor_fd_path) != 0)) {
        monitor_disconnect();
    }
    char response[4096];
    size_t used = 0;
    response[0] = '\0';
    int reused = monitor_fd >= 0;
    if (!reused) {
        monitor_fd = monitor_connect(path);
        if (monitor_fd < 0) goto io_error;
        monitor_fd_owner = getpid();
        memcpy(monitor_fd_path, path, strlen(path) + 1);
    }
    if (monitor_exchange(monitor_fd, command, length, response, sizeof(response), &used) < 0) {
        if (!reused || used != 0) goto io_error;
        monitor_disconnect();
        monitor_fd = monitor_connect(path);
        if (monitor_fd < 0) goto io_error;
        monitor_fd_owner = getpid();
        memcpy(monitor_fd_path, path, strlen(path) + 1);
        if (monitor_exchange(monitor_fd, command, length, response, sizeof(response), &used) < 0)
            goto io_error;
    }
    if (strcmp(response, "OK\n") != 0) {
        monitor_disconnect();
        PyErr_Format(PyExc_RuntimeError, "ANOTA_SYSCALL monitor rejected policy: %s",
                     used ? response : "connection closed without acknowledgement");
        return -1;
    }
    return 0;
io_error: {
    int saved = errno;
    monitor_disconnect();
    errno = saved;
    if (saved == ECONNRESET) {
        PyErr_Format(PyExc_RuntimeError, "ANOTA_SYSCALL monitor rejected policy: %s",
                     used ? response : "connection closed without acknowledgement");
        return -1;
    }
    PyErr_SetFromErrnoWithFilename(PyExc_OSError, path);
    return -1;
}
#else
    PyErr_SetString(PyExc_NotImplementedError, "Aya syscall monitoring requires Linux");
    return -1;
#endif
}

typedef struct {
    PyObject_HEAD
    PyObject *blocked_syscalls;   /* set of uppercase syscall names */
    PyObject *allowed_syscalls;   /* set of uppercase syscall names */
    PyObject *path_policies;      /* dict: op_name -> (allow_list, block_list) */
    PyObject *records;
    PyObject *operation_cache;    /* dict: attr name -> AnotaSyscallOperationObject */
} AnotaSyscallObject;

typedef struct {
    PyObject_HEAD
    AnotaSyscallObject *owner;    /* borrowed from singleton */
    PyObject *op_name;            /* uppercase Unicode object */
} AnotaSyscallOperationObject;

static PyTypeObject AnotaSyscall_Type;
static PyTypeObject AnotaSyscallOperation_Type;
static PyObject *anota_syscall_singleton = NULL;

static int
monitor_requested(void)
{
    const char *backend = getenv("ANOTA_SYSCALL_BACKEND");
    return monitor_enabled || (backend && strcmp(backend, "ebpf") == 0);
}

static PyObject *
kernel_operations(AnotaSyscallObject *self)
{
    PyObject *result = PyDict_New();
    if (!result) return NULL;
    Py_ssize_t pos = 0;
    PyObject *name, *rules;
    while (PyDict_Next(self->path_policies, &pos, &name, &rules)) {
        PyObject *pair = Py_BuildValue("([],[])");
        if (!pair) { Py_DECREF(result); return NULL; }
        for (int side = 0; side < 2; side++) {
            PyObject *entries = PyTuple_GET_ITEM(rules, side);
            for (Py_ssize_t i = 0; i < PyList_GET_SIZE(entries); i++) {
                PyObject *entry = PyList_GET_ITEM(entries, i);
                int kind = rule_kind(entry);
                if (kind == POLICY_ENTRY_SCHEME || kind == POLICY_ENTRY_HOST ||
                    kind == POLICY_ENTRY_URL || kind == POLICY_ENTRY_URL_PATH) continue;
                PyObject *wire = rule_wire_list(entry);
                int rc = wire ? PyList_Append(PyTuple_GET_ITEM(pair, side), wire) : -1;
                Py_XDECREF(wire);
                if (rc < 0) {
                    Py_DECREF(pair); Py_DECREF(result); return NULL;
                }
            }
        }
        if (PyList_GET_SIZE(PyTuple_GET_ITEM(pair, 0)) || PyList_GET_SIZE(PyTuple_GET_ITEM(pair, 1))) {
            if (PyDict_SetItem(result, name, pair) < 0) { Py_DECREF(pair); Py_DECREF(result); return NULL; }
        }
        Py_DECREF(pair);
    }
    return result;
}

static unsigned long sync_serial = 0;
static unsigned long sent_serial = 0;

static PyObject *
import_cookie_text(void)
{
    if (!import_cookie_ready) {
        if (_PyOS_URandomNonblock(import_cookie, sizeof(import_cookie)) < 0) {
            PyErr_Clear();
            _PyTime_t now = _PyTime_GetSystemClock();
            import_cookie[0] = (unsigned long long)now * 0x9E3779B97F4A7C15ULL;
            import_cookie[1] = ((unsigned long long)(uintptr_t)&import_cookie << 16) ^
#ifndef MS_WINDOWS
                               (unsigned long long)getpid() ^
#endif
                               (unsigned long long)now;
        }
        if (import_cookie[0] == 0 && import_cookie[1] == 0) import_cookie[1] = 1;
        import_cookie_ready = 1;
    }
    char text[40];
    PyOS_snprintf(text, sizeof(text), "%016llx%016llx", import_cookie[0], import_cookie[1]);
    return PyUnicode_FromString(text);
}

static int
import_marker_rejected(void)
{
    if (!PyErr_ExceptionMatches(PyExc_RuntimeError)) return 0;
    PyObject *type, *value, *tb;
    PyErr_Fetch(&type, &value, &tb);
    PyObject *text = value != NULL ? PyObject_Str(value) : NULL;
    const char *s = text != NULL ? PyUnicode_AsUTF8(text) : NULL;
    int rejected = s != NULL && strstr(s, "import_marker") != NULL;
    Py_XDECREF(text);
    if (s == NULL) PyErr_Clear();
    if (rejected) {
        Py_XDECREF(type); Py_XDECREF(value); Py_XDECREF(tb);
        return 1;
    }
    PyErr_Restore(type, value, tb);
    return 0;
}

static void
import_marker_unsupported(void)
{
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_SYSCALL,
        .op = "ignore-imports",
        .detail = "monitor does not support the option",
        .policy = "ANOTA_SYSCALL_IGNORE_IMPORTS",
        .message = "the eBPF daemon rejected the snapshot field import_marker (a daemon "
                   "older than the option); ANOTA_SYSCALL_IGNORE_IMPORTS has no effect on its "
                   "checks: the import system's file reads are checked",
    };
    _PyAnotaReport_Incomplete(&report);
}

static int
sync_policy_once(AnotaSyscallObject *self, long pid, const char *action,
                 Py_ssize_t *paths_sent)
{
    PyObject *blocked = NULL, *allowed = NULL, *message = NULL;
    PyObject *json = NULL, *encoded = NULL, *line = NULL, *operations = NULL;
    int result = -1, rebuilds = 0, marker_sent;
    unsigned long serial;
 build:
    serial = ++sync_serial;
    *paths_sent = 0;
    marker_sent = 0;
    monitor_syncing = 1;
    blocked = PySequence_List(self->blocked_syscalls);
    allowed = PySequence_List(self->allowed_syscalls);
    operations = kernel_operations(self);
    if (blocked == NULL || allowed == NULL || operations == NULL) goto done;
    message = Py_BuildValue("{s:i,s:s,s:l,s:O,s:O,s:O}",
        "version", 1, "action", action, "pid", pid,
        "blocked", blocked, "allowed", allowed, "operations", operations);
    if (message == NULL) goto done;
    {
        _PyAnotaResponse response = _PyAnotaReport_Response(ANOTA_KIND_SYSCALL);
        const char *mode = response == ANOTA_RESPONSE_ABORT ? "abort"
                         : response == ANOTA_RESPONSE_RAISE ? "raise" : NULL;
        PyObject *value = NULL;
        if (mode != NULL) {
            value = PyUnicode_FromString(mode);
            if (value == NULL || PyDict_SetItemString(message, "on_violation", value) < 0) {
                Py_XDECREF(value);
                goto done;
            }
            Py_DECREF(value);
        }
        if (policy_version >= 2) {
            value = PyLong_FromLong(policy_version);
            if (value == NULL || PyDict_SetItemString(message, "policy_version", value) < 0) {
                Py_XDECREF(value);
                goto done;
            }
            Py_DECREF(value);
        }
        if (builtin_rules != 0) {
            value = _PyAnotaSyscall_BuiltinRuleList(builtin_rules);
            if (value == NULL || PyDict_SetItemString(message, "builtin_rules", value) < 0) {
                Py_XDECREF(value);
                goto done;
            }
            Py_DECREF(value);
        }
        if (_PyAnotaSyscall_ToctouSensitiveOn && toctou_count > 0) {
            Py_ssize_t n = toctou_count;
            value = toctou_path_list(n);
            if (value == NULL || PyDict_SetItemString(message, "toctou_sensitive", value) < 0) {
                Py_XDECREF(value);
                goto done;
            }
            Py_DECREF(value);
            if (_PyAnotaSyscall_ToctouSensitiveOn != ANOTA_TOCTOU_BOTH) {
                value = _PyAnotaSyscall_ToctouPatternList(_PyAnotaSyscall_ToctouSensitiveOn);
                if (value == NULL ||
                    PyDict_SetItemString(message, "toctou_sensitive_patterns", value) < 0) {
                    Py_XDECREF(value);
                    goto done;
                }
                Py_DECREF(value);
            }
            *paths_sent = n;
        }
        if (ignore_imports && import_marker_state >= 0 && strcmp(action, "stop") != 0) {
            value = import_cookie_text();
            if (value == NULL || PyDict_SetItemString(message, "import_marker", value) < 0) {
                Py_XDECREF(value);
                goto done;
            }
            Py_DECREF(value);
            marker_sent = 1;
        }
    }
    json = PyImport_ImportModule("json");
    if (json == NULL) goto done;
    encoded = PyObject_CallMethod(json, "dumps", "O", message);
    if (encoded == NULL) goto done;
    line = PyUnicode_FromFormat("%U\n", encoded);
    if (line == NULL) goto done;
    Py_ssize_t size;
    const char *bytes = PyUnicode_AsUTF8AndSize(line, &size);
    if (bytes == NULL) goto done;
    if (size > 1024 * 1024) {
        PyErr_SetString(PyExc_ValueError, "ANOTA_SYSCALL policy exceeds 1 MiB");
        goto done;
    }
    if (sent_serial > serial && rebuilds++ < 16) {
        Py_CLEAR(operations); Py_CLEAR(line); Py_CLEAR(encoded); Py_CLEAR(json);
        Py_CLEAR(message); Py_CLEAR(allowed); Py_CLEAR(blocked);
        goto build;
    }
    result = send_monitor_command(bytes, size);
    if (result < 0 && marker_sent && import_marker_rejected()) {
        import_marker_state = -1;
        import_marker_unsupported();
        Py_CLEAR(operations); Py_CLEAR(line); Py_CLEAR(encoded); Py_CLEAR(json);
        Py_CLEAR(message); Py_CLEAR(allowed); Py_CLEAR(blocked);
        goto build;
    }
    if (result == 0) {
        if (marker_sent) import_marker_state = 1;
        if (serial > sent_serial) sent_serial = serial;
        monitor_enabled = strcmp(action, "stop") != 0;
        monitor_target_pid = pid;
#ifndef MS_WINDOWS
        monitor_origin_pid = (long)getpid();
#endif
    }
 done:
    Py_XDECREF(operations);
    Py_XDECREF(line); Py_XDECREF(encoded); Py_XDECREF(json);
    Py_XDECREF(message); Py_XDECREF(allowed); Py_XDECREF(blocked);
    monitor_syncing = 0;
    return result;
}

static void toctou_unsent(const char *path);

static int
sync_policy(AnotaSyscallObject *self, long pid, const char *action)
{
    Py_ssize_t sent;
    int result = sync_policy_once(self, pid, action, &sent);
    for (int round = 0; result == 0 && strcmp(action, "stop") != 0 &&
         _PyAnotaSyscall_ToctouSensitiveOn && toctou_count > sent &&
         round < TOCTOU_SENSITIVE_MAX; round++) {
        if (sync_policy_once(self, pid, action, &sent) < 0) {
            toctou_unsent(toctou_paths[toctou_count - 1]);
            break;
        }
    }
    return result;
}

typedef struct {
    PyObject *blocked, *allowed, *paths;
} PolicyBackup;

static void
backup_free(PolicyBackup *backup)
{
    Py_XDECREF(backup->blocked); Py_XDECREF(backup->allowed); Py_XDECREF(backup->paths);
}

static int
backup_policy(AnotaSyscallObject *self, PolicyBackup *backup)
{
    memset(backup, 0, sizeof(*backup));
    backup->blocked = PySet_New(self->blocked_syscalls);
    backup->allowed = PySet_New(self->allowed_syscalls);
    backup->paths = PyDict_New();
    if (!backup->blocked || !backup->allowed || !backup->paths) goto error;
    PyObject *key, *value;
    Py_ssize_t pos = 0;
    while (PyDict_Next(self->path_policies, &pos, &key, &value)) {
        PyObject *allow = PySequence_List(PyTuple_GET_ITEM(value, 0));
        PyObject *block = PySequence_List(PyTuple_GET_ITEM(value, 1));
        PyObject *pair = (allow && block) ? PyTuple_Pack(2, allow, block) : NULL;
        Py_XDECREF(allow); Py_XDECREF(block);
        if (!pair) goto error;
        int rc = PyDict_SetItem(backup->paths, key, pair);
        Py_DECREF(pair);
        if (rc < 0) goto error;
    }
    return 0;
 error:
    backup_free(backup);
    return -1;
}

static PyObject *
finish_policy_change(AnotaSyscallObject *self, PolicyBackup *backup, PyObject *result)
{
#ifndef MS_WINDOWS
    if (result != NULL && monitor_requested() &&
        sync_policy(self, (monitor_enabled && monitor_origin_pid == (long)getpid())
            ? monitor_target_pid : (long)getpid(), "replace") < 0) {
        Py_CLEAR(result);
    }
#endif
    if (result != NULL) {
        policy_generation++;
    }
    if (result == NULL) {
        Py_SETREF(self->blocked_syscalls, backup->blocked);
        Py_SETREF(self->allowed_syscalls, backup->allowed);
        Py_SETREF(self->path_policies, backup->paths);
        memset(backup, 0, sizeof(*backup));
    }
    backup_free(backup);
    return result;
}



/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */

static inline AnotaSyscallObject *
get_singleton_struct(void)
{
    return (AnotaSyscallObject *)anota_syscall_singleton;
}

static PyObject *canonical_scope_name(PyObject *, int, const char *);

static PyObject *
normalize_syscall_name(PyObject *name_obj)
{
    return canonical_scope_name(name_obj, 0, "syscall name");
}



/* ------------------------------------------------------------------------- */

static const char *const anota_scope_groups[] = {
    "FILE", "NETWORK", "READ", "WRITE", "OPEN", NULL
};

#define KIND_BIT(k) (1u << (k))
#define PATH_KINDS (KIND_BIT(POLICY_ENTRY_PATH) | KIND_BIT(POLICY_ENTRY_PATH_PREFIX) | \
                    KIND_BIT(POLICY_ENTRY_BASENAME))
#define ADDRESS_KINDS (KIND_BIT(POLICY_ENTRY_DOMAIN) | KIND_BIT(POLICY_ENTRY_IP))
#define URL_KINDS (KIND_BIT(POLICY_ENTRY_SCHEME) | KIND_BIT(POLICY_ENTRY_HOST))

#ifdef HAVE_PREADV2
#  define ANOTA_PREADV_NAME "PREADV2"
#else
#  define ANOTA_PREADV_NAME "PREADV"
#endif
#ifdef HAVE_PWRITEV2
#  define ANOTA_PWRITEV_NAME "PWRITEV2"
#else
#  define ANOTA_PWRITEV_NAME "PWRITEV"
#endif

static const struct { const char *scope; unsigned kinds; } inprocess_scopes[] = {
    {"READ", PATH_KINDS}, {"WRITE", PATH_KINDS}, {"OPEN", PATH_KINDS},
    {"FILE", PATH_KINDS}, {"OPENAT", PATH_KINDS},
    {"EXECVE", PATH_KINDS}, {"EXECVEAT", PATH_KINDS},
    {"UNLINK", PATH_KINDS}, {"UNLINKAT", PATH_KINDS}, {"RMDIR", PATH_KINDS},
    {"RENAME", PATH_KINDS}, {"RENAMEAT", PATH_KINDS}, {"RENAMEAT2", PATH_KINDS},
    {"MKDIR", PATH_KINDS}, {"MKDIRAT", PATH_KINDS},
    {"CHMOD", PATH_KINDS}, {"FCHMODAT", PATH_KINDS}, {"FCHMODAT2", PATH_KINDS},
    {"FCHMOD", PATH_KINDS}, {"CHOWN", PATH_KINDS}, {"LCHOWN", PATH_KINDS},
    {"FCHOWNAT", PATH_KINDS}, {"FCHOWN", PATH_KINDS},
    {"SYMLINK", PATH_KINDS}, {"SYMLINKAT", PATH_KINDS}, {"LINK", PATH_KINDS},
    {"LINKAT", PATH_KINDS}, {"GETDENTS64", PATH_KINDS}, {"GETDENTS", PATH_KINDS},
    {"TRUNCATE", PATH_KINDS}, {"FTRUNCATE", PATH_KINDS}, {"UTIMENSAT", PATH_KINDS},
    {"UTIMES", PATH_KINDS}, {"UTIME", PATH_KINDS}, {"FUTIMESAT", PATH_KINDS},
    {"SETXATTR", PATH_KINDS}, {"LSETXATTR", PATH_KINDS}, {"FSETXATTR", PATH_KINDS},
    {"REMOVEXATTR", PATH_KINDS}, {"LREMOVEXATTR", PATH_KINDS},
    {"FREMOVEXATTR", PATH_KINDS},
    {"SENDTO", ADDRESS_KINDS}, {"SENDMSG", ADDRESS_KINDS},
#ifdef HAVE_PREAD
    {"PREAD64", PATH_KINDS},
#endif
#ifdef HAVE_READV
    {"READV", PATH_KINDS},
#endif
#if defined(HAVE_PREADV) || defined(HAVE_PREADV2)
    {ANOTA_PREADV_NAME, PATH_KINDS},
#endif
#ifdef HAVE_PWRITE
    {"PWRITE64", PATH_KINDS},
#endif
#ifdef HAVE_WRITEV
    {"WRITEV", PATH_KINDS},
#endif
#if defined(HAVE_PWRITEV) || defined(HAVE_PWRITEV2)
    {ANOTA_PWRITEV_NAME, PATH_KINDS},
#endif
#if defined(HAVE_SENDFILE) && defined(__linux__)
    {"SENDFILE", PATH_KINDS},
#endif
#ifdef HAVE_COPY_FILE_RANGE
    {"COPY_FILE_RANGE", PATH_KINDS},
#endif
#ifdef HAVE_SPLICE
    {"SPLICE", PATH_KINDS},
#endif
    {"CONNECT", ADDRESS_KINDS}, {"BIND", ADDRESS_KINDS},
    {"SOCKET", KIND_BIT(POLICY_ENTRY_PROTOCOL)},
    {"NETWORK", URL_KINDS | ADDRESS_KINDS | KIND_BIT(POLICY_ENTRY_PROTOCOL)},
    {"URL", URL_KINDS | KIND_BIT(POLICY_ENTRY_URL)},
    {NULL, 0}
};

static const char *const inprocess_names[] = {
    "OPEN", "OPENAT", "EXECVE", "EXECVEAT", "SOCKET", "CONNECT", "BIND",
    "SENDTO", "SENDMSG",
#ifdef HAVE_PREAD
    "PREAD64",
#endif
#ifdef HAVE_READV
    "READV",
#endif
#if defined(HAVE_PREADV) || defined(HAVE_PREADV2)
    ANOTA_PREADV_NAME,
#endif
#ifdef HAVE_PWRITE
    "PWRITE64",
#endif
#ifdef HAVE_WRITEV
    "WRITEV",
#endif
#if defined(HAVE_PWRITEV) || defined(HAVE_PWRITEV2)
    ANOTA_PWRITEV_NAME,
#endif
#if defined(HAVE_SENDFILE) && defined(__linux__)
    "SENDFILE",
#endif
#ifdef HAVE_COPY_FILE_RANGE
    "COPY_FILE_RANGE",
#endif
#ifdef HAVE_SPLICE
    "SPLICE",
#endif
    "UNLINK", "UNLINKAT", "RMDIR", "RENAME", "RENAMEAT", "RENAMEAT2", "MKDIR",
    "MKDIRAT", "CHMOD", "FCHMODAT", "FCHMODAT2", "FCHMOD", "CHOWN", "LCHOWN",
    "FCHOWNAT", "FCHOWN", "SYMLINK", "SYMLINKAT", "LINK", "LINKAT", "GETDENTS64",
    "GETDENTS", "TRUNCATE", "FTRUNCATE", "UTIMENSAT", "UTIMES", "UTIME",
    "FUTIMESAT", "SETXATTR", "LSETXATTR", "FSETXATTR", "REMOVEXATTR",
    "LREMOVEXATTR", "FREMOVEXATTR",
    "FILE", "READ", "WRITE", "NETWORK", NULL
};

static unsigned
inprocess_kinds(const char *scope)
{
    for (int i = 0; inprocess_scopes[i].scope; i++) {
        if (strcmp(inprocess_scopes[i].scope, scope) == 0) {
            return inprocess_scopes[i].kinds;
        }
    }
    return 0;
}

static const char *
kind_field_name(int kind)
{
    switch (kind) {
    case POLICY_ENTRY_PATH: case POLICY_ENTRY_PATH_PREFIX: return "PATH";
    case POLICY_ENTRY_DOMAIN: return "DOMAIN";
    case POLICY_ENTRY_IP: return "IP";
    case POLICY_ENTRY_PROTOCOL: return "PROTOCOL";
    case POLICY_ENTRY_SCHEME: return "SCHEME";
    case POLICY_ENTRY_HOST: return "HOST";
    case POLICY_ENTRY_BASENAME: return "BASENAME";
    default: return "?";
    }
}

static int
is_toctou_scope(const char *text)
{
    return strcmp(text, "TOCTOU") == 0 || strcmp(text, "TOCTOU_CHECK") == 0 ||
           strcmp(text, "TOCTOU_CREATE") == 0;
}

static int
name_in_table(const char *name, const char *const *table)
{
    for (; *table; table++) {
        if (strcmp(*table, name) == 0) return 1;
    }
    return 0;
}

static long
syscall_number(const char *name)
{
    for (int i = 0; anota_syscall_table[i].name; i++) {
        if (strcmp(anota_syscall_table[i].name, name) == 0) {
            return (long)anota_syscall_table[i].nr;
        }
    }
    return -1;
}

static const char *
syscall_name_of(unsigned long nr)
{
    for (int i = 0; anota_syscall_table[i].name; i++) {
        if (anota_syscall_table[i].nr == nr) return anota_syscall_table[i].name;
    }
    return NULL;
}

static PyObject *
safe_name_repr(PyObject *obj)
{
    PyObject *exact = PyUnicode_Check(obj) ? PyUnicode_FromObject(obj) : NULL;
    PyObject *text = exact ? PyObject_Repr(exact) : NULL;
    Py_XDECREF(exact);
    if (text == NULL) {
        PyErr_Clear();
        text = PyUnicode_FromString("<invalid name>");
    }
    return text;
}

static PyObject *
canonical_scope_name(PyObject *name_obj, int allow_url, const char *what)
{
    if (!PyUnicode_Check(name_obj)) {
        PyErr_Format(PyExc_TypeError, "%s must be str, got %.50s",
                     what, Py_TYPE(name_obj)->tp_name);
        return NULL;
    }
    if (PyUnicode_READY(name_obj) < 0) return NULL;
    PyObject *upper = NULL;
    const char *text = NULL;
    Py_ssize_t size = 0;
    int ok = 0;
    if (PyUnicode_IS_ASCII(name_obj)) {
        PyObject *exact = PyUnicode_FromObject(name_obj);
        if (exact == NULL) return NULL;
        upper = PyObject_CallMethod(exact, "upper", NULL);
        Py_DECREF(exact);
        if (upper == NULL) return NULL;
        text = PyUnicode_AsUTF8AndSize(upper, &size);
        if (text == NULL) { Py_DECREF(upper); return NULL; }
        ok = (size_t)size == strlen(text);
    }
    if (ok && strcmp(text, "EXECV") == 0) {
        Py_SETREF(upper, PyUnicode_FromString("EXECVE"));
        return upper;
    }
    if (ok) {
        ok = name_in_table(text, anota_scope_groups) ||
             syscall_number(text) >= 0 ||
             (allow_url && (strcmp(text, "URL") == 0 || is_toctou_scope(text)));
        if (!ok && strncmp(text, "SYSCALL_", 8) == 0 && text[8] != '\0' &&
                size - 8 <= 10) {
            unsigned long long n = 0;
            ok = 1;
            for (const char *c = text + 8; *c; c++) {
                if (*c < '0' || *c > '9') { ok = 0; break; }
                n = n * 10 + (unsigned long long)(*c - '0');
            }
            if (ok && n <= 0xffffffffULL) {
                const char *known = syscall_name_of((unsigned long)n);
                Py_SETREF(upper, known ? PyUnicode_FromString(known)
                                       : PyUnicode_FromFormat("SYSCALL_%llu", n));
                return upper;
            }
            ok = 0;
        }
    }
    if (!ok) {
        Py_XDECREF(upper);
        PyObject *shown = safe_name_repr(name_obj);
        if (shown == NULL) return NULL;
        PyErr_Format(PyExc_ValueError,
                     "unknown %s %U: expected a Linux syscall name (e.g. "
                     "\"openat\", \"execve\"), SYSCALL_<number>, or one of the "
                     "groups FILE, NETWORK, OPEN, READ, WRITE%s",
                     what, shown,
                     allow_url ? ", URL, TOCTOU, TOCTOU_CHECK, TOCTOU_CREATE" : "");
        Py_DECREF(shown);
        return NULL;
    }
    return upper;
}

static PyObject *
normalize_domain_value(PyObject *value)
{
    PyObject *text = PyUnicode_FromObject(value);
    PyObject *lower = NULL;
    if (text == NULL) {
        return NULL;
    }
    lower = PyObject_CallMethod(text, "casefold", NULL);
    Py_DECREF(text);
    return lower;
}

static PyObject *
normalize_url_value(PyObject *value, int kind)
{
    if (!PyUnicode_Check(value) || PyUnicode_GET_LENGTH(value) == 0 ||
        PyUnicode_FindChar(value, 0, 0, PyUnicode_GET_LENGTH(value), 1) >= 0) {
        PyErr_SetString(PyExc_ValueError, "URL policy values must be nonempty strings without NUL");
        return NULL;
    }
    PyObject *module = PyImport_ImportModule("anota_url");
    if (!module) return NULL;
    PyObject *result = PyObject_CallMethod(module,
        kind == POLICY_ENTRY_HOST ? "normalize_host" : "normalize_scheme", "O", value);
    Py_DECREF(module);
    return result;
}

typedef struct {
    const char *name;
    int number;
} ProtocolNameMap;

static const ProtocolNameMap protocol_name_map[] = {
    {"ICMP", 1},
    {"TCP", 6},
    {"UDP", 17},
    {"ICMPV6", 58},
    {"RAW", 255},
    {"SCTP", 132},
    {"IPPROTO_TCP", 6},
    {"IPPROTO_UDP", 17},
    {"IPPROTO_ICMP", 1},
    {"IPPROTO_ICMPV6", 58},
    {"IPPROTO_RAW", 255},
    {"IPPROTO_SCTP", 132},
    {NULL, 0}
};

static int
protocol_name_to_number(const char *name, int *out_number)
{
    for (const ProtocolNameMap *entry = protocol_name_map;
         entry->name != NULL;
         entry++) {
        if (strcmp(entry->name, name) == 0) {
            *out_number = entry->number;
            return 0;
        }
    }
    return -1;
}

static PyObject *
normalize_protocol_value(PyObject *value)
{
    long proto_num;
    if (PyLong_Check(value)) {
        proto_num = PyLong_AsLong(value);
        if (proto_num == -1 && PyErr_Occurred()) {
            return NULL;
        }
        return PyUnicode_FromFormat("%ld", proto_num);
    }
    PyObject *text = PyUnicode_FromObject(value);
    if (text == NULL) {
        return NULL;
    }
    PyObject *upper = PyObject_CallMethod(text, "upper", NULL);
    Py_DECREF(text);
    if (upper == NULL) {
        return NULL;
    }
    Py_ssize_t size;
    const char *raw = PyUnicode_AsUTF8AndSize(upper, &size);
    if (raw == NULL) {
        Py_DECREF(upper);
        return NULL;
    }
    int all_digits = 1;
    for (Py_ssize_t i = 0; i < size; i++) {
        if (raw[i] < '0' || raw[i] > '9') {
            all_digits = 0;
            break;
        }
    }
    if (size == 1 && raw[0] == '*') {
        return upper;
    }
    if (all_digits && size > 0) {
        PyObject *num = PyLong_FromUnicodeObject(upper, 10);
        if (num == NULL) {
            Py_DECREF(upper);
            return NULL;
        }
        proto_num = PyLong_AsLong(num);
        Py_DECREF(num);
        if (proto_num == -1 && PyErr_Occurred()) {
            Py_DECREF(upper);
            return NULL;
        }
        Py_DECREF(upper);
        return PyUnicode_FromFormat("%ld", proto_num);
    }
    int numeric_proto = 0;
    if (protocol_name_to_number(raw, &numeric_proto) == 0) {
        Py_DECREF(upper);
        return PyUnicode_FromFormat("%d", numeric_proto);
    }
    PyErr_Format(PyExc_ValueError,
                 "unknown protocol name '%s' (use a number like 6 for TCP)",
                 raw);
    Py_DECREF(upper);
    return NULL;
}

static int
equals_ignore_case(const char *a, const char *b)
{
    unsigned char ca, cb;
    while (*a && *b) {
        ca = (unsigned char)*a;
        cb = (unsigned char)*b;
        if (tolower(ca) != tolower(cb)) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

static PyObject *
ensure_policy_tuple(AnotaSyscallObject *self, PyObject *op_name, int create)
{
    PyObject *policy = PyDict_GetItemWithError(self->path_policies, op_name);
    if (policy != NULL || PyErr_Occurred()) {
        return policy;
    }
    if (!create) {
        return NULL;
    }
    PyObject *allow_list = PyList_New(0);
    PyObject *block_list = NULL;
    PyObject *tuple = NULL;

    if (allow_list == NULL) {
        return NULL;
    }
    block_list = PyList_New(0);
    if (block_list == NULL) {
        Py_DECREF(allow_list);
        return NULL;
    }
    tuple = PyTuple_New(2);
    if (tuple == NULL) {
        Py_DECREF(allow_list);
        Py_DECREF(block_list);
        return NULL;
    }
    PyTuple_SET_ITEM(tuple, POLICY_ALLOW_INDEX, allow_list);
    PyTuple_SET_ITEM(tuple, POLICY_BLOCK_INDEX, block_list);
    if (PyDict_SetItem(self->path_policies, op_name, tuple) < 0) {
        Py_DECREF(tuple);
        return NULL;
    }
    Py_DECREF(tuple);
    return PyDict_GetItemWithError(self->path_policies, op_name);
}

static PyObject *
operation_get_policy(AnotaSyscallOperationObject *op)
{
    return ensure_policy_tuple(op->owner, op->op_name, 1);
}


/* ------------------------------------------------------------------------- */

typedef enum {
    M_LEGACY = 1,
    M_LEGACY_DIR,
    M_EXACT,
    M_DIR,
    M_SEGMENTS,
    M_BASENAME,
    M_CIDR,
    M_ANYIP,
    M_DOMAIN_V1,
} MatcherKind;

typedef struct {
    PyObject_HEAD
    int kind;
    int encoded;
    int matcher;
    char sep;
    char icase;
    PyObject *wire;
    PyObject *pattern;
    int af, prefix;
    unsigned char net[16];
    long mode_any;
    PyObject *parts;
} AnotaRuleObject;

#define RULE(o) ((AnotaRuleObject *)(o))

static void
rule_dealloc(AnotaRuleObject *r)
{
    Py_XDECREF(r->wire);
    Py_XDECREF(r->pattern);
    Py_XDECREF(r->parts);
    PyObject_Del(r);
}

static PyObject *
rule_repr(AnotaRuleObject *r)
{
    return PyUnicode_FromFormat("<ANOTA_SYSCALL rule %d %R>", r->encoded, r->wire);
}

static PyObject *
rule_get_wire(AnotaRuleObject *r, void *Py_UNUSED(closure))
{
    return rule_wire_list((PyObject *)r);
}

static PyGetSetDef rule_getset[] = {
    {"wire", (getter)rule_get_wire, NULL,
     PyDoc_STR("[encoded-kind, value] as sent to the eBPF daemon"), NULL},
    {NULL}
};

static PyObject *
rule_richcompare(PyObject *a, PyObject *b, int op)
{
    if (Py_TYPE(b) != Py_TYPE(a) || (op != Py_EQ && op != Py_NE)) {
        Py_RETURN_NOTIMPLEMENTED;
    }
    int eq = RULE(a)->encoded == RULE(b)->encoded && RULE(a)->mode_any == RULE(b)->mode_any;
    if (eq) {
        eq = PyUnicode_Compare(RULE(a)->wire, RULE(b)->wire) == 0;
        if (PyErr_Occurred()) return NULL;
    }
    if (eq && (RULE(a)->parts || RULE(b)->parts)) {
        eq = RULE(a)->parts && RULE(b)->parts &&
             PyObject_RichCompareBool(RULE(a)->parts, RULE(b)->parts, Py_EQ) == 1;
        if (PyErr_Occurred()) return NULL;
    }
    if (eq && RULE(a)->pattern && RULE(b)->pattern) {
        eq = PyBytes_GET_SIZE(RULE(a)->pattern) == PyBytes_GET_SIZE(RULE(b)->pattern) &&
             memcmp(PyBytes_AS_STRING(RULE(a)->pattern), PyBytes_AS_STRING(RULE(b)->pattern),
                    (size_t)PyBytes_GET_SIZE(RULE(a)->pattern)) == 0;
    }
    return PyBool_FromLong(op == Py_EQ ? eq : !eq);
}

static PyTypeObject AnotaRule_Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "ANOTA_SYSCALL_RULE",
    .tp_basicsize = sizeof(AnotaRuleObject),
    .tp_dealloc = (destructor)rule_dealloc,
    .tp_repr = (reprfunc)rule_repr,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "Compiled ANOTA_SYSCALL rule entry (internal)",
    .tp_richcompare = rule_richcompare,
    .tp_getset = rule_getset,
};

static int
wildcard_match(const char *p, Py_ssize_t plen, const char *v, Py_ssize_t vlen)
{
    Py_ssize_t pi = 0, vi = 0, star = -1, retry = 0;
    while (vi < vlen) {
        if (pi < plen && p[pi] == '*') {
            star = pi++;
            retry = vi;
        }
        else if (pi < plen && p[pi] == v[vi]) {
            pi++;
            vi++;
        }
        else if (star >= 0) {
            vi = ++retry;
            pi = star + 1;
        }
        else {
            return 0;
        }
    }
    while (pi < plen && p[pi] == '*') pi++;
    return pi == plen;
}

typedef struct { const char *s; Py_ssize_t n; } Seg;

static Py_ssize_t
split_segments(const char *s, Py_ssize_t n, char sep, Seg **out)
{
    Py_ssize_t count = 1;
    if (sep == '/' && n == 1 && s[0] == '/') n = 0;
    for (Py_ssize_t i = 0; i < n; i++) if (s[i] == sep) count++;
    Seg *segs = PyMem_Malloc(sizeof(Seg) * (size_t)count);
    if (segs == NULL) { PyErr_NoMemory(); return -1; }
    Py_ssize_t k = 0, start = 0;
    for (Py_ssize_t i = 0; i <= n; i++) {
        if (i == n || s[i] == sep) {
            segs[k].s = s + start;
            segs[k].n = i - start;
            k++;
            start = i + 1;
        }
    }
    *out = segs;
    return count;
}

static int
seg_is_any(const Seg *g)
{
    return g->n == 2 && g->s[0] == '*' && g->s[1] == '*';
}

static int
segments_match(const Seg *pat, Py_ssize_t np, const Seg *txt, Py_ssize_t nt)
{
    Py_ssize_t pi = 0, ti = 0, star = -1, retry = 0;
    while (ti < nt) {
        if (pi < np && seg_is_any(&pat[pi])) {
            star = pi++;
            retry = ti;
            continue;
        }
        if (pi < np && wildcard_match(pat[pi].s, pat[pi].n, txt[ti].s, txt[ti].n)) {
            pi++;
            ti++;
            continue;
        }
        if (star < 0) return 0;
        ti = ++retry;
        pi = star + 1;
    }
    while (pi < np && seg_is_any(&pat[pi])) pi++;
    return pi == np;
}

static int
glob_segments_match(const char *p, Py_ssize_t pn, const char *t, Py_ssize_t tn, char sep)
{
    Seg *ps = NULL, *ts = NULL;
    Py_ssize_t np = split_segments(p, pn, sep, &ps);
    if (np < 0) return -1;
    Py_ssize_t nt = split_segments(t, tn, sep, &ts);
    if (nt < 0) { PyMem_Free(ps); return -1; }
    int r = segments_match(ps, np, ts, nt);
    PyMem_Free(ps);
    PyMem_Free(ts);
    return r;
}

static int
parse_ip_text(const char *text, int *af, unsigned char out[16])
{
    if (inet_pton(AF_INET, text, out) == 1) { *af = AF_INET; return 1; }
    if (inet_pton(AF_INET6, text, out) == 1) { *af = AF_INET6; return 1; }
    return 0;
}

static void
canonical_ip(int *af, unsigned char addr[16])
{
    static const unsigned char mapped[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    if (*af == AF_INET6 && memcmp(addr, mapped, 12) == 0) {
        memmove(addr, addr + 12, 4);
        *af = AF_INET;
    }
}

static int
in_prefix(int naf, const unsigned char *net, int prefix,
          int aaf, const unsigned char *addr)
{
    if (naf != aaf) return 0;
    int full = prefix / 8, rest = prefix % 8;
    if (memcmp(net, addr, (size_t)full) != 0) return 0;
    if (rest) {
        unsigned char mask = (unsigned char)(0xff << (8 - rest));
        if ((net[full] & mask) != (addr[full] & mask)) return 0;
    }
    return 1;
}

static PyObject *
normalize_abs_bytes(const char *p, Py_ssize_t n)
{
    PyObject *out = PyBytes_FromStringAndSize(NULL, n + 1);
    if (out == NULL) return NULL;
    char *o = PyBytes_AS_STRING(out);
    Py_ssize_t len = 0, i = 0;
    while (i < n) {
        while (i < n && p[i] == '/') i++;
        Py_ssize_t start = i;
        while (i < n && p[i] != '/') i++;
        Py_ssize_t seg = i - start;
        if (seg == 0 || (seg == 1 && p[start] == '.')) continue;
        if (seg == 2 && p[start] == '.' && p[start + 1] == '.') {
            while (len > 0 && o[len - 1] != '/') len--;
            if (len > 0) len--;
            continue;
        }
        o[len++] = '/';
        memcpy(o + len, p + start, (size_t)seg);
        len += seg;
    }
    if (len == 0) o[len++] = '/';
    if (_PyBytes_Resize(&out, len) < 0) return NULL;
    return out;
}

static PyObject *
anchor_path(const char *p, Py_ssize_t n, PyObject *base)
{
    if (n > 0 && p[0] == '/') return normalize_abs_bytes(p, n);
    Py_ssize_t bn = PyBytes_GET_SIZE(base);
    PyObject *joined = PyBytes_FromStringAndSize(NULL, bn + 1 + n);
    if (joined == NULL) return NULL;
    char *j = PyBytes_AS_STRING(joined);
    memcpy(j, PyBytes_AS_STRING(base), (size_t)bn);
    j[bn] = '/';
    memcpy(j + bn + 1, p, (size_t)n);
    PyObject *r = normalize_abs_bytes(j, bn + 1 + n);
    Py_DECREF(joined);
    return r;
}

typedef enum {
    FD_ERROR = -1,
    FD_PATH = 0,
    FD_NOT_A_FILE,
    FD_UNKNOWN,
} FdKind;

static FdKind
fd_lookup(int fd, PyObject **path)
{
    *path = NULL;
#ifdef __linux__
    char link[64], buf[MAXPATHLEN + 1];
    if (fd < 0) return FD_NOT_A_FILE;
    PyOS_snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, buf, sizeof(buf));
    if (n < 0) {
        if (fcntl(fd, F_GETFD) < 0 && errno == EBADF) return FD_NOT_A_FILE;
        return FD_UNKNOWN;
    }
    if ((size_t)n >= sizeof(buf)) return FD_UNKNOWN;
    if (n == 0 || buf[0] != '/') return FD_NOT_A_FILE;
    static const char deleted[] = " (deleted)";
    size_t dl = sizeof(deleted) - 1;
    if ((size_t)n > dl && memcmp(buf + n - dl, deleted, dl) == 0) {
        struct stat fst;
        if (fstat(fd, &fst) < 0 || fst.st_nlink != 0) return FD_UNKNOWN;
        n -= (ssize_t)dl;
    }
    *path = PyBytes_FromStringAndSize(buf, n);
    return *path ? FD_PATH : FD_ERROR;
#else
    return FD_UNKNOWN;
#endif
}

static PyObject *
fd_path(int fd)
{
    PyObject *path;
    if (fd_lookup(fd, &path) != FD_PATH) {
        return NULL;
    }
    return path;
}

static PyObject *
path_base(int dir_fd)
{
    if (dir_fd == ANOTA_DIR_FD_CWD) {
        char buf[MAXPATHLEN + 1];
        if (getcwd(buf, sizeof(buf)) == NULL) return NULL;
        return PyBytes_FromString(buf);
    }
    return fd_path(dir_fd);
}

static PyObject *
ascii_lower_bytes(PyObject *b)
{
    Py_ssize_t n = PyBytes_GET_SIZE(b);
    PyObject *r = PyBytes_FromStringAndSize(NULL, n);
    if (r == NULL) return NULL;
    char *s = PyBytes_AS_STRING(r);
    memcpy(s, PyBytes_AS_STRING(b), (size_t)n);
    for (Py_ssize_t i = 0; i < n; i++) {
        if (s[i] >= 'A' && s[i] <= 'Z') s[i] = (char)(s[i] - 'A' + 'a');
    }
    return r;
}

static int
contains_star(PyObject *text)
{
    if (PyUnicode_READY(text) < 0) return -1;
    return PyUnicode_FindChar(text, '*', 0, PyUnicode_GET_LENGTH(text), 1) >= 0;
}

static AnotaRuleObject *
rule_new(int kind, PyObject *wire)
{
    if (PyType_Ready(&AnotaRule_Type) < 0) return NULL;
    int star = contains_star(wire);
    if (star < 0) return NULL;
    AnotaRuleObject *r = PyObject_New(AnotaRuleObject, &AnotaRule_Type);
    if (r == NULL) return NULL;
    r->kind = kind;
    r->encoded = kind | (star ? POLICY_ENTRY_FLAG_WILDCARD : 0);
    r->matcher = M_LEGACY;
    r->sep = '/';
    r->icase = 0;
    r->af = 0;
    r->prefix = 0;
    memset(r->net, 0, sizeof(r->net));
    Py_INCREF(wire);
    r->wire = wire;
    r->pattern = NULL;
    r->mode_any = 0;
    r->parts = NULL;
    return r;
}

static int
warn_v1(PyObject *msg)
{
    if (msg == NULL) return -1;
    const char *text = PyUnicode_AsUTF8(msg);
    int rc = text ? PyErr_WarnEx(PyExc_DeprecationWarning, text, 1) : -1;
    Py_DECREF(msg);
    return rc;
}

static int
set_pattern(AnotaRuleObject *r, PyObject *bytes)
{
    if (bytes == NULL) return -1;
    if (r->icase) {
        PyObject *low = ascii_lower_bytes(bytes);
        Py_DECREF(bytes);
        if (low == NULL) return -1;
        bytes = low;
    }
    Py_XSETREF(r->pattern, bytes);
    return 0;
}

static int
check_glob(const char *p, Py_ssize_t n, char sep, PyObject *wire)
{
    Seg *segs = NULL;
    Py_ssize_t count = split_segments(p, n, sep, &segs);
    if (count < 0) return -1;
    int bad = 0, empty = 0;
    for (Py_ssize_t i = 0; i < count; i++) {
        if (seg_is_any(&segs[i])) continue;
        for (Py_ssize_t k = 0; k + 1 < segs[i].n; k++) {
            if (segs[i].s[k] == '*' && segs[i].s[k + 1] == '*') bad = 1;
        }
        if (sep == '.' && segs[i].n == 0) empty = 1;
    }
    PyMem_Free(segs);
    if (bad) {
        PyErr_Format(PyExc_ValueError, "'**' must be a whole %s in %R",
                     sep == '/' ? "path segment" : "label", wire);
        return -1;
    }
    if (empty) {
        PyErr_Format(PyExc_ValueError, "%R has an empty label", wire);
        return -1;
    }
    return 0;
}

static PyObject *
compile_path_rule(PyObject *value, int icase, PyObject *cwd)
{
    PyObject *raw = NULL, *wire = NULL, *path = NULL;
    AnotaRuleObject *r = NULL;
    if (!PyUnicode_FSConverter(value, &raw)) return NULL;
    if (PyBytes_GET_SIZE(raw) >= 5 && memcmp(PyBytes_AS_STRING(raw), "{cwd}", 5) == 0) {
        if (cwd == NULL) {
            PyErr_SetString(PyExc_OSError, "cannot expand {cwd}: no current directory");
            Py_DECREF(raw);
            return NULL;
        }
        PyObject *expanded = PyBytes_FromFormat("%s%s", PyBytes_AS_STRING(cwd),
                                                PyBytes_AS_STRING(raw) + 5);
        Py_DECREF(raw);
        if (expanded == NULL) return NULL;
        raw = expanded;
    }
    const char *p = PyBytes_AS_STRING(raw);
    Py_ssize_t n = PyBytes_GET_SIZE(raw);
    if (n == 0) {
        PyErr_SetString(PyExc_ValueError, "empty PATH value");
        goto error;
    }
    wire = PyUnicode_DecodeFSDefaultAndSize(p, n);
    if (wire == NULL) goto error;
    int dir = p[n - 1] == '/';
    int relative = p[0] != '/';
    if (relative && policy_version >= 2) {
        PyErr_Format(PyExc_ValueError,
                     "PATH %R must be absolute under policy version 2; use "
                     "BASENAME= for a file name, or \"/**\" for every path", wire);
        goto error;
    }
    if (relative && cwd == NULL) {
        PyErr_SetString(PyExc_OSError, "cannot anchor a relative PATH: no current directory");
        goto error;
    }
    path = anchor_path(p, n, cwd);
    if (path == NULL) goto error;
    r = rule_new(dir ? POLICY_ENTRY_PATH_PREFIX : POLICY_ENTRY_PATH, wire);
    if (r == NULL) goto error;
    r->icase = (char)icase;
    if (icase) r->encoded |= POLICY_ENTRY_FLAG_ICASE;
    const char *a = PyBytes_AS_STRING(path);
    Py_ssize_t an = PyBytes_GET_SIZE(path);
    int wild = memchr(a, '*', (size_t)an) != NULL;
    if (policy_version < 2) {
        if (relative) {
            PyObject *shown = PyUnicode_DecodeFSDefaultAndSize(a, an);
            if (shown == NULL) goto error;
            int rc = warn_v1(PyUnicode_FromFormat(
                "ANOTA_SYSCALL: relative PATH %R is anchored at the current "
                "directory and means %R; write an absolute path (for every path: "
                "\"/*\" in policy version 1, \"/**\" in version 2)", wire, shown));
            Py_DECREF(shown);
            if (rc < 0) goto error;
        }
        if (wild && warn_v1(PyUnicode_FromFormat(
                "ANOTA_SYSCALL: in PATH %R '*' also matches '/' (policy version 1); "
                "ANOTA_POLICY_VERSION=2 makes '*' match within one segment and "
                "'**' any number of segments", wire)) < 0) goto error;
        if (!dir) {
            r->matcher = M_LEGACY;
            Py_INCREF(path);
            if (set_pattern(r, path) < 0) goto error;
        }
        else {
            PyObject *d = an == 1 ? (Py_INCREF(path), path)
                                  : PyBytes_FromFormat("%s/", a);
            r->matcher = wild ? M_LEGACY : M_LEGACY_DIR;
            if (set_pattern(r, d) < 0) goto error;
        }
    }
    else if (!wild) {
        r->matcher = dir ? M_DIR : M_EXACT;
        Py_INCREF(path);
        if (set_pattern(r, path) < 0) goto error;
    }
    else {
        if (check_glob(a, an, '/', wire) < 0) goto error;
        r->matcher = M_SEGMENTS;
        r->sep = '/';
        PyObject *g = (dir && an > 1) ? PyBytes_FromFormat("%s/**", a)
                                      : (Py_INCREF(path), path);
        if (set_pattern(r, g) < 0) goto error;
    }
    Py_DECREF(raw);
    Py_DECREF(wire);
    Py_DECREF(path);
    return (PyObject *)r;
 error:
    Py_XDECREF(raw);
    Py_XDECREF(wire);
    Py_XDECREF(path);
    Py_XDECREF(r);
    return NULL;
}

static PyObject *
compile_basename_rule(PyObject *value, int icase)
{
    PyObject *raw = NULL, *wire = NULL;
    AnotaRuleObject *r = NULL;
    if (!PyUnicode_FSConverter(value, &raw)) return NULL;
    const char *p = PyBytes_AS_STRING(raw);
    Py_ssize_t n = PyBytes_GET_SIZE(raw);
    wire = PyUnicode_DecodeFSDefaultAndSize(p, n);
    if (wire == NULL) goto error;
    if (n == 0 || memchr(p, '/', (size_t)n) != NULL || strcmp(p, ".") == 0 ||
        strcmp(p, "..") == 0) {
        PyErr_Format(PyExc_ValueError, "BASENAME %R must be one file name", wire);
        goto error;
    }
    if (policy_version >= 2 && strstr(p, "**") != NULL) {
        PyErr_Format(PyExc_ValueError, "'**' is invalid in BASENAME %R", wire);
        goto error;
    }
    r = rule_new(POLICY_ENTRY_BASENAME, wire);
    if (r == NULL) goto error;
    r->matcher = M_BASENAME;
    r->icase = (char)icase;
    if (icase) r->encoded |= POLICY_ENTRY_FLAG_ICASE;
    Py_INCREF(raw);
    if (set_pattern(r, raw) < 0) goto error;
    Py_DECREF(raw);
    Py_DECREF(wire);
    return (PyObject *)r;
 error:
    Py_XDECREF(raw);
    Py_XDECREF(wire);
    Py_XDECREF(r);
    return NULL;
}

static int
parse_cidr(AnotaRuleObject *r, const char *v)
{
    if (strcmp(v, "*") == 0) {
        r->matcher = M_ANYIP;
        return 0;
    }
    if (strchr(v, '*') != NULL) {
        unsigned char oct[4] = {0, 0, 0, 0};
        int numeric = 0, parts = 0, seen_star = 0;
        const char *c = v;
        if (strchr(v, ':') != NULL) goto bad_wild;
        for (;;) {
            const char *e = strchr(c, '.');
            size_t len = e ? (size_t)(e - c) : strlen(c);
            if (++parts > 4) goto bad_wild;
            if (len == 1 && c[0] == '*') {
                seen_star = 1;
            }
            else {
                if (seen_star || len == 0 || len > 3) goto bad_wild;
                int val = 0;
                for (size_t i = 0; i < len; i++) {
                    if (c[i] < '0' || c[i] > '9') goto bad_wild;
                    val = val * 10 + (c[i] - '0');
                }
                if (val > 255) goto bad_wild;
                oct[numeric++] = (unsigned char)val;
            }
            if (!e) break;
            c = e + 1;
        }
        r->matcher = M_CIDR;
        r->af = AF_INET;
        memcpy(r->net, oct, 4);
        r->prefix = 8 * numeric;
        return 0;
     bad_wild:
        PyErr_Format(PyExc_ValueError,
                     "IP wildcard %R is not a whole-octet IPv4 prefix; use CIDR "
                     "notation (e.g. \"10.0.0.0/8\")", r->wire);
        return -1;
    }
    char addr[INET6_ADDRSTRLEN + 1];
    const char *slash = strchr(v, '/');
    size_t alen = slash ? (size_t)(slash - v) : strlen(v);
    int af;
    if (alen >= sizeof(addr)) goto bad;
    memcpy(addr, v, alen);
    addr[alen] = '\0';
    if (!parse_ip_text(addr, &af, r->net)) goto bad;
    if (slash == NULL) {
        canonical_ip(&af, r->net);
        r->af = af;
        r->prefix = af == AF_INET ? 32 : 128;
    }
    else {
        int bits = af == AF_INET ? 32 : 128, prefix = 0;
        const char *pn = slash + 1;
        if (*pn == '\0' || strlen(pn) > 3) goto bad_prefix;
        for (; *pn; pn++) {
            if (*pn < '0' || *pn > '9') goto bad_prefix;
            prefix = prefix * 10 + (*pn - '0');
        }
        if (prefix > bits) goto bad_prefix;
        r->af = af;
        r->prefix = prefix;
    }
    r->matcher = M_CIDR;
    return 0;
 bad:
    PyErr_Format(PyExc_ValueError, "invalid IP address %R", r->wire);
    return -1;
 bad_prefix:
    PyErr_Format(PyExc_ValueError, "invalid prefix length in %R", r->wire);
    return -1;
}

static PyObject *
host_name(PyObject *value)
{
    PyObject *exact = PyUnicode_FromObject(value);
    if (exact == NULL) return NULL;
    PyObject *low = PyObject_CallMethod(exact, "lower", NULL);
    Py_DECREF(exact);
    if (low == NULL) return NULL;
    Py_ssize_t n = PyUnicode_GET_LENGTH(low);
    if (n > 1 && PyUnicode_READ_CHAR(low, n - 1) == '.') {
        Py_SETREF(low, PyUnicode_Substring(low, 0, n - 1));
    }
    return low;
}

static int
compile_label_glob(AnotaRuleObject *r, PyObject *norm)
{
    PyObject *b = PyUnicode_AsUTF8String(norm);
    if (b == NULL) return -1;
    if (check_glob(PyBytes_AS_STRING(b), PyBytes_GET_SIZE(b), '.', r->wire) < 0) {
        Py_DECREF(b);
        return -1;
    }
    r->matcher = M_SEGMENTS;
    r->sep = '.';
    r->icase = 1;
    return set_pattern(r, b);
}

static PyObject *
compile_text_rule(int kind, PyObject *value)
{
    AnotaRuleObject *r = NULL;
    PyObject *text = NULL, *norm = NULL;
    if (kind == POLICY_ENTRY_PROTOCOL && PyLong_Check(value) && !PyBool_Check(value)) {
        long num = PyLong_AsLong(value);
        if (num == -1 && PyErr_Occurred()) return NULL;
        text = PyUnicode_FromFormat("%ld", num);
    }
    else {
        if (!PyUnicode_Check(value)) {
            PyErr_Format(PyExc_TypeError, "%s policy values must be str, got %.50s",
                         kind == POLICY_ENTRY_IP ? "IP" :
                         kind == POLICY_ENTRY_DOMAIN ? "DOMAIN" :
                         kind == POLICY_ENTRY_PROTOCOL ? "PROTOCOL" :
                         kind == POLICY_ENTRY_SCHEME ? "SCHEME" : "HOST",
                         Py_TYPE(value)->tp_name);
            return NULL;
        }
        text = PyUnicode_FromObject(value);
    }
    if (text == NULL || PyUnicode_READY(text) < 0) goto error;
    if (PyUnicode_GET_LENGTH(text) == 0 ||
        PyUnicode_FindChar(text, 0, 0, PyUnicode_GET_LENGTH(text), 1) >= 0) {
        PyErr_SetString(PyExc_ValueError, "empty or NUL-containing policy value");
        goto error;
    }
    int wild = contains_star(text);
    if (wild < 0) goto error;
    r = rule_new(kind, text);
    if (r == NULL) goto error;
    switch (kind) {
    case POLICY_ENTRY_IP: {
        norm = PyObject_CallMethod(text, "lower", NULL);
        if (norm == NULL) goto error;
        const char *v = PyUnicode_AsUTF8(norm);
        if (v == NULL) goto error;
        if (policy_version >= 2) {
            if (parse_cidr(r, v) < 0) goto error;
        }
        else {
            if ((wild || strchr(v, '/') != NULL) && warn_v1(PyUnicode_FromFormat(
                    "ANOTA_SYSCALL: IP %R is a textual pattern in policy version 1; "
                    "ANOTA_POLICY_VERSION=2 matches addresses numerically (CIDR, "
                    "e.g. \"10.0.0.0/8\")", text)) < 0) goto error;
            r->matcher = M_LEGACY;
            if (set_pattern(r, PyUnicode_AsUTF8String(norm)) < 0) goto error;
        }
        break;
    }
    case POLICY_ENTRY_DOMAIN:
        if (policy_version >= 2) {
            norm = host_name(text);
            if (norm == NULL || compile_label_glob(r, norm) < 0) goto error;
        }
        else {
            norm = normalize_domain_value(text);
            if (norm == NULL) goto error;
            if (wild && warn_v1(PyUnicode_FromFormat(
                    "ANOTA_SYSCALL: in DOMAIN %R '*' also matches '.' (policy "
                    "version 1); ANOTA_POLICY_VERSION=2 matches label-wise", text)) < 0) {
                goto error;
            }
            r->matcher = wild ? M_LEGACY : M_DOMAIN_V1;
            if (set_pattern(r, PyUnicode_AsUTF8String(norm)) < 0) goto error;
        }
        break;
    case POLICY_ENTRY_PROTOCOL:
        if (wild && policy_version < 2) {
            if (PyUnicode_CompareWithASCIIString(text, "*") != 0 && warn_v1(
                    PyUnicode_FromFormat("ANOTA_SYSCALL: PROTOCOL %R is a textual "
                                         "pattern in policy version 1; version 2 "
                                         "accepts a number or \"*\"", text)) < 0) {
                goto error;
            }
            norm = text;
            Py_INCREF(norm);
        }
        else {
            norm = normalize_protocol_value(text);
            if (norm == NULL) goto error;
            if (policy_version >= 2 && PyUnicode_CompareWithASCIIString(norm, "*") != 0) {
                const char *given = PyUnicode_AsUTF8(text);
                if (given == NULL) goto error;
                if (given[0] == '0' && given[1] != '\0') {
                    PyErr_Format(PyExc_ValueError,
                                 "PROTOCOL %R must be a canonical number (no leading zeros) "
                                 "under policy version 2", text);
                    goto error;
                }
                const char *d = PyUnicode_AsUTF8(norm);
                if (d == NULL) goto error;
                char *end;
                long num = strtol(d, &end, 10);
                if (*end != '\0' || num < 0 || num > 255) {
                    PyErr_Format(PyExc_ValueError,
                                 "PROTOCOL %R must be a protocol number (0-255) or '*'",
                                 text);
                    goto error;
                }
            }
        }
        r->matcher = M_LEGACY;
        if (set_pattern(r, PyUnicode_AsUTF8String(norm)) < 0) goto error;
        Py_INCREF(norm);
        Py_SETREF(r->wire, norm);
        break;
    case POLICY_ENTRY_SCHEME:
        norm = normalize_url_value(text, kind);
        if (norm == NULL) goto error;
        r->matcher = M_LEGACY;
        r->icase = 1;
        if (set_pattern(r, PyUnicode_AsUTF8String(norm)) < 0) goto error;
        break;
    case POLICY_ENTRY_HOST:
        if (policy_version >= 2) {
            PyObject *name = host_name(text);
            if (name == NULL) goto error;
            PyObject *b = PyUnicode_AsUTF8String(name);
            Py_DECREF(name);
            if (b == NULL) goto error;
            int rc = check_glob(PyBytes_AS_STRING(b), PyBytes_GET_SIZE(b), '.', text);
            Py_DECREF(b);
            if (rc < 0) goto error;
        }
        norm = normalize_url_value(text, kind);
        if (norm == NULL) goto error;
        if (policy_version >= 2) {
            if (compile_label_glob(r, norm) < 0) goto error;
        }
        else {
            if (wild && warn_v1(PyUnicode_FromFormat(
                    "ANOTA_SYSCALL: in HOST %R '*' also matches '.' (policy "
                    "version 1); ANOTA_POLICY_VERSION=2 matches label-wise", text)) < 0) {
                goto error;
            }
            r->matcher = M_LEGACY;
            r->icase = 1;
            if (set_pattern(r, PyUnicode_AsUTF8String(norm)) < 0) goto error;
        }
        break;
    default:
        PyErr_SetString(PyExc_ValueError, "unsupported policy kind");
        goto error;
    }
    Py_XDECREF(norm);
    Py_DECREF(text);
    return (PyObject *)r;
 error:
    Py_XDECREF(norm);
    Py_XDECREF(text);
    Py_XDECREF(r);
    return NULL;
}

static int
rule_kind(PyObject *rule)
{
    return RULE(rule)->kind;
}

static PyObject *
rule_wire_list(PyObject *rule)
{
    if (RULE(rule)->mode_any) {
        return Py_BuildValue("[iO{sl}]", RULE(rule)->encoded, RULE(rule)->wire,
                             "mode_any", RULE(rule)->mode_any);
    }
    return Py_BuildValue("[iO]", RULE(rule)->encoded, RULE(rule)->wire);
}

static int
rule_matches(AnotaRuleObject *r, const char *t, Py_ssize_t n)
{
    char *low = NULL;
    int result = 0;
    if (r->icase) {
        low = PyMem_Malloc((size_t)n + 1);
        if (low == NULL) { PyErr_NoMemory(); return -1; }
        for (Py_ssize_t i = 0; i < n; i++) {
            char c = t[i];
            low[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
        }
        low[n] = '\0';
        t = low;
    }
    const char *p = r->pattern ? PyBytes_AS_STRING(r->pattern) : "";
    Py_ssize_t pn = r->pattern ? PyBytes_GET_SIZE(r->pattern) : 0;
    switch (r->matcher) {
    case M_LEGACY:
        result = wildcard_match(p, pn, t, n);
        break;
    case M_LEGACY_DIR:
        result = (n == pn - 1 && memcmp(t, p, (size_t)n) == 0) ||
                 (n >= pn && memcmp(t, p, (size_t)pn) == 0);
        break;
    case M_EXACT:
        result = n == pn && memcmp(t, p, (size_t)n) == 0;
        break;
    case M_DIR:
        result = (pn == 1 && p[0] == '/') ||
                 (n >= pn && memcmp(t, p, (size_t)pn) == 0 && (n == pn || t[pn] == '/'));
        break;
    case M_SEGMENTS: {
        Py_ssize_t tn = n;
        if (r->sep == '.' && tn > 0 && t[tn - 1] == '.') tn--;
        result = glob_segments_match(p, pn, t, tn, r->sep);
        break;
    }
    case M_BASENAME: {
        Py_ssize_t start = n;
        while (start > 0 && t[start - 1] != '/') start--;
        result = wildcard_match(p, pn, t + start, n - start);
        break;
    }
    case M_CIDR:
    case M_ANYIP: {
        int af;
        unsigned char addr[16];
        if (!parse_ip_text(t, &af, addr)) break;
        if (r->matcher == M_ANYIP) { result = 1; break; }
        result = in_prefix(r->af, r->net, r->prefix, af, addr);
        if (!result) {
            canonical_ip(&af, addr);
            result = in_prefix(r->af, r->net, r->prefix, af, addr);
        }
        break;
    }
    case M_DOMAIN_V1:
        if (pn > 0 && p[0] == '.') {
            result = n >= pn && memcmp(t + n - pn, p, (size_t)pn) == 0;
        }
        else {
            result = n == pn && memcmp(t, p, (size_t)n) == 0;
        }
        break;
    default:
        break;
    }
    PyMem_Free(low);
    return result;
}

static PyObject *
compile_url_path_rule(PyObject *value)
{
    if (!PyUnicode_Check(value)) {
        PyErr_Format(PyExc_TypeError, "URL PATH policy values must be str, got %.50s",
                     Py_TYPE(value)->tp_name);
        return NULL;
    }
    PyObject *text = PyUnicode_FromObject(value);
    if (text == NULL) return NULL;
    Py_ssize_t n = PyUnicode_GET_LENGTH(text);
    if (n == 0 || PyUnicode_READ_CHAR(text, 0) != '/') {
        PyErr_Format(PyExc_ValueError, "URL PATH %R must start with '/'", text);
        Py_DECREF(text);
        return NULL;
    }
    if (PyUnicode_FindChar(text, '?', 0, n, 1) >= 0 ||
        PyUnicode_FindChar(text, '#', 0, n, 1) >= 0) {
        PyErr_Format(PyExc_ValueError,
                     "URL PATH %R must not contain a query or fragment ('?', '#')", text);
        Py_DECREF(text);
        return NULL;
    }
    int dir = PyUnicode_READ_CHAR(text, n - 1) == '/';
    PyObject *module = PyImport_ImportModule("anota_url");
    PyObject *norm = module ? PyObject_CallMethod(module, "normalize_path", "O", text) : NULL;
    Py_XDECREF(module);
    AnotaRuleObject *r = NULL;
    PyObject *bytes = NULL;
    if (norm == NULL || !PyUnicode_Check(norm)) goto error;
    r = rule_new(POLICY_ENTRY_URL_PATH, text);
    if (r == NULL) goto error;
    bytes = PyUnicode_AsUTF8String(norm);
    if (bytes == NULL) goto error;
    const char *p = PyBytes_AS_STRING(bytes);
    Py_ssize_t pn = PyBytes_GET_SIZE(bytes);
    if (memchr(p, '*', (size_t)pn) == NULL) {
        r->matcher = dir ? M_DIR : M_EXACT;
        if (set_pattern(r, bytes) < 0) { bytes = NULL; goto error; }
    }
    else {
        if (check_glob(p, pn, '/', text) < 0) goto error;
        r->matcher = M_SEGMENTS;
        r->sep = '/';
        PyObject *g = (dir && pn > 1) ? PyBytes_FromFormat("%s/**", p) : (Py_INCREF(bytes), bytes);
        Py_CLEAR(bytes);
        if (set_pattern(r, g) < 0) goto error;
    }
    bytes = NULL;
    Py_DECREF(norm);
    Py_DECREF(text);
    return (PyObject *)r;
 error:
    Py_XDECREF(bytes);
    Py_XDECREF(norm);
    Py_XDECREF(text);
    Py_XDECREF(r);
    return NULL;
}

typedef struct {
    int kind;
    int icase;
    PyObject *cwd;
} RuleArgs;

static int append_policy_value(PyObject *list_obj, const RuleArgs *a, PyObject *value);

static int
append_policy_value_list(PyObject *list_obj, const RuleArgs *a, PyObject *sequence)
{
    PyObject *items = PyList_CheckExact(sequence) || PyTuple_CheckExact(sequence)
        ? PySequence_Tuple(sequence)
        : (PyList_Check(sequence) ? PyList_AsTuple(sequence) : PySequence_Tuple(sequence));
    if (items == NULL) {
        return -1;
    }
    if (PyTuple_GET_SIZE(items) == 0) {
        Py_DECREF(items);
        PyErr_SetString(PyExc_ValueError, "empty list of policy values");
        return -1;
    }
    for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(items); i++) {
        if (append_policy_value(list_obj, a, PyTuple_GET_ITEM(items, i)) < 0) {
            Py_DECREF(items);
            return -1;
        }
    }
    Py_DECREF(items);
    return 0;
}

static int
append_policy_value(PyObject *list_obj, const RuleArgs *a, PyObject *value)
{
    if (PyList_Check(value) || PyTuple_Check(value)) {
        if (Py_EnterRecursiveCall(" in an ANOTA_SYSCALL policy value")) {
            return -1;
        }
        int rc = append_policy_value_list(list_obj, a, value);
        Py_LeaveRecursiveCall();
        return rc;
    }
    if (PyUnicode_Check(value)) {
        if (PyUnicode_READY(value) < 0) return -1;
        if (PyUnicode_GET_LENGTH(value) == 0) {
            PyErr_SetString(PyExc_ValueError, "empty policy value");
            return -1;
        }
        if (PyUnicode_FindChar(value, 0, 0, PyUnicode_GET_LENGTH(value), 1) >= 0) {
            PyErr_SetString(PyExc_ValueError, "policy value contains NUL");
            return -1;
        }
    }
    else if (PyBytes_Check(value)) {
        if (PyBytes_GET_SIZE(value) == 0) {
            PyErr_SetString(PyExc_ValueError, "empty policy value");
            return -1;
        }
        if (memchr(PyBytes_AS_STRING(value), 0, (size_t)PyBytes_GET_SIZE(value)) != NULL) {
            PyErr_SetString(PyExc_ValueError, "policy value contains NUL");
            return -1;
        }
    }
    PyObject *rule;
    switch (a->kind) {
    case POLICY_ENTRY_PATH:
        rule = compile_path_rule(value, a->icase, a->cwd);
        break;
    case POLICY_ENTRY_BASENAME:
        rule = compile_basename_rule(value, a->icase);
        break;
    case POLICY_ENTRY_URL_PATH:
        rule = compile_url_path_rule(value);
        break;
    default:
        rule = compile_text_rule(a->kind, value);
        break;
    }
    if (rule == NULL) {
        return -1;
    }
    int rc = PyList_Append(list_obj, rule);
    Py_DECREF(rule);
    return rc;
}

static int
report_violation_kind(_PyAnotaKind kind,
                      const char *syscall_name,
                      const char *operation,
                      const char *target_kind,
                      PyObject *target_text,
                      const char *detail,
                      const char *raw_target)
{
    char target_buf[1100], target[1200], human[1024], policy[96];
    const char *kind_label = target_kind ? target_kind : "target";
    if (detail == NULL) {
        detail = "policy violation";
    }
    if (syscall_name == NULL) {
        syscall_name = "<unknown>";
    }
    if (target_text != NULL) {
        _PyAnotaReport_DescribeText(target_text, target_buf, sizeof(target_buf));
        PyOS_snprintf(target, sizeof(target), "%s %s", kind_label, target_buf);
    }
    else {
        target[0] = '\0';
    }
    PyOS_snprintf(human, sizeof(human), "%s%s%s%s%s (%s)",
                  operation ? operation : "", operation ? " " : "",
                  syscall_name, target_text ? " " : "", target, detail);
    PyOS_snprintf(policy, sizeof(policy), "ANOTA_SYSCALL%s%s",
                  operation ? "." : "", operation ? operation : "");
    _PyAnotaReport report = {
        .kind = kind,
        .op = syscall_name,
        .target = target_text ? target : NULL,
        .detail = detail,
        .policy = policy,
        .message = human,
        .target_as_passed = raw_target,
    };
    return _PyAnotaReport_Violation(&report);
}

static unsigned open_roles(int flags);

static void
import_marker_issue(int mark)
{
#if defined(__linux__) && defined(SYS_getppid)
    if (ignore_imports && import_marker_state > 0 && monitor_enabled) {
        int saved = errno;
        (void)syscall(SYS_getppid, (unsigned long)import_cookie[0],
                      (unsigned long)import_cookie[1], (unsigned long)mark);
        errno = saved;
    }
#else
    (void)mark;
#endif
}

int
_PyAnotaSyscall_ImportEnter(void)
{
    int previous = import_marked;
    if (!previous) {
        import_marked = 1;
        import_marker_issue(1);
    }
    return previous;
}

void
_PyAnotaSyscall_ImportLeave(int previous)
{
    previous = previous != 0;
    if (import_marked != previous) {
        import_marked = previous;
        import_marker_issue(previous);
    }
}

int
_PyAnotaSyscall_IgnoreImports(void)
{
    return ignore_imports;
}

static int
import_exempt_operand(const _PyAnotaObservation *obs, const _PyAnotaOperand *op)
{
    if (!ignore_imports || !import_marked || obs->url) return 0;
    if (op->type != ANOTA_OPERAND_PATH && op->type != ANOTA_OPERAND_FD) return 0;
    if ((op->roles & (ANOTA_ROLE_WRITE | ANOTA_ROLE_NETWORK)) ||
        (obs->groups & ANOTA_ROLE_NETWORK)) return 0;
    for (const char *const *n = obs->raw; n && *n; n++) {
        if (strcmp(*n, "EXECVE") == 0 || strcmp(*n, "EXECVEAT") == 0) return 0;
    }
    return 1;
}

#define FD_CACHE 16
typedef struct {
    const char *raw;
    int write;
    unsigned long gen;
    int response;
    int kind;
    PyObject *target;
} FdCheck;

typedef struct {
    PyObject *path;
    dev_t dev;
    ino_t ino;
    int valid;
    int exempt;
    int ambiguous;
    unsigned long long epoch;
    int ncheck;
    int closing;
    FdCheck *check;
} FdEntry;

static FdEntry **fd_table = NULL;
static size_t fd_table_size = 0;
static unsigned long exempted_io = 0;
static unsigned long long fd_epoch = 0;

static FdEntry *
fd_entry(int fd, int create)
{
    if (fd < 0) return NULL;
    if ((size_t)fd >= fd_table_size) {
        if (!create) return NULL;
        size_t n = fd_table_size ? fd_table_size : 64;
        while (n <= (size_t)fd) n *= 2;
        FdEntry **t = PyMem_Realloc(fd_table, sizeof(FdEntry *) * n);
        if (t == NULL) return NULL;
        memset(t + fd_table_size, 0, sizeof(FdEntry *) * (n - fd_table_size));
        fd_table = t;
        fd_table_size = n;
    }
    if (fd_table[fd] == NULL && create) {
        fd_table[fd] = PyMem_Calloc(1, sizeof(FdEntry));
    }
    return fd_table[fd];
}

static void
fd_drop_checks(FdEntry *e)
{
    for (int i = 0; i < e->ncheck; i++) {
        Py_CLEAR(e->check[i].target);
    }
    e->ncheck = 0;
    PyMem_Free(e->check);
    e->check = NULL;
}

static void
fd_entry_reset(FdEntry *e)
{
    fd_drop_checks(e);
    Py_CLEAR(e->path);
    e->dev = 0;
    e->ino = 0;
    e->valid = 0;
    e->exempt = 0;
    e->ambiguous = 0;
    e->closing = 0;
    e->epoch = 0;
    e->ncheck = 0;
}

static void
fd_mark_closing(FdEntry *e)
{
    fd_drop_checks(e);
    Py_CLEAR(e->path);
    e->exempt = 0;
    e->ambiguous = e->valid;
    e->closing = 1;
}

static void
fd_release_closed(size_t fd)
{
    FdEntry *e = fd_table[fd];
    if (e != NULL && e->closing) {
        fd_entry_reset(e);
        PyMem_Free(e);
        fd_table[fd] = NULL;
    }
}

void
_PyAnotaSyscall_CloseDone(int fd)
{
    if (fd >= 0 && (size_t)fd < fd_table_size) fd_release_closed((size_t)fd);
}

void
_PyAnotaSyscall_CloseRangeDone(int low, int high)
{
    if (low < 0) low = 0;
    if (high < low) return;
    for (size_t fd = (size_t)low; fd < fd_table_size && fd <= (size_t)high; fd++) {
        fd_release_closed(fd);
    }
}

unsigned long long
_PyAnotaSyscall_FdEpoch(void)
{
    return fd_epoch;
}

unsigned long long
_PyAnotaSyscall_FdLifetime(int fd)
{
    FdEntry *e = fd_entry(fd, 0);
    return e != NULL ? e->epoch : 0;
}

static void
fd_publish(FdEntry *e, PyObject *path, int ambiguous)
{
    dev_t dev = e->dev;
    ino_t ino = e->ino;
    int valid = e->valid;
    fd_entry_reset(e);
    e->dev = dev;
    e->ino = ino;
    e->valid = valid;
    Py_XINCREF(path);
    e->path = path;
    e->ambiguous = ambiguous;
    e->epoch = ++fd_epoch;
}

void
_PyAnotaSyscall_ClosedFd(int fd)
{
    FdEntry *e = fd_entry(fd, 0);
    if (e != NULL) fd_mark_closing(e);
}

void
_PyAnotaSyscall_ClosedFdRange(int low, int high)
{
    if (low < 0) low = 0;
    if (high < low) return;
    for (size_t fd = (size_t)low; fd < fd_table_size && fd <= (size_t)high; fd++) {
        if (fd_table[fd] != NULL) fd_mark_closing(fd_table[fd]);
    }
}

static FdEntry *
fd_current(int fd, int *bad)
{
    struct stat st;
    *bad = 0;
    if (fd < 0) { *bad = 1; return NULL; }
    if (fstat(fd, &st) < 0) {
        if (errno == EBADF) {
            *bad = 1;
            return NULL;
        }
        FdEntry *e = fd_entry(fd, 1);
        if (e == NULL) return NULL;
        if (e->valid) fd_entry_reset(e);
        e->exempt = 0;
        return e;
    }
    FdEntry *e = fd_entry(fd, 1);
    if (e == NULL) return NULL;
    if (!e->valid || e->dev != st.st_dev || e->ino != st.st_ino) {
        fd_entry_reset(e);
        e->dev = st.st_dev;
        e->ino = st.st_ino;
        e->valid = 1;
    }
    return e;
}

static void fd_remember(FdEntry *e, const char *raw, int write, unsigned long gen,
                        int response, int kind, PyObject *target);

unsigned long
_PyAnotaSyscall_CheckStamp(void)
{
    return policy_generation * 4 + (unsigned long)_PyAnotaReport_Response(ANOTA_KIND_SYSCALL);
}

int
_PyAnotaSyscall_OpenedFd(int fd, PyObject *checked_path, int flags, unsigned long stamp,
                         unsigned long long epoch)
{
    int bad;
    FdEntry *e;
    if (checked_path == NULL) {
        e = fd_current(fd, &bad);
        if (e == NULL) {
            if (bad) return 0;
            PyErr_NoMemory();
            return -1;
        }
        fd_publish(e, NULL, e->epoch > epoch);
        return 0;
    }
    struct stat pst;
    int prc;
    Py_BEGIN_ALLOW_THREADS
    prc = stat(PyBytes_AS_STRING(checked_path), &pst);
    Py_END_ALLOW_THREADS
    e = fd_current(fd, &bad);
    if (e == NULL) {
        if (bad) return 0;
        PyErr_NoMemory();
        return -1;
    }
    if (e->epoch > epoch) {
        fd_publish(e, NULL, 1);
        return 0;
    }
    if (prc != 0 || e->dev != pst.st_dev || e->ino != pst.st_ino) {
        fd_publish(e, NULL, 0);
        return 0;
    }
    fd_publish(e, checked_path, 0);
    AnotaSyscallObject *self = get_singleton_struct();
    if (self == NULL || PySet_GET_SIZE(self->allowed_syscalls) > 0 ||
        stamp != _PyAnotaSyscall_CheckStamp()) {
        return 0;
    }
    unsigned roles = open_roles(flags);
    int response = (int)(stamp % 4);
    if (ignore_imports && import_marked && !(roles & ANOTA_ROLE_WRITE)) {
        return 0;
    }
    if (roles & ANOTA_ROLE_READ) {
        fd_remember(e, "READ", 0, policy_generation, response, ANOTA_FDT_PATH, checked_path);
    }
    if (roles & ANOTA_ROLE_WRITE) {
        fd_remember(e, "WRITE", 1, policy_generation, response, ANOTA_FDT_PATH, checked_path);
    }
    return 0;
}

int
_PyAnotaSyscall_DupFd(int oldfd, int newfd, unsigned long long epoch,
                      unsigned long long src_lifetime)
{
    if (oldfd == newfd) return 0;
    int bad;
    FdEntry *n = fd_current(newfd, &bad);
    if (n == NULL) {
        if (bad) return 0;
        PyErr_NoMemory();
        return -1;
    }
    FdEntry *o = fd_entry(oldfd, 0);
    if (n->epoch > epoch || (o != NULL ? o->epoch : 0) != src_lifetime) {
        fd_publish(n, NULL, 1);
        return 0;
    }
    struct stat st;
    if (o != NULL && o->valid) {
        st.st_dev = o->dev;
        st.st_ino = o->ino;
    }
    else if (fstat(oldfd, &st) < 0) {
        fd_entry_reset(n);
        return 0;
    }
    if (n->dev != st.st_dev || n->ino != st.st_ino) {
        fd_publish(n, NULL, 0);
        return 0;
    }
    int valid = o != NULL && o->valid;
    fd_publish(n, valid ? o->path : NULL, valid ? o->ambiguous : 0);
    return 0;
}

static PyObject *
fd_checked_path(int fd, int *ambiguous)
{
    FdEntry *e = fd_entry(fd, 0);
    struct stat st;
    *ambiguous = 0;
    if (e == NULL || !e->valid || (e->path == NULL && !e->ambiguous) ||
        fstat(fd, &st) < 0 || e->dev != st.st_dev || e->ino != st.st_ino) {
        return NULL;
    }
    if (e->ambiguous) {
        *ambiguous = 1;
        return NULL;
    }
    Py_INCREF(e->path);
    return e->path;
}

static void
fd_purge(FdEntry *e, unsigned long gen, int response)
{
    int k = 0;
    if (e->check == NULL) return;
    for (int i = 0; i < e->ncheck; i++) {
        if (e->check[i].gen == gen && e->check[i].response == response) {
            e->check[k++] = e->check[i];
        }
        else {
            Py_CLEAR(e->check[i].target);
        }
    }
    e->ncheck = k;
}

static int fd_cached(FdEntry *e, const char *raw, int write, unsigned long gen,
                     int response, int kind, PyObject *target);

static void
fd_remember(FdEntry *e, const char *raw, int write, unsigned long gen, int response,
            int kind, PyObject *target)
{
    fd_purge(e, gen, response);
    if (fd_cached(e, raw, write, gen, response, kind, target)) {
        return;
    }
    if (e->check == NULL) {
        e->check = PyMem_Malloc(sizeof(FdCheck) * FD_CACHE);
        if (e->check == NULL) return;
        e->ncheck = 0;
    }
    if (e->ncheck < FD_CACHE) {
        Py_XINCREF(target);
        e->check[e->ncheck++] = (FdCheck){raw, write, gen, response, kind, target};
    }
}

static int
fd_cached(FdEntry *e, const char *raw, int write, unsigned long gen, int response,
          int kind, PyObject *target)
{
    fd_purge(e, gen, response);
    for (int i = 0; i < e->ncheck; i++) {
        FdCheck *c = &e->check[i];
        if (c->write != write || c->kind != kind || strcmp(c->raw, raw) != 0) continue;
        if (kind != ANOTA_FDT_PATH) return 1;
        if (c->target != NULL && target != NULL &&
            PyBytes_GET_SIZE(c->target) == PyBytes_GET_SIZE(target) &&
            memcmp(PyBytes_AS_STRING(c->target), PyBytes_AS_STRING(target),
                   (size_t)PyBytes_GET_SIZE(target)) == 0) {
            return 1;
        }
    }
    return 0;
}

static int
fd_exempt(int fd)
{
    FdEntry *e = fd_entry(fd, 0);
    struct stat st;
    return e != NULL && e->valid && e->exempt && fstat(fd, &st) == 0 &&
           e->dev == st.st_dev && e->ino == st.st_ino;
}

static int
fd_target(int fd, int data_io, PyObject **path)
{
    struct stat st;
    *path = NULL;
    if (fstat(fd, &st) < 0) {
        return errno == EBADF ? ANOTA_FDT_NONE : ANOTA_FDT_UNRESOLVED;
    }
    if (S_ISSOCK(st.st_mode) || (st.st_mode & S_IFMT) == 0 ||
        (data_io && S_ISFIFO(st.st_mode))) {
        return ANOTA_FDT_NONE;
    }
    if (data_io && isatty(fd)) {
        return ANOTA_FDT_NONE;
    }
    int ambiguous;
    *path = fd_checked_path(fd, &ambiguous);
    if (ambiguous) return ANOTA_FDT_UNRESOLVED;
    if (*path != NULL) return ANOTA_FDT_PATH;
    switch (fd_lookup(fd, path)) {
    case FD_ERROR: return -1;
    case FD_NOT_A_FILE: return ANOTA_FDT_NONE;
    case FD_PATH: return ANOTA_FDT_PATH;
    default: return ANOTA_FDT_UNRESOLVED;
    }
}

static int
observe_fdio(const char *api, const char *raw_name, int n, const int *fds,
             const int *writes)
{
    if (!_PyAnotaSyscall_Active()) return 0;
    unsigned long gen = policy_generation;
    int response = (int)_PyAnotaReport_Response(ANOTA_KIND_SYSCALL);
    const char *raw[2] = {raw_name, NULL};
    _PyAnotaObservation obs = {.api = api, .raw = (const char *const *)raw, .noperands = 0};
    PyObject *targets[2] = {NULL, NULL};
    int kinds[2] = {0, 0}, which[2] = {0, 0}, remembered[2] = {0, 0};
    int cached = 1, rc = 0;
    for (int i = 0; i < n; i++) {
        int bad;
        FdEntry *e = fd_current(fds[i], &bad);
        if (bad) goto done;
        if (e != NULL && e->exempt) {
            exempted_io++;
            continue;
        }
        int j = obs.noperands;
        kinds[j] = fd_target(fds[i], 1, &targets[j]);
        if (kinds[j] < 0) { rc = -1; goto done; }
        remembered[j] = e != NULL && fd_cached(e, raw_name, writes[i], gen, response,
                                               kinds[j], targets[j]);
        obs.noperands++;
        which[j] = i;
        if (!remembered[j]) cached = 0;
        obs.operand[j] = (_PyAnotaOperand){
            .type = ANOTA_OPERAND_FD,
            .roles = ANOTA_ROLE_FILE | (writes[i] ? ANOTA_ROLE_WRITE : ANOTA_ROLE_READ),
            .fd = fds[i], .fd_kind = kinds[j], .value = targets[j],
            .fd_remembered = remembered[j],
            .dir_fd = ANOTA_DIR_FD_CWD, .mode = -1,
        };
    }
    if (obs.noperands == 0 || (cached && n == 1)) goto done;
    rc = _PyAnotaSyscall_Observe(&obs);
    if (rc == 0 && policy_generation == gen &&
        (int)_PyAnotaReport_Response(ANOTA_KIND_SYSCALL) == response) {
        for (int j = 0; j < obs.noperands; j++) {
            int bad;
            int i = which[j];
            if (remembered[j]) continue;
            if (import_exempt_operand(&obs, &obs.operand[j])) continue;
            FdEntry *e = fd_current(fds[i], &bad);
            if (e != NULL) {
                fd_remember(e, raw_name, writes[i], gen, response, kinds[j], targets[j]);
            }
        }
    }
done:
    Py_XDECREF(targets[0]);
    Py_XDECREF(targets[1]);
    return rc;
}

int
_PyAnotaSyscall_ObserveFdIO(const char *api, const char *raw_name, int fd, int write)
{
    return observe_fdio(api, raw_name, 1, &fd, &write);
}

int
_PyAnotaSyscall_ObserveFdIO2(const char *api, const char *raw_name, int in_fd, int out_fd)
{
    const int fds[2] = {in_fd, out_fd};
    const int writes[2] = {0, 1};
    return observe_fdio(api, raw_name, 2, fds, writes);
}

/* ------------------------------------------------------------------------- */

static const struct { unsigned role; const char *name; } role_names[] = {
    {ANOTA_ROLE_READ, "READ"}, {ANOTA_ROLE_WRITE, "WRITE"},
    {ANOTA_ROLE_OPEN, "OPEN"}, {ANOTA_ROLE_FILE, "FILE"},
    {ANOTA_ROLE_NETWORK, "NETWORK"}, {0, NULL}
};

static int
kind_applies(int kind, _PyAnotaOperandType type)
{
    switch (type) {
    case ANOTA_OPERAND_PATH:
    case ANOTA_OPERAND_FD:
        return kind == POLICY_ENTRY_PATH || kind == POLICY_ENTRY_PATH_PREFIX ||
               kind == POLICY_ENTRY_BASENAME;
    case ANOTA_OPERAND_ADDRESS:
        return kind == POLICY_ENTRY_IP || kind == POLICY_ENTRY_DOMAIN;
    case ANOTA_OPERAND_PROTOCOL:
        return kind == POLICY_ENTRY_PROTOCOL;
    case ANOTA_OPERAND_SCHEME:
        return kind == POLICY_ENTRY_SCHEME;
    case ANOTA_OPERAND_HOST:
        return kind == POLICY_ENTRY_HOST;
    }
    return 0;
}

typedef struct {
    PyObject *path;
    PyObject *name;
    PyObject *text;
    const char *label;
    int none;
    int checked;
} Resolved;

static void
resolved_clear(Resolved *r)
{
    Py_CLEAR(r->path);
    Py_CLEAR(r->name);
    Py_CLEAR(r->text);
}

static int
resolve_path(const _PyAnotaOperand *op, Resolved *res)
{
    PyObject *raw = NULL, *base = NULL;
    const char *p;
    Py_ssize_t n;
    res->label = "PATH";
    if (op->type == ANOTA_OPERAND_FD) {
        int kind = op->fd_kind;
        if (kind == 0) {
            kind = fd_target(op->fd, 0, &res->path);
            if (kind < 0) return -1;
        }
        else if (kind == ANOTA_FDT_PATH && op->value != NULL) {
            Py_INCREF(op->value);
            res->path = op->value;
        }
        res->none = kind == ANOTA_FDT_NONE;
        res->checked = op->fd_remembered;
        return 0;
    }
    if (op->cpath != NULL) {
        p = op->cpath;
        n = (Py_ssize_t)strlen(p);
    }
    else if (op->value != NULL && PyBytes_Check(op->value)) {
        p = PyBytes_AS_STRING(op->value);
        n = PyBytes_GET_SIZE(op->value);
    }
    else if (op->value != NULL && PyUnicode_Check(op->value)) {
        raw = PyUnicode_EncodeFSDefault(op->value);
        if (raw == NULL) return -1;
        p = PyBytes_AS_STRING(raw);
        n = PyBytes_GET_SIZE(raw);
    }
    else {
        return 0;
    }
    if (n > 0 && p[0] == '/') {
        res->path = normalize_abs_bytes(p, n);
    }
    else {
        base = path_base(op->dir_fd);
        if (base != NULL) res->path = anchor_path(p, n, base);
    }
    int failed = res->path == NULL && PyErr_Occurred();
    Py_XDECREF(base);
    Py_XDECREF(raw);
    return failed ? -1 : 0;
}

static int
resolve_operand(const _PyAnotaOperand *op, Resolved *res)
{
    memset(res, 0, sizeof(*res));
    switch (op->type) {
    case ANOTA_OPERAND_PATH:
    case ANOTA_OPERAND_FD:
        return resolve_path(op, res);
    case ANOTA_OPERAND_ADDRESS:
        res->label = "IP";
        if (op->ip != NULL) {
            res->text = PyBytes_FromString(op->ip);
            if (res->text == NULL) return -1;
        }
        if (op->value != NULL && PyUnicode_Check(op->value)) {
            PyObject *n = policy_version >= 2 ? host_name(op->value)
                                              : normalize_domain_value(op->value);
            if (n == NULL) return -1;
            res->name = PyUnicode_AsUTF8String(n);
            Py_DECREF(n);
            if (res->name == NULL) return -1;
        }
        return 0;
    case ANOTA_OPERAND_PROTOCOL:
        res->label = "PROTOCOL";
        res->text = PyBytes_FromFormat("%ld", op->number);
        return res->text ? 0 : -1;
    case ANOTA_OPERAND_SCHEME:
    case ANOTA_OPERAND_HOST:
        res->label = op->type == ANOTA_OPERAND_SCHEME ? "SCHEME" : "HOST";
        if (op->value != NULL) {
            res->text = PyUnicode_AsUTF8String(op->value);
            if (res->text == NULL) return -1;
        }
        return 0;
    }
    return 0;
}

typedef struct {
    const char *scope;
    const char *reason;
    const char *label;
    PyObject *target;
    const _PyAnotaOperand *operand;
} Violation;

static int
rule_matches_resolved(AnotaRuleObject *r, const Resolved *res,
                      const char **label, PyObject **what)
{
    PyObject *t;
    switch (r->kind) {
    case POLICY_ENTRY_PATH: case POLICY_ENTRY_PATH_PREFIX: case POLICY_ENTRY_BASENAME:
        t = res->path; *label = "PATH"; break;
    case POLICY_ENTRY_DOMAIN:
        t = res->name; *label = "DOMAIN"; break;
    default:
        t = res->text; *label = res->label; break;
    }
    *what = t;
    if (t == NULL) return 0;
    return rule_matches(r, PyBytes_AS_STRING(t), PyBytes_GET_SIZE(t));
}

static int
check_scope(AnotaSyscallObject *self, const char *scope, const _PyAnotaOperand *op,
            const Resolved *res, Violation *v)
{
    if (res->none) return 0;
    if (res->checked) return 0;
    PyObject *pair = PyDict_GetItemString(self->path_policies, scope);
    if (pair == NULL) return 0;
    if ((op->type == ANOTA_OPERAND_PATH || op->type == ANOTA_OPERAND_FD) && res->path == NULL) {
        for (int side = 0; side < 2; side++) {
            PyObject *list = PyTuple_GET_ITEM(pair, side);
            for (Py_ssize_t i = 0; i < PyList_GET_SIZE(list); i++) {
                AnotaRuleObject *r = RULE(PyList_GET_ITEM(list, i));
                if (!kind_applies(r->kind, op->type)) continue;
                if (r->mode_any && (op->mode < 0 || (op->mode & r->mode_any) == 0)) continue;
                v->scope = scope;
                v->reason = "target unresolved";
                v->label = "PATH";
                v->target = NULL;
                v->operand = op;
                return 1;
            }
        }
        return 0;
    }
    PyObject *allow = PyTuple_GET_ITEM(pair, POLICY_ALLOW_INDEX);
    PyObject *block = PyTuple_GET_ITEM(pair, POLICY_BLOCK_INDEX);
    const char *label = res->label;
    PyObject *what = NULL;
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(block); i++) {
        AnotaRuleObject *r = RULE(PyList_GET_ITEM(block, i));
        if (!kind_applies(r->kind, op->type)) continue;
        if (r->mode_any && (op->mode < 0 || (op->mode & r->mode_any) == 0)) continue;
        int m = rule_matches_resolved(r, res, &label, &what);
        if (m < 0) return -1;
        if (m) {
            v->scope = scope;
            v->reason = r->mode_any ? "target blocked for the requested mode" : "target blocked";
            v->label = label;
            v->target = what;
            v->operand = op;
            return 1;
        }
    }
    if (op->block_only) return 0;
    int have_allow = 0;
    PyObject *shown = NULL;
    const char *shown_label = res->label;
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(allow); i++) {
        AnotaRuleObject *r = RULE(PyList_GET_ITEM(allow, i));
        if (!kind_applies(r->kind, op->type)) continue;
        have_allow = 1;
        int m = rule_matches_resolved(r, res, &label, &what);
        if (m < 0) return -1;
        if (m) return 0;
        if (shown == NULL && what != NULL) {
            shown = what;
            shown_label = label;
        }
    }
    if (!have_allow) return 0;
    v->scope = scope;
    v->label = shown_label;
    v->target = shown;
    v->operand = op;
    v->reason = (res->path == NULL && res->name == NULL && res->text == NULL)
        ? "target unresolved, not in allow list" : "target not in allow list";
    return 1;
}

static int
check_operand(AnotaSyscallObject *self, const _PyAnotaObservation *obs,
              const _PyAnotaOperand *op, const Resolved *res, Violation *v)
{
    int rc;
    for (const char *const *n = obs->raw; n && *n; n++) {
        if ((rc = check_scope(self, *n, op, res, v)) != 0) return rc;
    }
    for (const char *const *n = obs->scopes; n && *n; n++) {
        if ((rc = check_scope(self, *n, op, res, v)) != 0) return rc;
    }
    unsigned groups = obs->groups | op->roles;
    for (int i = 0; role_names[i].name; i++) {
        if (!(groups & role_names[i].role)) continue;
        int dup = 0;
        for (const char *const *n = obs->raw; n && *n; n++) {
            if (strcmp(*n, role_names[i].name) == 0) dup = 1;
        }
        if (dup) continue;
        if ((rc = check_scope(self, role_names[i].name, op, res, v)) != 0) return rc;
    }
    return 0;
}

static int
set_has_name(PyObject *set, const char *name)
{
    Py_ssize_t pos = 0;
    PyObject *key;
    Py_hash_t hash;
    while (_PySet_NextEntry(set, &pos, &key, &hash)) {
        const char *k = PyUnicode_AsUTF8(key);
        if (k == NULL) return -1;
        if (strcmp(k, name) == 0) return 1;
    }
    return 0;
}

static int
names_hit(PyObject *set, const _PyAnotaObservation *obs, const Resolved *res)
{
    int rc;
    for (const char *const *n = obs->raw; n && *n; n++) {
        if ((rc = set_has_name(set, *n)) != 0) return rc;
    }
    unsigned groups = obs->groups;
    for (int i = 0; i < obs->noperands && i < 2; i++) {
        if (!res[i].none) groups |= obs->operand[i].roles;
    }
    for (int i = 0; role_names[i].name; i++) {
        if ((groups & role_names[i].role) &&
            (rc = set_has_name(set, role_names[i].name)) != 0) return rc;
    }
    return 0;
}

static const char *
operation_label(const _PyAnotaObservation *obs)
{
    unsigned groups = obs->groups;
    for (int i = 0; i < obs->noperands; i++) groups |= obs->operand[i].roles;
    if (groups & ANOTA_ROLE_READ) return "READ";
    if (groups & ANOTA_ROLE_WRITE) return "WRITE";
    if (obs->raw && obs->raw[0]) return obs->raw[0];
    if (groups & ANOTA_ROLE_OPEN) return "OPEN";
    if (groups & ANOTA_ROLE_FILE) return "FILE";
    if (groups & ANOTA_ROLE_NETWORK) return "NETWORK";
    return obs->api;
}

static int
report_observation(const _PyAnotaObservation *obs, const Violation *v)
{
    PyObject *target = NULL;
    if (v->target != NULL) {
        target = PyUnicode_DecodeFSDefaultAndSize(PyBytes_AS_STRING(v->target),
                                                  PyBytes_GET_SIZE(v->target));
        if (target == NULL) return -1;
    }
    char as_passed[512];
    const char *raw_target = NULL;
    const _PyAnotaOperand *op = v->operand;
    if (op != NULL && (op->type == ANOTA_OPERAND_PATH || op->type == ANOTA_OPERAND_FD)) {
        if (op->type == ANOTA_OPERAND_FD) {
            PyOS_snprintf(as_passed, sizeof(as_passed), "fd %d", op->fd);
            raw_target = as_passed;
        }
        else if (op->cpath != NULL) {
            PyObject *t = PyUnicode_DecodeFSDefault(op->cpath);
            if (t == NULL) { PyErr_Clear(); }
            else {
                _PyAnotaReport_DescribeText(t, as_passed, sizeof(as_passed));
                Py_DECREF(t);
                raw_target = as_passed;
            }
        }
        else if (op->value != NULL) {
            _PyAnotaReport_DescribeText(op->value, as_passed, sizeof(as_passed));
            raw_target = as_passed;
        }
    }
    int rc = report_violation_kind(obs->url ? ANOTA_KIND_URL : ANOTA_KIND_SYSCALL,
                                   obs->api, v->scope, v->label, target, v->reason,
                                   raw_target);
    Py_XDECREF(target);
    return rc;
}

static int observe_depth = 0;

int
_PyAnotaSyscall_Active(void)
{
    AnotaSyscallObject *self = get_singleton_struct();
    if (self == NULL || monitor_enabled || monitor_syncing) return 0;
    return PySet_GET_SIZE(self->blocked_syscalls) > 0 ||
           PySet_GET_SIZE(self->allowed_syscalls) > 0 ||
           PyDict_GET_SIZE(self->path_policies) > 0;
}

static PyObject **observe_path_out = NULL;

int
_PyAnotaSyscall_Observe(const _PyAnotaObservation *obs)
{
    PyObject **path_out = observe_path_out;
    observe_path_out = NULL;
    AnotaSyscallObject *self = get_singleton_struct();
    if (self == NULL || monitor_syncing || observe_depth) return 0;
    if (monitor_enabled && !obs->url) return 0;
    Resolved res[2];
    memset(res, 0, sizeof(res));
    int n = obs->noperands < 2 ? obs->noperands : 2, status = 0;
    observe_depth++;
    Py_INCREF(self);
    for (int i = 0; i < n; i++) {
        if (resolve_operand(&obs->operand[i], &res[i]) < 0) goto error;
    }
    if (path_out != NULL && n > 0 && res[0].path != NULL) {
        Py_INCREF(res[0].path);
        *path_out = res[0].path;
    }
    int named = obs->raw != NULL && obs->raw[0] != NULL;
    unsigned named_groups = obs->groups;
    for (int i = 0; i < n; i++) {
        if (!res[i].none) named_groups |= obs->operand[i].roles;
    }
    if (!obs->url && (named || named_groups)) {
        const char *reason = NULL;
        int hit = names_hit(self->blocked_syscalls, obs, res);
        if (hit < 0) goto error;
        if (hit) {
            reason = "syscall blocked";
        }
        else if (PySet_GET_SIZE(self->allowed_syscalls) > 0) {
            hit = names_hit(self->allowed_syscalls, obs, res);
            if (hit < 0) goto error;
            if (!hit) reason = "syscall not in allow list";
        }
        if (reason != NULL) {
            Violation v = {operation_label(obs), reason, NULL, NULL, NULL};
            if (n > 0) {
                v.operand = &obs->operand[0];
                v.label = res[0].label;
                v.target = res[0].path ? res[0].path : res[0].text;
                if (v.target == NULL && res[0].name != NULL) {
                    v.target = res[0].name;
                    v.label = "DOMAIN";
                }
            }
            if (report_observation(obs, &v) < 0) goto error;
        }
    }
    for (int i = 0; i < n; i++) {
        if (import_exempt_operand(obs, &obs->operand[i])) continue;
        Violation v = {NULL, NULL, NULL, NULL, NULL};
        int rc = check_operand(self, obs, &obs->operand[i], &res[i], &v);
        if (rc < 0) goto error;
        if (rc && report_observation(obs, &v) < 0) goto error;
    }
    goto done;
 error:
    status = -1;
 done:
    for (int i = 0; i < 2; i++) resolved_clear(&res[i]);
    observe_depth--;
    Py_DECREF(self);
    return status;
}


/* ------------------------------------------------------------------------- */
/* Operation object                                                          */

static PyObject *
compile_url_entry(PyObject *fields[3])
{
    static const int kinds[3] = {POLICY_ENTRY_SCHEME, POLICY_ENTRY_HOST, POLICY_ENTRY_URL_PATH};
    static const char *names[3] = {"SCHEME", "HOST", "PATH"};
    PyObject *parts = PyTuple_New(3), *desc = NULL, *entries = NULL;
    AnotaRuleObject *r = NULL;
    if (parts == NULL) return NULL;
    desc = PyUnicode_FromString("");
    if (desc == NULL) goto error;
    for (int i = 0; i < 3; i++) {
        PyObject *list = PyList_New(0);
        if (list == NULL) goto error;
        if (fields[i] != NULL) {
            RuleArgs ra = {kinds[i], 0, NULL};
            if (append_policy_value(list, &ra, fields[i]) < 0) { Py_DECREF(list); goto error; }
        }
        PyObject *t = PyList_AsTuple(list);
        Py_DECREF(list);
        if (t == NULL) goto error;
        PyTuple_SET_ITEM(parts, i, t);
        for (Py_ssize_t j = 0; j < PyTuple_GET_SIZE(t); j++) {
            PyObject *d = PyUnicode_FromFormat("%U%s%s=%U", desc,
                                               PyUnicode_GET_LENGTH(desc) ? " " : "",
                                               names[i], RULE(PyTuple_GET_ITEM(t, j))->wire);
            if (d == NULL) goto error;
            Py_SETREF(desc, d);
        }
    }
    r = rule_new(POLICY_ENTRY_URL, desc);
    if (r == NULL) goto error;
    r->encoded = POLICY_ENTRY_URL;
    r->parts = parts;
    parts = NULL;
    Py_DECREF(desc);
    entries = PyList_New(1);
    if (entries == NULL) { Py_DECREF(r); return NULL; }
    PyList_SET_ITEM(entries, 0, (PyObject *)r);
    return entries;
 error:
    Py_XDECREF(parts);
    Py_XDECREF(desc);
    return NULL;
}

static const char rule_fields_help[] =
    "provide exactly one of PATH, BASENAME, DOMAIN, IP, PROTOCOL, SCHEME, HOST "
    "(URL: SCHEME, HOST and/or PATH in one entry) "
    "(and optionally ICASE=True with PATH or BASENAME, MODE_ANY=<mask> with "
    "BLOCK(PATH/BASENAME))";

static PyObject *
operation_add_paths_impl(AnotaSyscallOperationObject *op,
                    PyObject *args,
                    PyObject *kwargs,
                    int is_allow)
{
    Py_ssize_t positional = PyTuple_GET_SIZE(args);
    PyObject *value = NULL, *icase_obj = NULL, *mode_obj = NULL;
    PyObject *url_fields[3] = {NULL, NULL, NULL};
    int base_kind = POLICY_ENTRY_PATH, fields = 0;
    int is_url = PyUnicode_CompareWithASCIIString(op->op_name, "URL") == 0;
    if (positional > 1) {
        PyErr_SetString(PyExc_TypeError, rule_fields_help);
        return NULL;
    }
    if (positional) {
        value = PyTuple_GET_ITEM(args, 0);
        fields = 1;
    }
    Py_ssize_t pos = 0;
    PyObject *name, *item;
    while (kwargs && PyDict_Next(kwargs, &pos, &name, &item)) {
        Py_ssize_t key_size;
        const char *key = PyUnicode_AsUTF8AndSize(name, &key_size);
        if (!key) return NULL;
        int kind = 0;
        if ((size_t)key_size != strlen(key)) kind = -1;
        else if (equals_ignore_case(key, "ICASE")) { icase_obj = item; continue; }
        else if (equals_ignore_case(key, "MODE_ANY")) { mode_obj = item; continue; }
        else if (equals_ignore_case(key, "PATH")) kind = POLICY_ENTRY_PATH;
        else if (equals_ignore_case(key, "BASENAME")) kind = POLICY_ENTRY_BASENAME;
        else if (equals_ignore_case(key, "DOMAIN")) kind = POLICY_ENTRY_DOMAIN;
        else if (equals_ignore_case(key, "IP")) kind = POLICY_ENTRY_IP;
        else if (equals_ignore_case(key, "PROTOCOL")) kind = POLICY_ENTRY_PROTOCOL;
        else if (equals_ignore_case(key, "SCHEME")) kind = POLICY_ENTRY_SCHEME;
        else if (equals_ignore_case(key, "HOST")) kind = POLICY_ENTRY_HOST;
        else kind = -1;
        if (kind < 0) {
            PyErr_Format(PyExc_TypeError, "unexpected keyword argument; %s", rule_fields_help);
            return NULL;
        }
        base_kind = kind;
        value = item;
        fields++;
        if (is_url) {
            int slot = kind == POLICY_ENTRY_SCHEME ? 0 : kind == POLICY_ENTRY_HOST ? 1
                     : kind == POLICY_ENTRY_PATH ? 2 : -1;
            if (slot < 0) {
                PyErr_SetString(PyExc_ValueError,
                                "URL policies accept SCHEME, HOST and PATH (the URL path)");
                return NULL;
            }
            if (url_fields[slot] != NULL) {
                PyErr_SetString(PyExc_TypeError,
                                "a URL field is given twice (keywords are case-insensitive)");
                return NULL;
            }
            url_fields[slot] = item;
        }
    }
    if (is_url && positional) {
        PyErr_SetString(PyExc_TypeError, "URL policies take keyword fields only");
        return NULL;
    }
    if (is_url && (fields > 1 || url_fields[2] != NULL)) {
        if (icase_obj != NULL || mode_obj != NULL) {
            PyErr_SetString(PyExc_ValueError, "ICASE/MODE_ANY do not apply to URL rules");
            return NULL;
        }
        return compile_url_entry(url_fields);
    }
    if (fields != 1) {
        PyErr_SetString(PyExc_TypeError, rule_fields_help);
        return NULL;
    }
    int icase = 0;
    if (icase_obj != NULL) {
        if (!PyBool_Check(icase_obj)) {
            PyErr_SetString(PyExc_TypeError, "ICASE must be True or False");
            return NULL;
        }
        icase = icase_obj == Py_True;
        if (base_kind != POLICY_ENTRY_PATH && base_kind != POLICY_ENTRY_BASENAME) {
            PyErr_SetString(PyExc_ValueError, "ICASE applies only to PATH and BASENAME");
            return NULL;
        }
    }
    long mode_any = 0;
    if (mode_obj != NULL) {
        if (!PyLong_Check(mode_obj) || PyBool_Check(mode_obj)) {
            PyErr_SetString(PyExc_TypeError, "MODE_ANY must be an int permission mask");
            return NULL;
        }
        mode_any = PyLong_AsLong(mode_obj);
        if (mode_any == -1 && PyErr_Occurred()) return NULL;
        if (mode_any < 1 || mode_any > 07777) {
            PyErr_SetString(PyExc_ValueError, "MODE_ANY must be in 1..0o7777");
            return NULL;
        }
        if (is_allow) {
            PyErr_SetString(PyExc_ValueError, "MODE_ANY qualifies BLOCK rules only");
            return NULL;
        }
        if (base_kind != POLICY_ENTRY_PATH && base_kind != POLICY_ENTRY_BASENAME) {
            PyErr_SetString(PyExc_ValueError, "MODE_ANY applies only to PATH and BASENAME");
            return NULL;
        }
    }
    if (base_kind >= POLICY_ENTRY_SCHEME && base_kind <= POLICY_ENTRY_HOST &&
        PyUnicode_CompareWithASCIIString(op->op_name, "NETWORK") != 0 &&
        PyUnicode_CompareWithASCIIString(op->op_name, "URL") != 0) {
        PyErr_SetString(PyExc_ValueError, "SCHEME/HOST policies require NETWORK or URL scope");
        return NULL;
    }
    if ((base_kind < POLICY_ENTRY_SCHEME || base_kind > POLICY_ENTRY_HOST) && is_url) {
        PyErr_SetString(PyExc_ValueError,
                        "URL policies accept SCHEME, HOST and PATH (the URL path)");
        return NULL;
    }
    const char *scope_text = PyUnicode_AsUTF8(op->op_name);
    if (scope_text == NULL) return NULL;
    if (is_toctou_scope(scope_text)) {
        if (is_allow || mode_obj != NULL ||
            (base_kind != POLICY_ENTRY_PATH && base_kind != POLICY_ENTRY_BASENAME)) {
            PyErr_Format(PyExc_ValueError,
                         "ANOTA_SYSCALL.%s accepts BLOCK(PATH=...) or "
                         "BLOCK(BASENAME=...) only", scope_text);
            return NULL;
        }
        if (!monitor_requested() && PyErr_WarnEx(PyExc_RuntimeWarning,
                "ANOTA_SYSCALL.TOCTOU rules are evaluated only by the eBPF monitor "
                "(ANOTA_SYSCALL_BACKEND=ebpf or ANOTA_SYSCALL_SIGNAL_START()); "
                "without it there is no TOCTOU detection", 1) < 0) {
            return NULL;
        }
    }
    else if (!monitor_requested()) {
        const char *scope = PyUnicode_AsUTF8(op->op_name);
        if (scope == NULL) return NULL;
        if (!(inprocess_kinds(scope) & KIND_BIT(base_kind))) {
            PyErr_Format(PyExc_ValueError,
                         "ANOTA_SYSCALL.%s(%s=...) is not observed by the in-process "
                         "hooks and would be ignored; start the eBPF monitor first "
                         "(ANOTA_SYSCALL_BACKEND=ebpf or ANOTA_SYSCALL_SIGNAL_START())",
                         scope, kind_field_name(base_kind));
            return NULL;
        }
    }
    RuleArgs ra = {base_kind, icase, NULL};
    if (base_kind == POLICY_ENTRY_PATH) {
        ra.cwd = path_base(ANOTA_DIR_FD_CWD);
        if (ra.cwd == NULL && PyErr_Occurred()) return NULL;
    }
    PyObject *entries = PyList_New(0);
    if (entries == NULL || append_policy_value(entries, &ra, value) < 0) {
        Py_XDECREF(entries);
        Py_XDECREF(ra.cwd);
        return NULL;
    }
    Py_XDECREF(ra.cwd);
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(entries); i++) {
        RULE(PyList_GET_ITEM(entries, i))->mode_any = mode_any;
    }
    return entries;
}

static int
syscall_rebuild(AnotaSyscallObject *self, PyObject *skip)
{
    if (PySet_Clear(self->blocked_syscalls) < 0 || PySet_Clear(self->allowed_syscalls) < 0) return -1;
    PyDict_Clear(self->path_policies);
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(self->records); i++) {
        PyObject *r = PyList_GET_ITEM(self->records, i);
        if (r == skip || PyList_GET_ITEM(r, 0) != Py_True) continue;
        PyObject *scope = PyList_GET_ITEM(r, 1), *entries = PyList_GET_ITEM(r, 3);
        int allow = PyList_GET_ITEM(r, 2) == Py_True;
        PyObject *target = allow ? self->allowed_syscalls : self->blocked_syscalls;
        if (scope != Py_None) {
            PyObject *pair = ensure_policy_tuple(self, scope, 1);
            if (!pair) return -1;
            target = PyTuple_GET_ITEM(pair, allow ? POLICY_ALLOW_INDEX : POLICY_BLOCK_INDEX);
        }
        for (Py_ssize_t j = 0; j < PyList_GET_SIZE(entries); j++) {
            PyObject *entry = PyList_GET_ITEM(entries, j);
            int rc = scope == Py_None ? PySet_Add(target, entry) : PyList_Append(target, entry);
            if (rc < 0) return -1;
        }
    }
    return 0;
}

static int
syscall_remove(PyObject *token)
{
    AnotaSyscallObject *self = get_singleton_struct();
    PolicyBackup backup;
    if (backup_policy(self, &backup) < 0) return -1;
    PyObject *result = NULL;
    if (syscall_rebuild(self, token) == 0) { Py_INCREF(Py_None); result = Py_None; }
    result = finish_policy_change(self, &backup, result);
    if (!result) return -1;
    Py_DECREF(result);
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(self->records); i++)
        if (PyList_GET_ITEM(self->records, i) == token) return PySequence_DelItem(self->records, i);
    return 0;
}

static int
syscall_twin(PyObject *token, PyObject **twin)
{
    AnotaSyscallObject *self = get_singleton_struct();
    for (Py_ssize_t i = PyList_GET_SIZE(self->records); i-- > 0;) {
        PyObject *r = PyList_GET_ITEM(self->records, i);
        if (r == token || PyList_GET_ITEM(r, 0) != Py_True ||
            PyList_GET_ITEM(r, 2) != PyList_GET_ITEM(token, 2)) continue;
        int eq = PyObject_RichCompareBool(PyList_GET_ITEM(r, 1), PyList_GET_ITEM(token, 1), Py_EQ);
        if (eq == 1) {
            eq = PyObject_RichCompareBool(PyList_GET_ITEM(r, 3), PyList_GET_ITEM(token, 3), Py_EQ);
        }
        if (eq < 0) return -1;
        if (eq) {
            Py_INCREF(r);
            *twin = r;
            return 0;
        }
    }
    return 0;
}

static void
records_drop(AnotaSyscallObject *self, PyObject *token)
{
    PyObject *type, *value, *tb;
    PyErr_Fetch(&type, &value, &tb);
    for (Py_ssize_t i = PyList_GET_SIZE(self->records); i-- > 0;) {
        if (PyList_GET_ITEM(self->records, i) == token) {
            if (PySequence_DelItem(self->records, i) < 0) {
                PyErr_Clear();
            }
            break;
        }
    }
    PyErr_Restore(type, value, tb);
}

static PyObject *
record_change(AnotaSyscallObject *self, PolicyBackup *backup,
              PyObject *scope, int allow, PyObject *entries)
{
    PyObject *token = entries ? Py_BuildValue("[OOOO]", Py_True, scope,
                                allow ? Py_True : Py_False, entries) : NULL;
    PyObject *handle = token ? _PyAnotaPolicy_New(token, syscall_remove, syscall_twin) : NULL;
    int added = handle && PyList_Append(self->records, token) == 0;
    if (!added) Py_CLEAR(handle);
    PyObject *result = finish_policy_change(self, backup, handle);
    if (!result && added) records_drop(self, token);
    Py_XDECREF(token);
    return result;
}

static void
invalidate_records(AnotaSyscallObject *self, PyObject *scope)
{
    for (Py_ssize_t i = PyList_GET_SIZE(self->records); i-- > 0;) {
        PyObject *r = PyList_GET_ITEM(self->records, i);
        if (scope == NULL || PyObject_RichCompareBool(scope, PyList_GET_ITEM(r, 1), Py_EQ) == 1) {
            _PyAnotaPolicy_Invalidate(r);
            PySequence_DelItem(self->records, i);
        }
    }
}

static PyObject *
operation_add_paths(AnotaSyscallOperationObject *op, PyObject *args,
                    PyObject *kwargs, int is_allow)
{
    PyObject *entries = operation_add_paths_impl(op, args, kwargs, is_allow);
    if (entries == NULL) return NULL;
    PolicyBackup backup;
    if (backup_policy(op->owner, &backup) < 0) { Py_DECREF(entries); return NULL; }
    int side = is_allow ? POLICY_ALLOW_INDEX : POLICY_BLOCK_INDEX;
    PyObject *policy = operation_get_policy(op);
    if (policy == NULL ||
        _PyList_Extend((PyListObject *)PyTuple_GET_ITEM(policy, side), entries) == NULL) {
        Py_DECREF(entries);
        return finish_policy_change(op->owner, &backup, NULL);
    }
    Py_DECREF(Py_None);
    PyObject *result = record_change(op->owner, &backup, op->op_name, is_allow, entries);
    Py_DECREF(entries);
    return result;
}

static PyObject *
operation_clear(AnotaSyscallOperationObject *op, PyObject *Py_UNUSED(ignored))
{
    PolicyBackup backup;
    if (backup_policy(op->owner, &backup) < 0) return NULL;
    if (PyDict_DelItem(op->owner->path_policies, op->op_name) < 0) {
        if (PyErr_ExceptionMatches(PyExc_KeyError)) PyErr_Clear();
        else return finish_policy_change(op->owner, &backup, NULL);
    }
    Py_INCREF(Py_None);
    PyObject *result = finish_policy_change(op->owner, &backup, Py_None);
    if (result) invalidate_records(op->owner, op->op_name);
    return result;
}

typedef struct {
    PyObject_HEAD
    AnotaSyscallOperationObject *op;
    int is_allow;
    const char *field;
} AnotaSyscallRuleObject;

static PyTypeObject AnotaSyscallRule_Type;

static const char *const scope_rule_field_names[] = {
    "PATH", "BASENAME", "DOMAIN", "IP", "PROTOCOL", "SCHEME", "HOST", NULL
};

static PyObject *
scope_rule_new(AnotaSyscallOperationObject *op, int is_allow, const char *field)
{
    AnotaSyscallRuleObject *rule = PyObject_New(AnotaSyscallRuleObject, &AnotaSyscallRule_Type);
    if (rule == NULL) return NULL;
    Py_INCREF(op);
    rule->op = op;
    rule->is_allow = is_allow;
    rule->field = field;
    return (PyObject *)rule;
}

static void
scope_rule_dealloc(AnotaSyscallRuleObject *rule)
{
    Py_XDECREF(rule->op);
    PyObject_Del(rule);
}

static int
ignored_annotation_remove(PyObject *token)
{
    (void)token;
    return 0;
}

static PyObject *
annotation_ignored(PyObject *what)
{
    if (!(PyErr_ExceptionMatches(PyExc_TypeError) || PyErr_ExceptionMatches(PyExc_ValueError) ||
          PyErr_ExceptionMatches(PyExc_OSError))) {
        return NULL;
    }
    const char *mode = getenv("ANOTA_ANNOTATION_ERRORS");
    if (mode != NULL && strcmp(mode, "raise") == 0) {
        return NULL;
    }
    PyObject *type, *value, *tb;
    PyErr_Fetch(&type, &value, &tb);
    PyErr_NormalizeException(&type, &value, &tb);
    PyObject *msg = value != NULL ? PyObject_Str(value) : NULL;
    const char *m = msg != NULL ? PyUnicode_AsUTF8(msg) : NULL;
    const char *w = what != NULL ? PyUnicode_AsUTF8(what) : NULL;
    if (m == NULL || w == NULL) {
        PyErr_Clear();
        if (m == NULL) m = "?";
        if (w == NULL) w = "?";
    }
    char where[200] = "?";
    PyFrameObject *frame = PyEval_GetFrame();
    if (frame != NULL) {
        const char *file = PyUnicode_AsUTF8(frame->f_code->co_filename);
        if (file == NULL) { PyErr_Clear(); file = "?"; }
        PyOS_snprintf(where, sizeof(where), "%.180s:%d", file, PyFrame_GetLineNumber(frame));
    }
    char message[800];
    PyOS_snprintf(message, sizeof(message), "ANOTA_SYSCALL.%.60s ignored: %.500s (annotation at %s)",
                  w, m, where);
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_SYSCALL,
        .op = "ANOTA_SYSCALL",
        .target = where,
        .detail = "annotation ignored",
        .message = message,
    };
    _PyAnotaReport_Incomplete(&report);
    Py_XDECREF(msg); Py_XDECREF(type); Py_XDECREF(value); Py_XDECREF(tb);
    PyObject *token = Py_BuildValue("[O]", Py_False);
    if (token == NULL) return NULL;
    PyObject *handle = _PyAnotaPolicy_New(token, ignored_annotation_remove, NULL);
    Py_DECREF(token);
    return handle;
}

static PyObject *scope_rule_call_impl(AnotaSyscallRuleObject *rule, PyObject *args, PyObject *kwargs);

static PyObject *
scope_rule_call(AnotaSyscallRuleObject *rule, PyObject *args, PyObject *kwargs)
{
    PyObject *result = scope_rule_call_impl(rule, args, kwargs);
    if (result == NULL) {
        PyObject *what = PyUnicode_FromFormat("%U.%s", rule->op->op_name, rule->is_allow ? "ALLOW" : "BLOCK");
        if (what == NULL) return NULL;
        result = annotation_ignored(what);
        Py_DECREF(what);
    }
    return result;
}

static PyObject *
scope_rule_call_impl(AnotaSyscallRuleObject *rule, PyObject *args, PyObject *kwargs)
{
    if (rule->field == NULL) {
        return operation_add_paths(rule->op, args, kwargs, rule->is_allow);
    }
    const char *side = rule->is_allow ? "ALLOW" : "BLOCK";
    Py_ssize_t nargs = PyTuple_GET_SIZE(args);
    if (nargs == 0) {
        PyErr_Format(PyExc_TypeError, "%s.%s() requires at least one value",
                     side, rule->field);
        return NULL;
    }
    PyObject *kw = kwargs ? PyDict_Copy(kwargs) : PyDict_New();
    if (kw == NULL) return NULL;
    PyObject *result = NULL, *empty = NULL, *value = NULL;
    Py_ssize_t pos = 0;
    PyObject *name, *item;
    while (PyDict_Next(kw, &pos, &name, &item)) {
        const char *key = PyUnicode_AsUTF8(name);
        if (key == NULL) goto done;
        for (int i = 0; scope_rule_field_names[i] != NULL; i++) {
            if (equals_ignore_case(key, scope_rule_field_names[i])) {
                PyErr_Format(PyExc_TypeError,
                             "%s.%s(...) takes its values positionally; the keyword %s "
                             "names a second field", side, rule->field, key);
                goto done;
            }
        }
    }
    if (nargs == 1) {
        value = PyTuple_GET_ITEM(args, 0);
        Py_INCREF(value);
    }
    else {
        value = PySequence_List(args);
        if (value == NULL) goto done;
    }
    if (PyDict_SetItemString(kw, rule->field, value) < 0) goto done;
    empty = PyTuple_New(0);
    if (empty == NULL) goto done;
    result = operation_add_paths(rule->op, empty, kw, rule->is_allow);
 done:
    Py_XDECREF(empty);
    Py_XDECREF(value);
    Py_DECREF(kw);
    return result;
}

static PyObject *
scope_rule_getattro(PyObject *self, PyObject *attr)
{
    PyObject *result = PyObject_GenericGetAttr(self, attr);
    if (result != NULL || !PyErr_ExceptionMatches(PyExc_AttributeError)) {
        return result;
    }
    AnotaSyscallRuleObject *rule = (AnotaSyscallRuleObject *)self;
    if (rule->field != NULL || !PyUnicode_Check(attr)) return NULL;
    PyObject *type, *value, *tb;
    PyErr_Fetch(&type, &value, &tb);
    Py_ssize_t size;
    const char *key = PyUnicode_AsUTF8AndSize(attr, &size);
    const char *field = NULL;
    if (key == NULL) {
        PyErr_Clear();
    }
    else if ((size_t)size == strlen(key)) {
        for (int i = 0; scope_rule_field_names[i] != NULL; i++) {
            if (equals_ignore_case(key, scope_rule_field_names[i])) {
                field = scope_rule_field_names[i];
                break;
            }
        }
    }
    if (field == NULL) {
        PyErr_Restore(type, value, tb);
        return NULL;
    }
    Py_XDECREF(type); Py_XDECREF(value); Py_XDECREF(tb);
    return scope_rule_new(rule->op, rule->is_allow, field);
}

static PyObject *
scope_rule_repr(AnotaSyscallRuleObject *rule)
{
    return PyUnicode_FromFormat("<ANOTA_SYSCALL.%U.%s%s%s>", rule->op->op_name,
                                rule->is_allow ? "ALLOW" : "BLOCK",
                                rule->field ? "." : "", rule->field ? rule->field : "");
}

static PyTypeObject AnotaSyscallRule_Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "ANOTA_SYSCALL_RULE",
    .tp_basicsize = sizeof(AnotaSyscallRuleObject),
    .tp_dealloc = (destructor)scope_rule_dealloc,
    .tp_repr = (reprfunc)scope_rule_repr,
    .tp_call = (ternaryfunc)scope_rule_call,
    .tp_getattro = scope_rule_getattro,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = PyDoc_STR(
        "BLOCK(PATH=..., BASENAME=..., DOMAIN=..., IP=..., PROTOCOL=..., SCHEME=..., HOST=...)\n"
        "ALLOW(...)\n"
        "Add entries to the block list of this syscall class, or restrict the\n"
        "class to an allow list. Returns a policy handle. A field may also be\n"
        "written as an attribute with positional values:\n"
        "    ANOTA_SYSCALL.NETWORK.BLOCK.SCHEME(\"file\", \"php\")"),
};

static PyObject *
operation_get_block(AnotaSyscallOperationObject *op, void *Py_UNUSED(closure))
{
    return scope_rule_new(op, 0, NULL);
}

static PyObject *
operation_get_allow(AnotaSyscallOperationObject *op, void *Py_UNUSED(closure))
{
    return scope_rule_new(op, 1, NULL);
}

static PyMethodDef AnotaSyscallOperation_methods[] = {
    {"CLEAR", (PyCFunction)operation_clear, METH_NOARGS,
     PyDoc_STR("Clear policies for this operation and synchronize the monitor.")},
    {NULL, NULL}
};

static PyGetSetDef AnotaSyscallOperation_getset[] = {
    {"BLOCK", (getter)operation_get_block, NULL,
     PyDoc_STR("BLOCK(PATH=..., ...) or BLOCK.<FIELD>(value, ...): add entries to the "
               "block list for this syscall class."), NULL},
    {"ALLOW", (getter)operation_get_allow, NULL,
     PyDoc_STR("ALLOW(PATH=..., ...) or ALLOW.<FIELD>(value, ...): restrict this "
               "syscall class to the provided allow list."), NULL},
    {NULL}
};

static void
operation_dealloc(AnotaSyscallOperationObject *op)
{
    Py_XDECREF(op->owner);
    Py_XDECREF(op->op_name);
    PyObject_Del(op);
}

static PyTypeObject AnotaSyscallOperation_Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    "ANOTA_SYSCALL_OPERATION",      /* tp_name */
    sizeof(AnotaSyscallOperationObject), /* tp_basicsize */
    0,                              /* tp_itemsize */
    (destructor)operation_dealloc,  /* tp_dealloc */
    0,                              /* tp_vectorcall_offset */
    0,                              /* tp_getattr */
    0,                              /* tp_setattr */
    0,                              /* tp_as_async */
    0,                              /* tp_repr */
    0,                              /* tp_as_number */
    0,                              /* tp_as_sequence */
    0,                              /* tp_as_mapping */
    0,                              /* tp_hash */
    0,                              /* tp_call */
    0,                              /* tp_str */
    PyObject_GenericGetAttr,        /* tp_getattro */
    0,                              /* tp_setattro */
    0,                              /* tp_as_buffer */
    Py_TPFLAGS_DEFAULT,             /* tp_flags */
    "Per-operation policy controller used by ANOTA_SYSCALL", /* tp_doc */
    0,                              /* tp_traverse */
    0,                              /* tp_clear */
    0,                              /* tp_richcompare */
    0,                              /* tp_weaklistoffset */
    0,                              /* tp_iter */
    0,                              /* tp_iternext */
    AnotaSyscallOperation_methods,  /* tp_methods */
    0,
    AnotaSyscallOperation_getset,
};


/* ------------------------------------------------------------------------- */
/* Policy object                                                             */

static PyObject *
global_names(PyObject *args, int allow)
{
    Py_ssize_t nargs = PyTuple_GET_SIZE(args);
    if (nargs == 0) {
        PyErr_Format(PyExc_TypeError, "%s() requires at least one syscall name",
                     allow ? "ALLOW" : "BLOCK");
        return NULL;
    }
    PyObject *names = PyList_New(0);
    if (names == NULL) return NULL;
    for (Py_ssize_t i = 0; i < nargs; i++) {
        PyObject *name = normalize_syscall_name(PyTuple_GET_ITEM(args, i));
        if (name == NULL) goto error;
        if (!allow && !monitor_requested()) {
            const char *text = PyUnicode_AsUTF8(name);
            if (text == NULL) { Py_DECREF(name); goto error; }
            if (!name_in_table(text, inprocess_names)) {
                PyErr_Format(PyExc_ValueError,
                             "ANOTA_SYSCALL.BLOCK(\"%s\") is not observed by the in-process "
                             "hooks and would be ignored; start the eBPF monitor first "
                             "(ANOTA_SYSCALL_BACKEND=ebpf or ANOTA_SYSCALL_SIGNAL_START())",
                             text);
                Py_DECREF(name);
                goto error;
            }
        }
        int rc = PyList_Append(names, name);
        Py_DECREF(name);
        if (rc < 0) goto error;
    }
    return names;
 error:
    Py_DECREF(names);
    return NULL;
}

static PyObject *
anota_syscall_clear_impl(AnotaSyscallObject *self, PyObject *Py_UNUSED(ignored))
{
    if (PySet_Clear(self->blocked_syscalls) < 0) {
        return NULL;
    }
    if (PySet_Clear(self->allowed_syscalls) < 0) {
        return NULL;
    }
    PyDict_Clear(self->path_policies);
    Py_RETURN_NONE;
}

static PyObject *
add_global(AnotaSyscallObject *self, PyObject *args, int allow)
{
    PyObject *entries = global_names(args, allow);
    if (entries == NULL) return NULL;
    PolicyBackup backup;
    if (backup_policy(self, &backup) < 0) { Py_DECREF(entries); return NULL; }
    PyObject *target = allow ? self->allowed_syscalls : self->blocked_syscalls;
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(entries); i++) {
        if (PySet_Add(target, PyList_GET_ITEM(entries, i)) < 0) {
            Py_DECREF(entries);
            return finish_policy_change(self, &backup, NULL);
        }
    }
    PyObject *result = record_change(self, &backup, Py_None, allow, entries);
    Py_DECREF(entries);
    return result;
}

static PyObject *
add_global_logged(AnotaSyscallObject *self, PyObject *args, int is_allow)
{
    PyObject *result = add_global(self, args, is_allow);
    if (result == NULL) {
        PyObject *what = PyUnicode_FromString(is_allow ? "ALLOW" : "BLOCK");
        if (what == NULL) return NULL;
        result = annotation_ignored(what);
        Py_DECREF(what);
    }
    return result;
}
static PyObject *anota_syscall_block(AnotaSyscallObject *self, PyObject *args)
{ return add_global_logged(self, args, 0); }
static PyObject *anota_syscall_allow(AnotaSyscallObject *self, PyObject *args)
{ return add_global_logged(self, args, 1); }

static PyObject *
anota_syscall_clear(AnotaSyscallObject *self, PyObject *args)
{
    PolicyBackup backup;
    if (backup_policy(self, &backup) < 0) return NULL;
    PyObject *result = finish_policy_change(self, &backup, anota_syscall_clear_impl(self, args));
    if (result) invalidate_records(self, NULL);
    return result;
}

static PyObject *
anota_syscall_snapshot(AnotaSyscallObject *self, PyObject *Py_UNUSED(ignored))
{
    PyObject *blocked = PySequence_List(self->blocked_syscalls);
    PyObject *allowed = PySequence_List(self->allowed_syscalls);
    PyObject *ops = PyDict_New();
    PyObject *result = NULL;
    if (!blocked || !allowed || !ops || PyList_Sort(blocked) < 0 || PyList_Sort(allowed) < 0) {
        goto done;
    }
    Py_ssize_t pos = 0;
    PyObject *key, *pair;
    while (PyDict_Next(self->path_policies, &pos, &key, &pair)) {
        PyObject *a = PySequence_List(PyTuple_GET_ITEM(pair, 0));
        PyObject *b = PySequence_List(PyTuple_GET_ITEM(pair, 1));
        PyObject *t = (a && b) ? PyTuple_Pack(2, a, b) : NULL;
        Py_XDECREF(a);
        Py_XDECREF(b);
        if (t == NULL || PyDict_SetItem(ops, key, t) < 0) { Py_XDECREF(t); goto done; }
        Py_DECREF(t);
    }
    result = Py_BuildValue("{s:O,s:O,s:O}", "blocked", blocked, "allowed", allowed,
                           "operations", ops);
 done:
    Py_XDECREF(blocked);
    Py_XDECREF(allowed);
    Py_XDECREF(ops);
    return result;
}

static PyObject *anota_syscall_check_target(AnotaSyscallObject *, PyObject *);

static PyObject *
anota_syscall_exempt_fd(AnotaSyscallObject *self, PyObject *arg)
{
    int fd = _PyLong_AsInt(arg);
    if (fd == -1 && PyErr_Occurred()) return NULL;
    int bad;
    FdEntry *e = fd_current(fd, &bad);
    if (e == NULL || !e->valid) {
        PyErr_SetString(PyExc_ValueError, bad ? "not an open descriptor"
                                              : "descriptor cannot be tracked");
        return NULL;
    }
    e->exempt = 1;
    Py_RETURN_NONE;
}

static PyObject *
anota_syscall_exempted(AnotaSyscallObject *self, PyObject *Py_UNUSED(ignored))
{
    return PyLong_FromUnsignedLong(exempted_io);
}

static PyMethodDef AnotaSyscall_methods[] = {
    {"_exempt_fd", (PyCFunction)anota_syscall_exempt_fd, METH_O,
     PyDoc_STR("_exempt_fd(fd): never check I/O through fd while it refers to the "
               "same file (harness escape hatch, not a policy primitive).")},
    {"_exempted", (PyCFunction)anota_syscall_exempted, METH_NOARGS,
     PyDoc_STR("_exempted() -> number of descriptor operations skipped by _exempt_fd.")},
    {"_check", (PyCFunction)anota_syscall_check_target, METH_VARARGS,
     PyDoc_STR("_check(scopes, field, target[, mode]) -> 'allow' | 'block' (tests).")},
    {"_snapshot", (PyCFunction)anota_syscall_snapshot, METH_NOARGS,
     PyDoc_STR("Installed rules (copies), for tests and debugging.")},
    {"CLEAR", (PyCFunction)anota_syscall_clear, METH_NOARGS,
     PyDoc_STR("Clear all syscall policies and synchronize the monitor.")},
    {"BLOCK", (PyCFunction)anota_syscall_block, METH_VARARGS,
     PyDoc_STR("BLOCK(name, ...)\n"
               "Block the named syscalls regardless of arguments.")},
    {"ALLOW", (PyCFunction)anota_syscall_allow, METH_VARARGS,
     PyDoc_STR("ALLOW(name, ...)\n"
               "Whitelist the named syscalls (others will be denied).")},
    {"clear", (PyCFunction)anota_syscall_clear, METH_NOARGS,
     PyDoc_STR("Clear all syscall policies.")},
    {NULL, NULL}
};

static void
anota_syscall_dealloc(AnotaSyscallObject *self)
{
    Py_XDECREF(self->records);
    Py_XDECREF(self->blocked_syscalls);
    Py_XDECREF(self->allowed_syscalls);
    Py_XDECREF(self->path_policies);
    Py_XDECREF(self->operation_cache);
    PyObject_Del(self);
}

static PyObject *
create_operation_object(AnotaSyscallObject *self, PyObject *canonical)
{
    AnotaSyscallOperationObject *op =
        PyObject_New(AnotaSyscallOperationObject, &AnotaSyscallOperation_Type);
    if (op == NULL) {
        return NULL;
    }
    Py_INCREF(self);
    op->owner = self;
    Py_INCREF(canonical);
    op->op_name = canonical;
    return (PyObject *)op;
}

static const char *const internal_networks[] = {
    "0.0.0.0", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "::", "::1", "fc00::/7", "fe80::/10", NULL
};
static const char *const internal_networks_v1[] = {
    "0.0.0.0", "127.*", "10.*", "172.16.*", "172.17.*", "172.18.*", "172.19.*",
    "172.20.*", "172.21.*", "172.22.*", "172.23.*", "172.24.*", "172.25.*",
    "172.26.*", "172.27.*", "172.28.*", "172.29.*", "172.30.*", "172.31.*",
    "192.168.*", "169.254.*", "::", "::1", "fc*", "fd*", "fe8*", "fe9*", "fea*",
    "feb*", NULL
};

static PyObject *
internal_networks_tuple(void)
{
    const char *const *list = policy_version >= 2 ? internal_networks : internal_networks_v1;
    Py_ssize_t n = 0;
    while (list[n] != NULL) n++;
    PyObject *t = PyTuple_New(n);
    if (t == NULL) return NULL;
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *s = PyUnicode_FromString(list[i]);
        if (s == NULL) { Py_DECREF(t); return NULL; }
        PyTuple_SET_ITEM(t, i, s);
    }
    return t;
}

static PyObject *
anota_syscall_getattro(PyObject *self_obj, PyObject *attr)
{
    PyObject *result = PyObject_GenericGetAttr(self_obj, attr);
    if (result != NULL || !PyErr_ExceptionMatches(PyExc_AttributeError)) {
        return result;
    }
    PyErr_Clear();
    if (!PyUnicode_Check(attr)) {
        PyErr_SetObject(PyExc_AttributeError, attr);
        return NULL;
    }
    if (PyUnicode_CompareWithASCIIString(attr, "INTERNAL") == 0) {
        return internal_networks_tuple();
    }
    PyObject *canonical = canonical_scope_name(attr, 1, "ANOTA_SYSCALL scope");
    if (canonical == NULL) {
        if (PyErr_ExceptionMatches(PyExc_ValueError)) {
            PyObject *type, *value, *tb;
            PyErr_Fetch(&type, &value, &tb);
            PyErr_SetObject(PyExc_AttributeError, value);
            Py_XDECREF(type); Py_XDECREF(value); Py_XDECREF(tb);
        }
        return NULL;
    }
    AnotaSyscallObject *self = (AnotaSyscallObject *)self_obj;
    PyObject *op = PyDict_GetItemWithError(self->operation_cache, canonical);
    if (op != NULL) {
        Py_INCREF(op);
        Py_DECREF(canonical);
        return op;
    }
    if (PyErr_Occurred()) {
        Py_DECREF(canonical);
        return NULL;
    }
    op = create_operation_object(self, canonical);
    if (op == NULL || PyDict_SetItem(self->operation_cache, canonical, op) < 0) {
        Py_XDECREF(op);
        Py_DECREF(canonical);
        return NULL;
    }
    Py_DECREF(canonical);
    return op;
}

static PyTypeObject AnotaSyscall_Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    "ANOTA_SYSCALL",                /* tp_name */
    sizeof(AnotaSyscallObject),     /* tp_basicsize */
    0,                              /* tp_itemsize */
    (destructor)anota_syscall_dealloc, /* tp_dealloc */
    0,                              /* tp_vectorcall_offset */
    0,                              /* tp_getattr */
    0,                              /* tp_setattr */
    0,                              /* tp_as_async */
    0,                              /* tp_repr */
    0,                              /* tp_as_number */
    0,                              /* tp_as_sequence */
    0,                              /* tp_as_mapping */
    0,                              /* tp_hash */
    0,                              /* tp_call */
    0,                              /* tp_str */
    anota_syscall_getattro,         /* tp_getattro */
    0,                              /* tp_setattro */
    0,                              /* tp_as_buffer */
    Py_TPFLAGS_DEFAULT,             /* tp_flags */
    "ANOTA_SYSCALL policy controller", /* tp_doc */
    0,                              /* tp_traverse */
    0,                              /* tp_clear */
    0,                              /* tp_richcompare */
    0,                              /* tp_weaklistoffset */
    0,                              /* tp_iter */
    0,                              /* tp_iternext */
    AnotaSyscall_methods,           /* tp_methods */
};


/* ------------------------------------------------------------------------- */
/* Public entry points                                                       */

PyObject *
_PyAnotaSyscall_GetSingleton(void)
{
    if (anota_syscall_singleton != NULL) {
        Py_INCREF(anota_syscall_singleton);
        return anota_syscall_singleton;
    }

    if (PyType_Ready(&AnotaSyscallRule_Type) < 0) {
        return NULL;
    }
    if (PyType_Ready(&AnotaSyscallOperation_Type) < 0) {
        return NULL;
    }
    if (PyType_Ready(&AnotaSyscall_Type) < 0) {
        return NULL;
    }

    AnotaSyscallObject *self =
        PyObject_New(AnotaSyscallObject, &AnotaSyscall_Type);
    if (self == NULL) {
        return NULL;
    }

    self->blocked_syscalls = PySet_New(NULL);
    if (self->blocked_syscalls == NULL) {
        PyObject_Del(self);
        return NULL;
    }
    self->allowed_syscalls = PySet_New(NULL);
    if (self->allowed_syscalls == NULL) {
        Py_DECREF(self->blocked_syscalls);
        PyObject_Del(self);
        return NULL;
    }
    self->path_policies = PyDict_New();
    if (self->path_policies == NULL) {
        Py_DECREF(self->blocked_syscalls);
        Py_DECREF(self->allowed_syscalls);
        PyObject_Del(self);
        return NULL;
    }
    self->operation_cache = PyDict_New();
    if (self->operation_cache == NULL) {
        Py_DECREF(self->blocked_syscalls);
        Py_DECREF(self->allowed_syscalls);
        Py_DECREF(self->path_policies);
        PyObject_Del(self);
        return NULL;
    }

    self->records = PyList_New(0);
    if (!self->records) { Py_DECREF(self); return NULL; }
    anota_syscall_singleton = (PyObject *)self;
    Py_INCREF(anota_syscall_singleton);
    return anota_syscall_singleton;
}

static void toctou_read_environment(void);
static void take_error_text(char *buf, size_t size);

static void
import_read_environment(void)
{
    const char *v = getenv("ANOTA_SYSCALL_IGNORE_IMPORTS");
    if (v == NULL || v[0] == '\0' || strcmp(v, "0") == 0) {
        return;
    }
    if (strcmp(v, "1") == 0) {
        ignore_imports = 1;
        return;
    }
    char line[256], value[40];
    size_t len = strlen(v) < 32 ? strlen(v) : 32;
    for (size_t i = 0; i < len; i++) {
        value[i] = (v[i] >= 0x20 && v[i] < 0x7f) ? v[i] : '?';
    }
    value[len] = '\0';
    PyOS_snprintf(line, sizeof(line),
                  "ANOTA: ignoring ANOTA_SYSCALL_IGNORE_IMPORTS=%s (expected 0 or 1); the "
                  "import system's file reads are checked", value);
    _PyAnotaReport_Diagnostic(line);
}

void
_PyAnotaSyscall_SetIgnoreImports(int on)
{
    on = on != 0;
    if (on == ignore_imports) {
        return;
    }
    ignore_imports = on;
    policy_generation++;
#ifndef MS_WINDOWS
    AnotaSyscallObject *self = get_singleton_struct();
    if (self == NULL || monitor_syncing || import_marker_state < 0 ||
        !(monitor_enabled && monitor_origin_pid == (long)getpid())) {
        return;
    }
    if (sync_policy(self, monitor_target_pid, "replace") < 0) {
        char error[320], message[640];
        take_error_text(error, sizeof(error));
        PyOS_snprintf(message, sizeof(message),
                      "the eBPF monitor update for ANOTA_SYSCALL_IGNORE_IMPORTS failed (%s); "
                      "the monitor applies the option from the next policy update that reaches "
                      "it", error);
        _PyAnotaReport report = {
            .kind = ANOTA_KIND_SYSCALL,
            .op = "ignore-imports",
            .detail = "monitor update failed",
            .policy = "ANOTA_SYSCALL_IGNORE_IMPORTS",
            .message = message,
        };
        _PyAnotaReport_Incomplete(&report);
    }
#endif
}

int
_PyAnotaSyscall_Init(void)
{
    static int version_read = 0, toctou_read = 0;
    if (version_read) {
        return 0;
    }
    if (!toctou_read) {
        toctou_read = 1;
        toctou_read_environment();
        import_read_environment();
    }
    const char *v = getenv("ANOTA_POLICY_VERSION");
    if (v == NULL || v[0] == '\0' || strcmp(v, "1") == 0) {
        policy_version = 1;
    }
    else if (strcmp(v, "2") == 0) {
        policy_version = 2;
    }
    else {
        PyErr_Format(PyExc_ValueError,
                     "invalid ANOTA_POLICY_VERSION=%.40s (expected 1 or 2)", v);
        return -1;
    }
    version_read = 1;
    return 0;
}

PyObject *
_PyAnotaSyscall_SignalStart(PyObject *Py_UNUSED(self), PyObject *args, PyObject *kwargs)
{
    static char *kwlist[] = {"pid", NULL};
    PyObject *pid_obj = Py_None;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "|O:ANOTA_SYSCALL_SIGNAL_START",
                                    kwlist, &pid_obj)) return NULL;
#ifndef MS_WINDOWS
    long pid = pid_obj == Py_None ? (long)getpid() : PyLong_AsLong(pid_obj);
    if (pid == -1 && PyErr_Occurred()) return NULL;
    if (pid <= 0 || (unsigned long)pid > 0xffffffffUL) {
        PyErr_SetString(PyExc_ValueError, "pid must be a positive 32-bit process id");
        return NULL;
    }
    if (sync_policy(get_singleton_struct(), pid, "replace") < 0) return NULL;
    Py_RETURN_NONE;
#else
    PyErr_SetString(PyExc_NotImplementedError, "Aya syscall monitoring requires Linux");
    return NULL;
#endif
}

PyObject *
_PyAnotaSyscall_SignalStop(PyObject *Py_UNUSED(self), PyObject *Py_UNUSED(ignored))
{
#ifndef MS_WINDOWS
    if (sync_policy(get_singleton_struct(), (monitor_enabled && monitor_origin_pid == (long)getpid())
        ? monitor_target_pid : (long)getpid(), "stop") < 0) return NULL;
    Py_RETURN_NONE;
#else
    PyErr_SetString(PyExc_NotImplementedError, "Aya syscall monitoring requires Linux");
    return NULL;
#endif
}

int
_PyAnotaSyscall_ClearAll(void)
{
    AnotaSyscallObject *self = get_singleton_struct();
    if (!self) return 0;
    PyObject *result = anota_syscall_clear(self, NULL);
    if (!result) return -1;
    Py_DECREF(result);
    return 0;
}

static void
toctou_note_inprocess(unsigned options)
{
    unsigned fresh = options & ~toctou_noted;
    if (fresh == 0 || monitor_requested()) {
        return;
    }
    toctou_noted |= fresh;
    int both = fresh == (TOCTOU_NOTE_SENSITIVE | TOCTOU_NOTE_RULES);
    char line[512];
    PyOS_snprintf(line, sizeof(line),
                  "ANOTA: %s%s%s need%s the eBPF monitor (ANOTA_SYSCALL_BACKEND=ebpf or "
                  "ANOTA_SYSCALL_SIGNAL_START()); with the in-process backend there is no "
                  "TOCTOU detection and %s no effect",
                  (fresh & TOCTOU_NOTE_SENSITIVE) ? "ANOTA_TOCTOU_SENSITIVE (toctou_sensitive)" : "",
                  both ? " and " : "",
                  (fresh & TOCTOU_NOTE_RULES) ? "ANOTA_BUILTIN_RULES (builtin_rules)" : "",
                  both ? "" : "s", both ? "they have" : "it has");
    _PyAnotaReport_Diagnostic(line);
}

static unsigned
env_name_list(const char *var, const char *v, unsigned (*bit_of)(const char *, size_t),
              const char *known)
{
    char line[512];
    unsigned bits = 0;
    for (const char *p = v; p != NULL && *p != '\0';) {
        const char *comma = strchr(p, ',');
        const char *end = comma ? comma : p + strlen(p);
        const char *start = p;
        while (start < end && (*start == ' ' || *start == '\t')) start++;
        const char *stop = end;
        while (stop > start && (stop[-1] == ' ' || stop[-1] == '\t')) stop--;
        if (stop > start) {
            unsigned bit = bit_of(start, (size_t)(stop - start));
            if (bit != 0) {
                bits |= bit;
            }
            else {
                char name[72];
                size_t len = (size_t)(stop - start) < 68 ? (size_t)(stop - start) : 68;
                memcpy(name, start, len);
                name[len] = '\0';
                strcpy(line, "ANOTA: ignoring unknown ");
                diag_append(line, sizeof(line), var, 32);
                diag_append(line, sizeof(line), " name '", 16);
                diag_append(line, sizeof(line), name, 64);
                diag_append(line, sizeof(line), "' (known: ", 16);
                diag_append(line, sizeof(line), known, 96);
                diag_append(line, sizeof(line), ")", 4);
                _PyAnotaReport_Diagnostic(line);
            }
        }
        p = comma ? comma + 1 : end;
    }
    return bits;
}

static void
toctou_read_environment(void)
{
    int sensitive = 0;
    unsigned rules;
    const char *v = getenv("ANOTA_TOCTOU_SENSITIVE");
    if (v != NULL && v[0] != '\0' && strcmp(v, "0") != 0) {
        if (strcmp(v, "1") == 0) {
            sensitive = ANOTA_TOCTOU_BOTH;
        }
        else {
            sensitive = (int)env_name_list("ANOTA_TOCTOU_SENSITIVE", v, toctou_pattern_bit,
                                           "0, 1, check-then-use, create-then-restrict");
        }
    }
    rules = env_name_list("ANOTA_BUILTIN_RULES", getenv("ANOTA_BUILTIN_RULES"),
                          builtin_rule_bit, "create-then-restrict, lost-race");
    _PyAnotaSyscall_ToctouSensitiveOn = sensitive;
    builtin_rules = rules;
    toctou_note_inprocess((sensitive ? TOCTOU_NOTE_SENSITIVE : 0) |
                          (rules ? TOCTOU_NOTE_RULES : 0));
}

static void
take_error_text(char *buf, size_t size)
{
    PyObject *type, *value, *tb, *text = NULL;
    PyErr_Fetch(&type, &value, &tb);
    buf[0] = '\0';
    diag_append(buf, size, type != NULL && PyType_Check(type) ?
                ((PyTypeObject *)type)->tp_name : "error", 64);
    if (value != NULL && PyUnicode_CheckExact(value)) {
        text = value;
    }
    else if (value != NULL && PyExceptionInstance_Check(value)) {
        if (PyObject_TypeCheck(value, (PyTypeObject *)PyExc_OSError)) {
            text = ((PyOSErrorObject *)value)->strerror;
        }
        else {
            PyObject *args = ((PyBaseExceptionObject *)value)->args;
            if (args != NULL && PyTuple_Check(args) && PyTuple_GET_SIZE(args) > 0) {
                text = PyTuple_GET_ITEM(args, 0);
            }
        }
    }
    if (text != NULL && PyUnicode_CheckExact(text)) {
        char t[256];
        _PyAnotaReport_DescribeText(text, t, sizeof(t));
        diag_append(buf, size, ": ", 2);
        diag_append(buf, size, t, sizeof(t));
    }
    Py_XDECREF(type);
    Py_XDECREF(value);
    Py_XDECREF(tb);
}

static void
toctou_describe_path(const char *path, char *buf, size_t size)
{
    PyObject *s = PyUnicode_DecodeUTF8(path, (Py_ssize_t)strlen(path), "strict");
    if (s == NULL) {
        PyErr_Clear();
        PyOS_snprintf(buf, size, "?");
        return;
    }
    _PyAnotaReport_DescribeText(s, buf, size);
    Py_DECREF(s);
}

static void
toctou_unsent(const char *path)
{
    char error[320], target[512], message[1024];
    take_error_text(error, sizeof(error));
    toctou_describe_path(path, target, sizeof(target));
    PyOS_snprintf(message, sizeof(message),
                  "TOCTOU sensitive file %s was not sent to the eBPF monitor (%s); it is not "
                  "checked for TOCTOU until a later policy update reaches the monitor",
                  target, error);
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_SYSCALL,
        .op = "toctou-sensitive",
        .target = target,
        .detail = "monitor update failed",
        .policy = "ANOTA_TOCTOU_SENSITIVE",
        .message = message,
    };
    _PyAnotaReport_Incomplete(&report);
}

void
_PyAnotaSyscall_ToctouWrite(int fd, PyObject *data)
{
#if defined(__linux__) && !defined(MS_WINDOWS)
    if (!_PyAnotaSyscall_ToctouSensitiveOn || fd < 0 || data == NULL || toctou_full ||
        _PyAnotaTaint_InstalledOrigins == 0 || !monitor_requested()) {
        return;
    }
    static const char deleted[] = " (deleted)";
    const size_t deleted_len = sizeof(deleted) - 1;
    char link[64], buf[MAXPATHLEN + 1];
    struct stat st;
    ssize_t n;
    int saved_errno = errno;
    PyObject *et, *ev, *etb;
    PyErr_Fetch(&et, &ev, &etb);
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        goto done;
    }
    if (!_PyAnotaTaint_IsTainted(data)) {
        goto done;
    }
    PyOS_snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    n = readlink(link, buf, sizeof(buf));
    if (n <= 0 || (size_t)n >= sizeof(buf) || buf[0] != '/') {
        goto done;
    }
    buf[n] = '\0';
    if ((size_t)n >= deleted_len && memcmp(buf + n - deleted_len, deleted, deleted_len) == 0) {
        goto done;
    }
    {
        PyObject *check = PyUnicode_DecodeUTF8(buf, n, "strict");
        if (check == NULL) {
            goto done;
        }
        Py_DECREF(check);
    }
    for (Py_ssize_t i = 0; i < toctou_count; i++) {
        if (strcmp(toctou_paths[i], buf) == 0) {
            goto done;
        }
    }
    if (toctou_count >= TOCTOU_SENSITIVE_MAX) {
        char target[512], message[1024];
        toctou_full = 1;
        toctou_describe_path(buf, target, sizeof(target));
        PyOS_snprintf(message, sizeof(message),
                      "toctou sensitive set full (%d files); %s and later files that "
                      "sensitive data is written to are not checked for TOCTOU",
                      TOCTOU_SENSITIVE_MAX, target);
        _PyAnotaReport report = {
            .kind = ANOTA_KIND_SYSCALL,
            .op = "toctou-sensitive",
            .target = target,
            .detail = "toctou sensitive set full",
            .policy = "ANOTA_TOCTOU_SENSITIVE",
            .message = message,
        };
        _PyAnotaReport_Incomplete(&report);
        goto done;
    }
    char *copy = PyMem_RawMalloc((size_t)n + 1);
    if (copy == NULL) {
        char target[512], message[1024];
        toctou_describe_path(buf, target, sizeof(target));
        PyOS_snprintf(message, sizeof(message),
                      "TOCTOU sensitive file %s could not be recorded (no memory); it is "
                      "not checked for TOCTOU", target);
        _PyAnotaReport report = {
            .kind = ANOTA_KIND_SYSCALL,
            .op = "toctou-sensitive",
            .target = target,
            .detail = "no memory",
            .policy = "ANOTA_TOCTOU_SENSITIVE",
            .message = message,
        };
        _PyAnotaReport_Incomplete(&report);
        goto done;
    }
    memcpy(copy, buf, (size_t)n + 1);
    toctou_paths[toctou_count++] = copy;
    if (!monitor_syncing) {
        AnotaSyscallObject *self = get_singleton_struct();
        if (self != NULL &&
            sync_policy(self, (monitor_enabled && monitor_origin_pid == (long)getpid())
                ? monitor_target_pid : (long)getpid(), "replace") < 0) {
            toctou_unsent(copy);
        }
    }
 done:
    if (PyErr_Occurred()) {
        PyErr_Clear();
    }
    PyErr_Restore(et, ev, etb);
    errno = saved_errno;
#else
    (void)fd;
    (void)data;
#endif
}

int
_PyAnotaSyscall_ParseToctouSensitive(PyObject *value, int *out)
{
    static const char expected[] =
        "True, False, or pattern names ('check-then-use', 'create-then-restrict')";
    int mask = 0;
    if (PyBool_Check(value)) {
        *out = value == Py_True ? ANOTA_TOCTOU_BOTH : 0;
        return 0;
    }
    int single = PyUnicode_Check(value);
    if (!single && !PyList_Check(value) && !PyTuple_Check(value)) {
        PyErr_Format(PyExc_ValueError, "ANOTA_CONFIG: toctou_sensitive must be %s, not %.100s",
                     expected, Py_TYPE(value)->tp_name);
        return -1;
    }
    Py_ssize_t size = single ? 1 : PySequence_Fast_GET_SIZE(value);
    if (size == 0) {
        PyErr_SetString(PyExc_ValueError,
                        "ANOTA_CONFIG: toctou_sensitive lists no pattern (False turns it off)");
        return -1;
    }
    for (Py_ssize_t i = 0; i < size; i++) {
        PyObject *item = single ? value : PySequence_Fast_GET_ITEM(value, i);
        Py_ssize_t len = 0;
        const char *name = PyUnicode_Check(item) ? PyUnicode_AsUTF8AndSize(item, &len) : NULL;
        if (name == NULL && PyErr_Occurred()) {
            PyErr_Clear();
        }
        unsigned bit = name != NULL && (size_t)len == strlen(name) ?
                       toctou_pattern_bit(name, (size_t)len) : 0;
        if (bit == 0) {
            if (PyUnicode_CheckExact(item)) {
                PyErr_Format(PyExc_ValueError,
                             "ANOTA_CONFIG: unknown toctou_sensitive pattern %R "
                             "(expected 'check-then-use' or 'create-then-restrict')", item);
            }
            else {
                PyErr_Format(PyExc_ValueError,
                             "ANOTA_CONFIG: toctou_sensitive entry %zd is a %.100s, not a "
                             "pattern name", i, Py_TYPE(item)->tp_name);
            }
            return -1;
        }
        mask |= (int)bit;
    }
    *out = mask;
    return 0;
}

int
_PyAnotaSyscall_ParseBuiltinRules(PyObject *value, unsigned *out)
{
    unsigned rules = 0;
    if (!PyList_Check(value) && !PyTuple_Check(value)) {
        PyErr_Format(PyExc_ValueError,
                     "ANOTA_CONFIG: builtin_rules must be a list of rule names "
                     "('create-then-restrict', 'lost-race'), not %.100s",
                     Py_TYPE(value)->tp_name);
        return -1;
    }
    Py_ssize_t size = PySequence_Fast_GET_SIZE(value);
    for (Py_ssize_t i = 0; i < size; i++) {
        PyObject *item = PySequence_Fast_GET_ITEM(value, i);
        Py_ssize_t len = 0;
        const char *name = PyUnicode_Check(item) ? PyUnicode_AsUTF8AndSize(item, &len) : NULL;
        if (name == NULL && PyErr_Occurred()) {
            PyErr_Clear();
        }
        unsigned bit = name != NULL && (size_t)len == strlen(name) ?
                       builtin_rule_bit(name, (size_t)len) : 0;
        if (bit == 0) {
            if (PyUnicode_CheckExact(item)) {
                PyErr_Format(PyExc_ValueError,
                             "ANOTA_CONFIG: unknown built-in rule %R "
                             "(expected 'create-then-restrict' or 'lost-race')", item);
            }
            else {
                PyErr_Format(PyExc_ValueError,
                             "ANOTA_CONFIG: builtin_rules entry %zd is a %.100s, not a rule "
                             "name ('create-then-restrict' or 'lost-race')",
                             i, Py_TYPE(item)->tp_name);
            }
            return -1;
        }
        rules |= bit;
    }
    *out = rules;
    return 0;
}

int
_PyAnotaSyscall_ToctouSensitive(void)
{
    return _PyAnotaSyscall_ToctouSensitiveOn;
}

unsigned
_PyAnotaSyscall_BuiltinRules(void)
{
    return builtin_rules;
}

static void
toctou_session_failed(int started)
{
    char error[320], message[1024], policy[64];
    const char *what = _PyAnotaSyscall_ToctouSensitiveOn && builtin_rules ?
        "ANOTA_TOCTOU_SENSITIVE and ANOTA_BUILTIN_RULES" :
        _PyAnotaSyscall_ToctouSensitiveOn ? "ANOTA_TOCTOU_SENSITIVE" : "ANOTA_BUILTIN_RULES";
    take_error_text(error, sizeof(error));
    PyOS_snprintf(policy, sizeof(policy), "%s", what);
    PyOS_snprintf(message, sizeof(message),
                  "the eBPF monitor %s for %s failed (%s); TOCTOU is not checked as configured "
                  "until a later policy update reaches the monitor",
                  started ? "update" : "session start", what, error);
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_SYSCALL,
        .op = "toctou-session",
        .detail = started ? "monitor update failed" : "monitor session not started",
        .policy = policy,
        .message = message,
    };
    _PyAnotaReport_Incomplete(&report);
}

void
_PyAnotaSyscall_SetToctouOptions(int sensitive, unsigned rules)
{
    int old_sensitive = _PyAnotaSyscall_ToctouSensitiveOn;
    unsigned old_rules = builtin_rules;
    sensitive &= ANOTA_TOCTOU_BOTH;
    if (sensitive == old_sensitive && rules == old_rules) {
        return;
    }
    _PyAnotaSyscall_ToctouSensitiveOn = sensitive;
    builtin_rules = rules;
    toctou_note_inprocess((sensitive && !old_sensitive ? TOCTOU_NOTE_SENSITIVE : 0) |
                          ((rules & ~old_rules) ? TOCTOU_NOTE_RULES : 0));
#ifndef MS_WINDOWS
    AnotaSyscallObject *self = get_singleton_struct();
    if (self == NULL || !monitor_requested() || monitor_syncing) {
        return;
    }
    int session = monitor_enabled && monitor_origin_pid == (long)getpid();
    int fields_changed = rules != old_rules || (toctou_count > 0 && sensitive != old_sensitive);
    if (session ? fields_changed : (sensitive || rules != 0)) {
        if (sync_policy(self, session ? monitor_target_pid : (long)getpid(), "replace") < 0) {
            toctou_session_failed(session);
        }
    }
#endif
}

void
_PyAnotaSyscall_StartupSession(void)
{
#ifndef MS_WINDOWS
    static int started = 0;
    AnotaSyscallObject *self = get_singleton_struct();
    if (started || (builtin_rules == 0 && !_PyAnotaSyscall_ToctouSensitiveOn) ||
        self == NULL || !monitor_requested() || monitor_enabled) {
        return;
    }
    started = 1;
    if (sync_policy(self, (long)getpid(), "replace") < 0) {
        toctou_session_failed(0);
    }
#endif
}

static const char *const open_raw[] = {"OPEN", "OPENAT", NULL};
static const char *const exec_raw[] = {"EXECVE", NULL};
static const char *const fexec_raw[] = {"EXECVE", "EXECVEAT", NULL};

#ifndef O_TMPFILE
#  define O_TMPFILE 0
#endif

static unsigned
open_roles(int flags)
{
    unsigned roles = ANOTA_ROLE_FILE;
    int acc = flags & O_ACCMODE;
    if (acc != O_WRONLY) roles |= ANOTA_ROLE_READ;
    if (acc != O_RDONLY || (flags & (O_CREAT | O_TRUNC))) roles |= ANOTA_ROLE_WRITE;
    return roles;
}

int
_PyAnotaSyscall_ObserveOpen(const char *api, const char *cpath, PyObject *path_obj,
                            int dir_fd, int flags, long mode)
{
    if (!_PyAnotaSyscall_Active()) return 0;
    int creates = (flags & O_CREAT) || (O_TMPFILE && (flags & O_TMPFILE) == O_TMPFILE);
    _PyAnotaObservation obs = {.api = api, .raw = open_raw, .noperands = 1};
    obs.operand[0] = (_PyAnotaOperand){
        .type = ANOTA_OPERAND_PATH, .roles = open_roles(flags) | ANOTA_ROLE_OPEN,
        .cpath = cpath, .value = path_obj, .dir_fd = dir_fd,
        .mode = creates ? (long)((unsigned long)mode & 07777) : -1,
    };
    return _PyAnotaSyscall_Observe(&obs);
}

int
_PyAnotaSyscall_ObserveOpenPath(const char *api, const char *cpath, PyObject *path_obj,
                                int dir_fd, int flags, long mode, PyObject **checked_path)
{
    *checked_path = NULL;
    if (!_PyAnotaSyscall_Active()) return 0;
    observe_path_out = checked_path;
    int rc = _PyAnotaSyscall_ObserveOpen(api, cpath, path_obj, dir_fd, flags, mode);
    observe_path_out = NULL;
    if (rc < 0) Py_CLEAR(*checked_path);
    return rc;
}

int
_PyAnotaSyscall_ObserveFdOpen(const char *api, int fd, int flags)
{
    if (!_PyAnotaSyscall_Active()) return 0;
    if (fd_exempt(fd)) {
        exempted_io++;
        return 0;
    }
    _PyAnotaObservation obs = {.api = api, .raw = NULL, .noperands = 1};
    obs.operand[0] = (_PyAnotaOperand){
        .type = ANOTA_OPERAND_FD, .roles = open_roles(flags & ~(O_CREAT | O_TRUNC)),
        .fd = fd, .dir_fd = ANOTA_DIR_FD_CWD, .mode = -1,
    };
    return _PyAnotaSyscall_Observe(&obs);
}

int
_PyAnotaSyscall_ObserveExec(const char *api, const char *cpath, PyObject *path_obj, int fd)
{
    if (!_PyAnotaSyscall_Active()) return 0;
    _PyAnotaObservation obs = {.api = api, .raw = fd >= 0 ? fexec_raw : exec_raw,
                               .noperands = 1};
    obs.operand[0] = (_PyAnotaOperand){
        .type = fd >= 0 ? ANOTA_OPERAND_FD : ANOTA_OPERAND_PATH,
        .roles = ANOTA_ROLE_FILE, .cpath = cpath, .value = path_obj, .fd = fd,
        .dir_fd = ANOTA_DIR_FD_CWD, .mode = -1,
    };
    return _PyAnotaSyscall_Observe(&obs);
}

#define FS_W (ANOTA_ROLE_FILE | ANOTA_ROLE_WRITE)
#define FS_R (ANOTA_ROLE_FILE | ANOTA_ROLE_READ)

static const char *const raw_unlink[] = {"UNLINK", "UNLINKAT", NULL};
static const char *const raw_rmdir[] = {"RMDIR", "UNLINKAT", NULL};
static const char *const raw_mkdir[] = {"MKDIR", "MKDIRAT", NULL};
static const char *const raw_chmod[] = {"CHMOD", "FCHMODAT", "FCHMODAT2", NULL};
static const char *const raw_fchmod[] = {"FCHMOD", NULL};
static const char *const raw_chown[] = {"CHOWN", "LCHOWN", "FCHOWNAT", NULL};
static const char *const raw_fchown[] = {"FCHOWN", NULL};
static const char *const raw_truncate[] = {"TRUNCATE", NULL};
static const char *const raw_ftruncate[] = {"FTRUNCATE", NULL};
static const char *const raw_utime[] = {"UTIMENSAT", "UTIMES", "UTIME", "FUTIMESAT", NULL};
static const char *const raw_futime[] = {"UTIMENSAT", "FUTIMESAT", NULL};
static const char *const raw_setxattr[] = {"SETXATTR", "LSETXATTR", NULL};
static const char *const raw_fsetxattr[] = {"FSETXATTR", NULL};
static const char *const raw_removexattr[] = {"REMOVEXATTR", "LREMOVEXATTR", NULL};
static const char *const raw_fremovexattr[] = {"FREMOVEXATTR", NULL};
static const char *const raw_listdir[] = {"OPENAT", "GETDENTS64", "GETDENTS", NULL};
static const char *const raw_flistdir[] = {"GETDENTS64", "GETDENTS", NULL};
static const char *const raw_rename[] = {"RENAME", "RENAMEAT", "RENAMEAT2", NULL};
static const char *const raw_link[] = {"LINK", "LINKAT", NULL};
static const char *const raw_symlink[] = {"SYMLINK", "SYMLINKAT", NULL};

static const struct {
    const char *api;
    const char *const *raw;
    const char *const *fd_raw;
    unsigned roles;
} fs_ops[ANOTA_FS_COUNT] = {
    [ANOTA_FS_REMOVE] = {"os.remove", raw_unlink, raw_unlink, FS_W},
    [ANOTA_FS_RMDIR] = {"os.rmdir", raw_rmdir, raw_rmdir, FS_W},
    [ANOTA_FS_MKDIR] = {"os.mkdir", raw_mkdir, raw_mkdir, FS_W},
    [ANOTA_FS_CHMOD] = {"os.chmod", raw_chmod, raw_fchmod, FS_W},
    [ANOTA_FS_LCHMOD] = {"os.lchmod", raw_chmod, raw_fchmod, FS_W},
    [ANOTA_FS_CHOWN] = {"os.chown", raw_chown, raw_fchown, FS_W},
    [ANOTA_FS_LCHOWN] = {"os.lchown", raw_chown, raw_fchown, FS_W},
    [ANOTA_FS_TRUNCATE] = {"os.truncate", raw_truncate, raw_ftruncate, FS_W},
    [ANOTA_FS_UTIME] = {"os.utime", raw_utime, raw_futime, FS_W},
    [ANOTA_FS_SETXATTR] = {"os.setxattr", raw_setxattr, raw_fsetxattr, FS_W},
    [ANOTA_FS_REMOVEXATTR] = {"os.removexattr", raw_removexattr, raw_fremovexattr, FS_W},
    [ANOTA_FS_LISTDIR] = {"os.listdir", raw_listdir, raw_flistdir, FS_R},
    [ANOTA_FS_SCANDIR] = {"os.scandir", raw_listdir, raw_flistdir, FS_R},
    [ANOTA_FS_RENAME] = {"os.rename", raw_rename, raw_rename, FS_W},
    [ANOTA_FS_LINK] = {"os.link", raw_link, raw_link, FS_W},
    [ANOTA_FS_SYMLINK] = {"os.symlink", raw_symlink, raw_symlink, FS_W},
};

static void
fs_operand(_PyAnotaOperand *op, const char *path, int is_fd, int fd, int dir_fd,
           unsigned roles, int has_mode, long mode)
{
    *op = (_PyAnotaOperand){
        .type = is_fd ? ANOTA_OPERAND_FD : ANOTA_OPERAND_PATH,
        .roles = roles, .cpath = is_fd ? NULL : (path ? path : "."),
        .dir_fd = dir_fd < 0 ? ANOTA_DIR_FD_CWD : dir_fd, .fd = fd,
        .mode = has_mode ? (long)((unsigned long)mode & 07777) : -1,
    };
}

int
_PyAnotaSyscall_ObserveFs(_PyAnotaFsOp op, const char *path, int is_fd, int fd,
                          int dir_fd, int has_mode, long mode)
{
    if (!_PyAnotaSyscall_Active() || op < 0 || op >= ANOTA_FS_COUNT) return 0;
    _PyAnotaObservation obs = {.api = fs_ops[op].api,
                               .raw = is_fd ? fs_ops[op].fd_raw : fs_ops[op].raw,
                               .noperands = 1};
    fs_operand(&obs.operand[0], path, is_fd, fd, dir_fd, fs_ops[op].roles, has_mode, mode);
    return _PyAnotaSyscall_Observe(&obs);
}

int
_PyAnotaSyscall_ObserveFs2(_PyAnotaFsOp op, const char *src, int src_dir_fd,
                           const char *dst, int dst_dir_fd)
{
    if (!_PyAnotaSyscall_Active() || op < 0 || op >= ANOTA_FS_COUNT) return 0;
    _PyAnotaObservation obs = {.api = fs_ops[op].api, .raw = fs_ops[op].raw};
    if (op == ANOTA_FS_SYMLINK) {
        obs.noperands = 1;
        fs_operand(&obs.operand[0], dst, 0, -1, dst_dir_fd, FS_W, 0, 0);
    }
    else {
        obs.noperands = 2;
        fs_operand(&obs.operand[0], src, 0, -1, src_dir_fd,
                   op == ANOTA_FS_RENAME ? FS_W : ANOTA_ROLE_FILE, 0, 0);
        fs_operand(&obs.operand[1], dst, 0, -1, dst_dir_fd, FS_W, 0, 0);
    }
    return _PyAnotaSyscall_Observe(&obs);
}


static int
fopen_flags(const char *mode)
{
    int plus = strchr(mode, '+') != NULL, flags;
    if (strchr(mode, 'w')) flags = O_CREAT | O_TRUNC;
    else if (strchr(mode, 'a')) flags = O_CREAT | O_APPEND;
    else if (strchr(mode, 'x')) flags = O_CREAT | O_EXCL;
    else flags = 0;
    if (plus) flags |= O_RDWR;
    else if (flags & O_CREAT) flags |= O_WRONLY;
    else flags |= O_RDONLY;
    return flags;
}

int
_PyAnotaSyscall_ObserveFopen(const char *api, const char *path, const char *mode)
{
    if (!_PyAnotaSyscall_Active() || path == NULL) return 0;
    return _PyAnotaSyscall_ObserveOpen(api, path, NULL, ANOTA_DIR_FD_CWD,
                                       fopen_flags(mode ? mode : "r"), 0666);
}

enum { PATH_UNCERTAIN = 0, PATH_MISSING = 1, PATH_STABLE = 2 };

static int
walk_exec_path(const char *path)
{
    struct stat st;
    if (path[0] != '/') return PATH_UNCERTAIN;
    char resolved[MAXPATHLEN + 1], rest[2 * MAXPATHLEN + 2], comp[MAXPATHLEN + 1];
    size_t rl = 0, links = 0;
    if (strlen(path) > MAXPATHLEN) return PATH_UNCERTAIN;
    strcpy(rest, path + 1);
    resolved[0] = '\0';
    while (rest[0] != '\0') {
        char *slash = strchr(rest, '/');
        size_t cl = slash ? (size_t)(slash - rest) : strlen(rest);
        memcpy(comp, rest, cl);
        comp[cl] = '\0';
        memmove(rest, slash ? slash + 1 : rest + cl, strlen(slash ? slash + 1 : rest + cl) + 1);
        if (cl == 0 || strcmp(comp, ".") == 0) continue;
        if (strcmp(comp, "..") == 0) {
            while (rl > 0 && resolved[rl - 1] != '/') rl--;
            if (rl > 0) rl--;
            resolved[rl] = '\0';
            continue;
        }
        if (rl + 1 + cl > MAXPATHLEN) return PATH_UNCERTAIN;
        size_t prev = rl;
        resolved[rl++] = '/';
        memcpy(resolved + rl, comp, cl + 1);
        rl += cl;
        if (strncmp(resolved, "/proc", 5) == 0 && (resolved[5] == '\0' || resolved[5] == '/')) {
            return PATH_UNCERTAIN;
        }
        if (strncmp(resolved, "/dev", 4) == 0 && (resolved[4] == '\0' || resolved[4] == '/')) {
            return PATH_UNCERTAIN;
        }
        if (lstat(resolved, &st) < 0) {
            return (errno == ENOENT || errno == ENOTDIR) ? PATH_MISSING : PATH_UNCERTAIN;
        }
        if (S_ISLNK(st.st_mode)) {
            char target[MAXPATHLEN + 1];
            ssize_t tl = readlink(resolved, target, MAXPATHLEN);
            if (tl <= 0 || ++links > 40) return PATH_UNCERTAIN;
            target[tl] = '\0';
            if (strstr(target, "/proc") || strstr(target, "/dev") ||
                strncmp(target, "proc", 4) == 0 || strncmp(target, "dev", 3) == 0) {
                return PATH_UNCERTAIN;
            }
            if (strlen(target) + 1 + strlen(rest) > 2 * MAXPATHLEN) return PATH_UNCERTAIN;
            char next[2 * MAXPATHLEN + 2];
            PyOS_snprintf(next, sizeof(next), "%s%s%s", target[0] == '/' ? target + 1 : target,
                          rest[0] ? "/" : "", rest);
            strcpy(rest, next);
            rl = target[0] == '/' ? 0 : prev;
            resolved[rl] = '\0';
            continue;
        }
        if (!S_ISDIR(st.st_mode)) {
            return rest[0] != '\0' ? PATH_MISSING : PATH_STABLE;
        }
    }
    return PATH_STABLE;
}

static int
exec_candidate_missing(const char *path)
{
    struct stat st;
    if (lstat(path, &st) == 0 || (errno != ENOENT && errno != ENOTDIR)) return 0;
    return walk_exec_path(path) == PATH_MISSING;
}

typedef struct {
    int n;
    char *path[64];
} SeenFiles;

static int
seen_file(SeenFiles *seen, const char *path)
{
    if (seen == NULL) return 0;
    for (int i = 0; i < seen->n; i++) {
        if (strcmp(seen->path[i], path) == 0) return 1;
    }
    if (seen->n < 64) {
        size_t n = strlen(path) + 1;
        char *copy = PyMem_Malloc(n);
        if (copy != NULL) {
            memcpy(copy, path, n);
            seen->path[seen->n++] = copy;
        }
    }
    return 0;
}

static void
seen_clear(SeenFiles *seen)
{
    for (int i = 0; i < seen->n; i++) PyMem_Free(seen->path[i]);
    seen->n = 0;
}

static int
observe_exec_candidate(const char *api, const char *cand, const char *cwd, int cwd_unknown,
                       SeenFiles *seen)
{
    char *joined = NULL;
    const char *path = cand;
    if (cand[0] != '/' && cwd_unknown) {
        _PyAnotaObservation obs = {.api = api, .raw = exec_raw, .noperands = 1};
        obs.operand[0] = (_PyAnotaOperand){
            .type = ANOTA_OPERAND_PATH, .roles = ANOTA_ROLE_FILE, .cpath = NULL,
            .value = NULL, .dir_fd = ANOTA_DIR_FD_CWD, .fd = -1, .mode = -1,
        };
        return _PyAnotaSyscall_Observe(&obs);
    }
    if (cand[0] != '/') {
        char here[MAXPATHLEN + 1];
        int have_here = getcwd(here, sizeof(here)) != NULL;
        const char *base = cwd;
        size_t n = strlen(cand) + 3 + (cwd ? strlen(cwd) : 0) + (have_here ? strlen(here) : 0);
        joined = PyMem_Malloc(n);
        if (joined == NULL) { PyErr_NoMemory(); return -1; }
        if (cwd != NULL && cwd[0] == '/') {
            PyOS_snprintf(joined, n, "%s/%s", base, cand);
        }
        else if (have_here && cwd != NULL) {
            PyOS_snprintf(joined, n, "%s/%s/%s", here, cwd, cand);
        }
        else if (have_here) {
            PyOS_snprintf(joined, n, "%s/%s", here, cand);
        }
        else {
            PyOS_snprintf(joined, n, "%s", cand);
        }
        path = joined;
    }
    if (seen_file(seen, path)) {
        PyMem_Free(joined);
        return 0;
    }
    int missing = !cwd_unknown && exec_candidate_missing(path);
    _PyAnotaObservation obs = {.api = api, .raw = exec_raw, .noperands = 1};
    obs.operand[0] = (_PyAnotaOperand){
        .type = ANOTA_OPERAND_PATH, .roles = ANOTA_ROLE_FILE, .cpath = path,
        .dir_fd = ANOTA_DIR_FD_CWD, .fd = -1, .mode = -1, .block_only = missing,
    };
    int rc = _PyAnotaSyscall_Observe(&obs);
    PyMem_Free(joined);
    return rc < 0 ? -1 : (missing ? 1 : 0);
}

int
_PyAnotaSyscall_ObserveSpawn(const char *api, char *const exec_array[], const char *cwd,
                             int cwd_unknown)
{
    if (!_PyAnotaSyscall_Active() || exec_array == NULL || exec_array[0] == NULL) return 0;
    SeenFiles seen = {0};
    for (int i = 0; exec_array[i] != NULL; i++) {
        if (observe_exec_candidate(api, exec_array[i], cwd, cwd_unknown, &seen) < 0) {
            seen_clear(&seen);
            return -1;
        }
    }
    seen_clear(&seen);
    return 0;
}

int
_PyAnotaSyscall_ObserveSpawnPath(const char *api, const char *path, int search)
{
    if (!_PyAnotaSyscall_Active() || path == NULL) return 0;
    if (!search || strchr(path, '/') != NULL) {
        char *const one[2] = {(char *)path, NULL};
        return _PyAnotaSyscall_ObserveSpawn(api, one, NULL, 0);
    }
    SeenFiles seen = {0};
    const char *env = getenv("PATH");
    if (env == NULL) env = "/bin:/usr/bin";
    size_t nl = strlen(path);
    const char *p = env;
    int rc = 0;
    for (;;) {
        const char *e = strchr(p, ':');
        size_t dl = e ? (size_t)(e - p) : strlen(p);
        char *cand = PyMem_Malloc(dl + nl + 3);
        if (cand == NULL) {
            seen_clear(&seen);
            PyErr_NoMemory();
            return -1;
        }
        if (dl == 0) {
            cand[0] = '.';
            dl = 1;
        }
        else {
            memcpy(cand, p, dl);
        }
        cand[dl] = '/';
        memcpy(cand + dl + 1, path, nl + 1);
        rc = observe_exec_candidate(api, cand, NULL, 0, &seen);
        PyMem_Free(cand);
        if (rc < 0) {
            seen_clear(&seen);
            return -1;
        }
        if (!e) break;
        p = e + 1;
    }
    seen_clear(&seen);
    return 0;
}

PyObject *
_PyAnotaSyscall_URLActive(PyObject *self_obj, PyObject *unused)
{
    AnotaSyscallObject *self = get_singleton_struct();
    if (!self || monitor_syncing) Py_RETURN_FALSE;
    Py_ssize_t pos = 0;
    PyObject *key, *pair;
    while (PyDict_Next(self->path_policies, &pos, &key, &pair)) {
        for (int i = 0; i < 2; i++) {
            PyObject *rules = PyTuple_GET_ITEM(pair, i);
            for (Py_ssize_t j = 0; j < PyList_GET_SIZE(rules); j++) {
                int kind = rule_kind(PyList_GET_ITEM(rules, j));
                if (kind == POLICY_ENTRY_SCHEME || kind == POLICY_ENTRY_HOST ||
                    kind == POLICY_ENTRY_URL) {
                    Py_RETURN_TRUE;
                }
            }
        }
    }
    Py_RETURN_FALSE;
}

static const char *const url_scopes[] = {"NETWORK", "URL", NULL};

static int
url_part_matches(PyObject *rules, PyObject *t)
{
    if (PyTuple_GET_SIZE(rules) == 0) return 1;
    if (t == NULL) return 0;
    for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(rules); i++) {
        int m = rule_matches(RULE(PyTuple_GET_ITEM(rules, i)), PyBytes_AS_STRING(t),
                             PyBytes_GET_SIZE(t));
        if (m != 0) return m;
    }
    return 0;
}

static int
url_rule_matches(AnotaRuleObject *r, PyObject *scheme, PyObject *host, PyObject *path)
{
    switch (r->kind) {
    case POLICY_ENTRY_SCHEME:
        return rule_matches(r, PyBytes_AS_STRING(scheme), PyBytes_GET_SIZE(scheme));
    case POLICY_ENTRY_HOST:
        return rule_matches(r, PyBytes_AS_STRING(host), PyBytes_GET_SIZE(host));
    case POLICY_ENTRY_URL: {
        PyObject *t[3] = {scheme, host, path};
        for (int i = 0; i < 3; i++) {
            int m = url_part_matches(PyTuple_GET_ITEM(r->parts, i), t[i]);
            if (m <= 0) return m;
        }
        return 1;
    }
    }
    return 0;
}

static int
url_report(const char *scope, int kind, PyObject *scheme_s, PyObject *host_s,
           PyObject *path_s, const char *reason)
{
    PyObject *target;
    const char *label;
    if (kind == POLICY_ENTRY_SCHEME) {
        label = "SCHEME";
        target = scheme_s;
        Py_INCREF(target);
    }
    else if (kind == POLICY_ENTRY_HOST) {
        label = "HOST";
        target = host_s;
        Py_INCREF(target);
    }
    else {
        label = "URL";
        target = path_s ? PyUnicode_FromFormat("%U://%U%U", scheme_s, host_s, path_s)
                        : PyUnicode_FromFormat("%U://%U", scheme_s, host_s);
        if (target == NULL) return -1;
    }
    int rc = report_violation_kind(ANOTA_KIND_URL, "URL", scope, label, target, reason, NULL);
    Py_DECREF(target);
    return rc;
}

PyObject *
_PyAnotaSyscall_CheckURL(PyObject *self_obj, PyObject *args)
{
    PyObject *scheme_s, *host_s, *path_s = NULL;
    if (!PyArg_ParseTuple(args, "UU|U:_ANOTA_CHECK_URL", &scheme_s, &host_s, &path_s)) {
        return NULL;
    }
    AnotaSyscallObject *self = get_singleton_struct();
    if (!self || monitor_syncing) Py_RETURN_NONE;
    PyObject *scheme = PyUnicode_AsUTF8String(scheme_s);
    PyObject *host = scheme ? PyUnicode_AsUTF8String(host_s) : NULL;
    PyObject *path = (host && path_s) ? PyUnicode_AsUTF8String(path_s) : NULL;
    PyObject *result = NULL;
    if (host == NULL || (path_s && path == NULL)) goto done;
    Py_INCREF(self);
    for (int sc = 0; url_scopes[sc]; sc++) {
        PyObject *pair = PyDict_GetItemString(self->path_policies, url_scopes[sc]);
        if (pair == NULL) continue;
        PyObject *allow = PyTuple_GET_ITEM(pair, POLICY_ALLOW_INDEX);
        PyObject *block = PyTuple_GET_ITEM(pair, POLICY_BLOCK_INDEX);
        int reported = 0;
        for (Py_ssize_t i = 0; i < PyList_GET_SIZE(block) && !reported; i++) {
            AnotaRuleObject *r = RULE(PyList_GET_ITEM(block, i));
            if (r->kind != POLICY_ENTRY_SCHEME && r->kind != POLICY_ENTRY_HOST &&
                r->kind != POLICY_ENTRY_URL) continue;
            int m = url_rule_matches(r, scheme, host, path);
            if (m < 0) goto error;
            if (m) {
                if (url_report(url_scopes[sc], r->kind, scheme_s, host_s, path_s,
                               "target blocked") < 0) goto error;
                reported = 1;
            }
        }
        if (reported) continue;
        int have[2] = {0, 0}, ok[2] = {0, 0}, compound = 0;
        for (Py_ssize_t i = 0; i < PyList_GET_SIZE(allow); i++) {
            AnotaRuleObject *r = RULE(PyList_GET_ITEM(allow, i));
            int fam = r->kind == POLICY_ENTRY_SCHEME ? 0
                    : (r->kind == POLICY_ENTRY_HOST || r->kind == POLICY_ENTRY_URL) ? 1 : -1;
            if (fam < 0) continue;
            have[fam] = 1;
            if (r->kind == POLICY_ENTRY_URL) compound = 1;
            if (ok[fam]) continue;
            int m = url_rule_matches(r, scheme, host, path);
            if (m < 0) goto error;
            ok[fam] = m;
        }
        if (have[0] && !ok[0] &&
            url_report(url_scopes[sc], POLICY_ENTRY_SCHEME, scheme_s, host_s, path_s,
                       "target not in allow list") < 0) goto error;
        if (have[1] && !ok[1] &&
            url_report(url_scopes[sc], compound ? POLICY_ENTRY_URL : POLICY_ENTRY_HOST,
                       scheme_s, host_s, path_s, "target not in allow list") < 0) goto error;
    }
    Py_INCREF(Py_None);
    result = Py_None;
 error:
    Py_DECREF(self);
 done:
    Py_XDECREF(scheme);
    Py_XDECREF(host);
    Py_XDECREF(path);
    return result;
}

static PyObject *
anota_syscall_check_target(AnotaSyscallObject *self, PyObject *args)
{
    PyObject *scopes, *target;
    const char *field;
    long mode = -1;
    if (!PyArg_ParseTuple(args, "O!sU|l:_check", &PyList_Type, &scopes, &field, &target,
                          &mode)) {
        return NULL;
    }
    Py_ssize_t n = PyList_GET_SIZE(scopes);
    if (n > 16) {
        PyErr_SetString(PyExc_ValueError, "too many scopes");
        return NULL;
    }
    const char *names[17];
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *item = PyList_GET_ITEM(scopes, i);
        names[i] = PyUnicode_Check(item) ? PyUnicode_AsUTF8(item) : NULL;
        if (names[i] == NULL) {
            if (!PyErr_Occurred()) PyErr_SetString(PyExc_TypeError, "scopes must be str");
            return NULL;
        }
    }
    names[n] = NULL;
    _PyAnotaOperand op = {.dir_fd = ANOTA_DIR_FD_CWD, .mode = mode < 0 ? -1 : (mode & 07777)};
    PyObject *bytes = NULL;
    if (strcmp(field, "PATH") == 0) {
        op.type = ANOTA_OPERAND_PATH;
        op.value = target;
    }
    else if (strcmp(field, "IP") == 0) {
        op.type = ANOTA_OPERAND_ADDRESS;
        bytes = PyUnicode_AsUTF8String(target);
        if (bytes == NULL) return NULL;
        op.ip = PyBytes_AS_STRING(bytes);
    }
    else if (strcmp(field, "PROTOCOL") == 0) {
        op.type = ANOTA_OPERAND_PROTOCOL;
        PyObject *num = PyLong_FromUnicodeObject(target, 10);
        if (num == NULL) return NULL;
        op.number = PyLong_AsLong(num);
        Py_DECREF(num);
        if (op.number == -1 && PyErr_Occurred()) return NULL;
    }
    else if (strcmp(field, "HOST") == 0) {
        op.type = ANOTA_OPERAND_HOST;
        op.value = target;
    }
    else {
        PyErr_Format(PyExc_ValueError, "unsupported field %s", field);
        return NULL;
    }
    _PyAnotaObservation obs = {.api = "CHECK", .scopes = names, .noperands = 1};
    obs.operand[0] = op;
    Resolved res;
    Violation v = {NULL, NULL, NULL, NULL, NULL};
    int rc = resolve_operand(&obs.operand[0], &res);
    if (rc == 0) rc = check_operand(self, &obs, &obs.operand[0], &res, &v);
    resolved_clear(&res);
    Py_XDECREF(bytes);
    if (rc < 0) return NULL;
    return PyUnicode_FromString(rc ? "block" : "allow");
}

int
_PyAnotaSyscall_IsController(PyObject *obj)
{
    return Py_TYPE(obj) == &AnotaSyscall_Type || Py_TYPE(obj) == &AnotaSyscallOperation_Type ||
           Py_TYPE(obj) == &AnotaSyscallRule_Type;
}
