#include "Python.h"
#include "anota_report.h"
#include "anota_syscall.h"

#include <errno.h>
#include <stddef.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#ifdef HAVE_UNISTD_H
#  include <unistd.h>
#endif
#ifdef HAVE_POLL_H
#  include <poll.h>
#endif
#ifndef O_CLOEXEC
#  define O_CLOEXEC 0
#endif

#define ANOTA_LINE_MAX 1024
#define ANOTA_JSON_MAX 8192
#define ANOTA_FIELD_MAX 1024
#define ANOTA_SHORT_FIELD_MAX 256
#define ANOTA_PREVIEW_CHARS 32
#define ANOTA_SELECTOR_CHARS 256
#define ANOTA_NAME_CHARS 128

PyObject *_PyExc_AnotaViolation = NULL;

static PyTypeObject AnotaViolation_Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "AnotaViolation",
    .tp_basicsize = sizeof(PyBaseExceptionObject),
    .tp_flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_BASETYPE,
    .tp_doc = "Raised for an ANOTA policy violation when the violation response "
              "is 'raise' (ANOTA_ON_VIOLATION / ANOTA_CONFIG).",
    .tp_dictoffset = offsetof(PyBaseExceptionObject, dict),
};

static const char *const kind_names[ANOTA_KIND_COUNT] = {
    "TAINT", "WATCH", "EXECUTION", "SYSCALL", "URL"
};
static const char *const kind_prefixes[ANOTA_KIND_COUNT] = {
    "ANOTA_TAINT", "ANOTA_WATCH", "ANOTA_EXECUTION", "ANOTA_SYSCALL", "ANOTA_SYSCALL"
};
static const char *const response_names[] = {"log", "raise", "abort"};

static int initialized = 0;
static _PyAnotaResponse responses[ANOTA_KIND_COUNT];
static int trace_enabled = 0;
static int preview_enabled = 0;
static int compat_enabled = 0;
static char *report_file_override = NULL;
static int reporting = 0;
static int report_file_warned = 0;


static void
write_all(int fd, const char *data, size_t len)
{
    int waited_ms = 0;
    int saved_errno = errno;
    while (len > 0) {
        ssize_t n = write(fd, data, len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
#ifdef HAVE_POLL_H
            if ((errno == EAGAIN || errno == EWOULDBLOCK) && waited_ms < 10000) {
                struct pollfd pfd = {fd, POLLOUT, 0};
                if (poll(&pfd, 1, 100) >= 0 || errno == EINTR) {
                    waited_ms += 100;
                    continue;
                }
            }
#endif
            break;
        }
        if (n == 0) {
            break;
        }
        data += n;
        len -= (size_t)n;
    }
    errno = saved_errno;
}

static void
write_line_fd2(const char *text)
{
    char line[ANOTA_LINE_MAX];
    size_t n = strlen(text);
    if (n > ANOTA_LINE_MAX - 5) {
        memcpy(line, text, ANOTA_LINE_MAX - 5);
        memcpy(line + ANOTA_LINE_MAX - 5, "...\n", 4);
        n = ANOTA_LINE_MAX - 1;
    }
    else {
        memcpy(line, text, n);
        line[n++] = '\n';
    }
    write_all(2, line, n);
}


typedef struct {
    char *buf;
    size_t size;
    size_t len;
    int truncated;
} sbuf;

static void
sb_init(sbuf *b, char *buf, size_t size)
{
    b->buf = buf;
    b->size = size;
    b->len = 0;
    b->truncated = 0;
    if (size) {
        buf[0] = '\0';
    }
}

static void
sb_putn(sbuf *b, const char *s, size_t n)
{
    if (b->size == 0) {
        return;
    }
    if (b->len + n >= b->size) {
        n = b->size - 1 - b->len;
        b->truncated = 1;
    }
    memcpy(b->buf + b->len, s, n);
    b->len += n;
    b->buf[b->len] = '\0';
}

static void
sb_puts(sbuf *b, const char *s)
{
    sb_putn(b, s, strlen(s));
}

static void
sb_printf(sbuf *b, const char *fmt, ...)
{
    char tmp[256];
    va_list va;
    va_start(va, fmt);
    int n = PyOS_vsnprintf(tmp, sizeof(tmp), fmt, va);
    va_end(va);
    if (n < 0) {
        return;
    }
    sb_puts(b, tmp);
}

static void
sb_put_codepoint(sbuf *b, Py_UCS4 ch, char quote)
{
    char tmp[12];
    if (ch == '\\' || (quote && ch == (Py_UCS4)quote)) {
        tmp[0] = '\\';
        tmp[1] = (char)ch;
        sb_putn(b, tmp, 2);
    }
    else if (ch >= 0x20 && ch < 0x7f) {
        tmp[0] = (char)ch;
        sb_putn(b, tmp, 1);
    }
    else if (ch == '\n') {
        sb_putn(b, "\\n", 2);
    }
    else if (ch == '\t') {
        sb_putn(b, "\\t", 2);
    }
    else if (ch == '\r') {
        sb_putn(b, "\\r", 2);
    }
    else if (ch < 0x100) {
        PyOS_snprintf(tmp, sizeof(tmp), "\\x%02x", (unsigned int)ch);
        sb_puts(b, tmp);
    }
    else if (ch < 0x10000) {
        PyOS_snprintf(tmp, sizeof(tmp), "\\u%04x", (unsigned int)ch);
        sb_puts(b, tmp);
    }
    else {
        PyOS_snprintf(tmp, sizeof(tmp), "\\U%08x", (unsigned int)ch);
        sb_puts(b, tmp);
    }
}

static void
sb_put_unicode(sbuf *b, PyObject *s, Py_ssize_t max_chars, char quote)
{
    Py_ssize_t n = PyUnicode_GET_LENGTH(s);
    int kind = PyUnicode_KIND(s);
    const void *data = PyUnicode_DATA(s);
    Py_ssize_t limit = n < max_chars ? n : max_chars;
    for (Py_ssize_t i = 0; i < limit && !b->truncated; i++) {
        sb_put_codepoint(b, PyUnicode_READ(kind, data, i), quote);
    }
    if (limit < n) {
        sb_puts(b, "...");
    }
}

static void
sb_put_bytes(sbuf *b, const char *data, Py_ssize_t n, Py_ssize_t max_bytes)
{
    Py_ssize_t limit = n < max_bytes ? n : max_bytes;
    for (Py_ssize_t i = 0; i < limit && !b->truncated; i++) {
        sb_put_codepoint(b, (unsigned char)data[i], '\'');
    }
    if (limit < n) {
        sb_puts(b, "...");
    }
}

static void
sb_put_name(sbuf *b, const char *name)
{
    size_t i;
    for (i = 0; name[i] && i < ANOTA_NAME_CHARS && !b->truncated; i++) {
        sb_put_codepoint(b, (unsigned char)name[i], 0);
    }
    if (name[i] && !b->truncated) {
        sb_puts(b, "...");
    }
}

static void
sb_put_object(sbuf *b, PyObject *obj)
{
    if (obj == NULL) {
        sb_puts(b, "<NULL>");
        return;
    }
    if (obj == Py_None) {
        sb_puts(b, "None");
        return;
    }
    sb_puts(b, "<");
    sb_put_name(b, Py_TYPE(obj)->tp_name);
    sb_printf(b, " object at %p", (void *)obj);
    if (preview_enabled) {
        if (PyUnicode_CheckExact(obj) && PyUnicode_IS_READY(obj)) {
            sb_printf(b, " len=%zd preview='", PyUnicode_GET_LENGTH(obj));
            sb_put_unicode(b, obj, ANOTA_PREVIEW_CHARS, '\'');
            sb_puts(b, "'");
        }
        else if (PyBytes_CheckExact(obj)) {
            sb_printf(b, " len=%zd preview=b'", PyBytes_GET_SIZE(obj));
            sb_put_bytes(b, PyBytes_AS_STRING(obj), PyBytes_GET_SIZE(obj),
                         ANOTA_PREVIEW_CHARS);
            sb_puts(b, "'");
        }
    }
    sb_puts(b, ">");
}

static int
sb_put_qualname(sbuf *b, PyObject *name)
{
    if (name != NULL && PyUnicode_Check(name) && PyUnicode_IS_READY(name)) {
        sb_put_unicode(b, name, ANOTA_NAME_CHARS, 0);
        return 1;
    }
    return 0;
}

static void
sb_put_callable(sbuf *b, PyObject *obj)
{
    if (obj == NULL) {
        sb_puts(b, "<NULL>");
        return;
    }
    if (PyFunction_Check(obj)) {
        sb_puts(b, "function ");
        if (!sb_put_qualname(b, ((PyFunctionObject *)obj)->func_qualname)) {
            sb_put_object(b, obj);
        }
        return;
    }
    if (PyMethod_Check(obj)) {
        PyObject *func = PyMethod_GET_FUNCTION(obj);
        PyObject *self = PyMethod_GET_SELF(obj);
        sb_puts(b, "method ");
        if (PyFunction_Check(func) &&
            sb_put_qualname(b, ((PyFunctionObject *)func)->func_qualname)) {
        }
        else {
            sb_put_object(b, func);
        }
        sb_puts(b, " of ");
        sb_put_object(b, self);
        return;
    }
    if (PyCFunction_Check(obj)) {
        PyCFunctionObject *cf = (PyCFunctionObject *)obj;
        PyObject *self = cf->m_self;
        const char *name = cf->m_ml && cf->m_ml->ml_name ? cf->m_ml->ml_name : "?";
        if (self == NULL || PyModule_Check(self)) {
            sb_puts(b, "built-in function ");
            sb_put_name(b, name);
        }
        else {
            sb_puts(b, "built-in method ");
            sb_put_name(b, name);
            sb_puts(b, " of ");
            sb_put_object(b, self);
        }
        return;
    }
    if (Py_IS_TYPE(obj, &PyMethodDescr_Type) ||
        Py_IS_TYPE(obj, &PyClassMethodDescr_Type)) {
        PyMethodDescrObject *d = (PyMethodDescrObject *)obj;
        sb_puts(b, "method ");
        sb_put_name(b, d->d_method && d->d_method->ml_name ? d->d_method->ml_name : "?");
        sb_puts(b, " of ");
        sb_put_name(b, d->d_common.d_type ? d->d_common.d_type->tp_name : "?");
        sb_puts(b, " objects");
        return;
    }
    if (PyType_Check(obj)) {
        sb_puts(b, "type ");
        sb_put_name(b, ((PyTypeObject *)obj)->tp_name);
        return;
    }
    sb_put_object(b, obj);
}

static void
sb_put_selector(sbuf *b, PyObject *obj, int quoted)
{
    if (obj != NULL && PyUnicode_Check(obj) && PyUnicode_IS_READY(obj)) {
        if (quoted) {
            sb_puts(b, "'");
            sb_put_unicode(b, obj, ANOTA_SELECTOR_CHARS, '\'');
            sb_puts(b, "'");
        }
        else {
            sb_put_unicode(b, obj, (Py_ssize_t)b->size, 0);
        }
        return;
    }
    if (obj != NULL && PyLong_CheckExact(obj)) {
        int overflow = 0;
        long long v = PyLong_AsLongLongAndOverflow(obj, &overflow);
        if (!overflow && !(v == -1 && PyErr_Occurred())) {
            sb_printf(b, "%lld", v);
            return;
        }
        if (PyErr_Occurred()) {
            PyErr_Clear();
        }
    }
    sb_put_object(b, obj);
}

static void
sb_finish(sbuf *b)
{
    if (b->truncated && b->size >= 4) {
        memcpy(b->buf + b->size - 4, "...", 4);
    }
}

static void
save_state(PyObject **t, PyObject **v, PyObject **tb, int *saved_errno)
{
    *saved_errno = errno;
    PyErr_Fetch(t, v, tb);
}

static void
restore_state(PyObject *t, PyObject *v, PyObject *tb, int saved_errno)
{
    if (PyErr_Occurred()) {
        PyErr_Clear();
    }
    PyErr_Restore(t, v, tb);
    errno = saved_errno;
}

void
_PyAnotaReport_DescribeObject(PyObject *obj, char *buf, size_t size)
{
    sbuf b;
    PyObject *t, *v, *tb;
    int e;
    save_state(&t, &v, &tb, &e);
    sb_init(&b, buf, size);
    sb_put_object(&b, obj);
    sb_finish(&b);
    restore_state(t, v, tb, e);
}

void
_PyAnotaReport_DescribeCallable(PyObject *obj, char *buf, size_t size)
{
    sbuf b;
    PyObject *t, *v, *tb;
    int e;
    save_state(&t, &v, &tb, &e);
    sb_init(&b, buf, size);
    sb_put_callable(&b, obj);
    sb_finish(&b);
    restore_state(t, v, tb, e);
}

void
_PyAnotaReport_DescribeSelector(PyObject *obj, char *buf, size_t size)
{
    sbuf b;
    PyObject *t, *v, *tb;
    int e;
    save_state(&t, &v, &tb, &e);
    sb_init(&b, buf, size);
    sb_put_selector(&b, obj, 1);
    sb_finish(&b);
    restore_state(t, v, tb, e);
}

void
_PyAnotaReport_DescribeText(PyObject *obj, char *buf, size_t size)
{
    sbuf b;
    PyObject *t, *v, *tb;
    int e;
    save_state(&t, &v, &tb, &e);
    sb_init(&b, buf, size);
    sb_put_selector(&b, obj, 0);
    sb_finish(&b);
    restore_state(t, v, tb, e);
}


static int
parse_response(const char *value, _PyAnotaResponse *out)
{
    for (int i = 0; i < 3; i++) {
        if (strcmp(value, response_names[i]) == 0) {
            *out = (_PyAnotaResponse)i;
            return 0;
        }
    }
    return -1;
}

static int
parse_kind(const char *value)
{
    for (int i = 0; i < ANOTA_KIND_COUNT; i++) {
        if (strcmp(value, kind_names[i]) == 0) {
            return i;
        }
    }
    return -1;
}

static void
config_error(const char *name, const char *value, const char *expected)
{
    char line[ANOTA_LINE_MAX];
    sbuf b;
    sb_init(&b, line, sizeof(line));
    sb_puts(&b, "ANOTA: invalid ");
    sb_puts(&b, name);
    sb_puts(&b, "=");
    for (const char *p = value; *p && !b.truncated && p - value < ANOTA_SELECTOR_CHARS; p++) {
        sb_put_codepoint(&b, (unsigned char)*p, 0);
    }
    sb_puts(&b, " (expected ");
    sb_puts(&b, expected);
    sb_puts(&b, ")");
    write_line_fd2(line);
    PyErr_Format(PyExc_ValueError, "%s", line);
}

static int
env_flag(const char *name, int *out)
{
    const char *value = getenv(name);
    if (value == NULL || value[0] == '\0' || strcmp(value, "0") == 0) {
        *out = 0;
        return 0;
    }
    if (strcmp(value, "1") == 0) {
        *out = 1;
        return 0;
    }
    config_error(name, value, "0 or 1");
    return -1;
}

static int
load_environment(void)
{
    _PyAnotaResponse global = ANOTA_RESPONSE_LOG;
    _PyAnotaResponse per_kind[ANOTA_KIND_COUNT];
    int trace, preview, compat;
    const char *value = getenv("ANOTA_ON_VIOLATION");
    if (value != NULL && value[0] != '\0' && parse_response(value, &global) < 0) {
        config_error("ANOTA_ON_VIOLATION", value, "log, raise or abort");
        return -1;
    }
    for (int i = 0; i < ANOTA_KIND_COUNT; i++) {
        char name[64];
        PyOS_snprintf(name, sizeof(name), "ANOTA_ON_VIOLATION_%s", kind_names[i]);
        per_kind[i] = global;
        value = getenv(name);
        if (value != NULL && value[0] != '\0' && parse_response(value, &per_kind[i]) < 0) {
            config_error(name, value, "log, raise or abort");
            return -1;
        }
    }
    if (env_flag("ANOTA_TAINT_TRACE", &trace) < 0 ||
        env_flag("ANOTA_REPORT_PREVIEW", &preview) < 0 ||
        env_flag("ANOTA_COMPAT", &compat) < 0) {
        return -1;
    }
    memcpy(responses, per_kind, sizeof(responses));
    trace_enabled = trace;
    preview_enabled = preview;
    compat_enabled = compat;
    return 0;
}

static void
ensure_initialized(void)
{
    if (!initialized) {
        if (load_environment() < 0) {
            PyErr_Clear();
        }
        initialized = 1;
    }
}

_PyAnotaResponse
_PyAnotaReport_Response(_PyAnotaKind kind)
{
    ensure_initialized();
    if ((int)kind < 0 || kind >= ANOTA_KIND_COUNT) {
        return ANOTA_RESPONSE_LOG;
    }
    return responses[kind];
}

int
_PyAnotaReport_TraceEnabled(void)
{
    return trace_enabled;
}

int
_PyAnotaReport_Compat(void)
{
    ensure_initialized();
    return compat_enabled;
}

int
_PyAnotaReport_Init(PyObject *builtins_dict)
{
    if (!initialized) {
        if (load_environment() < 0) {
            return -1;
        }
        initialized = 1;
    }
    if (_PyExc_AnotaViolation == NULL) {
        AnotaViolation_Type.tp_base = (PyTypeObject *)PyExc_RuntimeError;
        if (PyType_Ready(&AnotaViolation_Type) < 0) {
            return -1;
        }
        _PyExc_AnotaViolation = (PyObject *)&AnotaViolation_Type;
    }
    if (builtins_dict != NULL &&
        PyDict_SetItemString(builtins_dict, "AnotaViolation", _PyExc_AnotaViolation) < 0) {
        return -1;
    }
    return 0;
}


static void
json_string(sbuf *b, const char *key, const char *value, size_t max_chars)
{
    sb_puts(b, ",\"");
    sb_puts(b, key);
    sb_puts(b, "\":");
    if (value == NULL) {
        sb_puts(b, "null");
        return;
    }
    sb_puts(b, "\"");
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)value;
         *p && n < max_chars && !b->truncated; p++, n++) {
        char tmp[8];
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            tmp[0] = '\\';
            tmp[1] = (char)c;
            sb_putn(b, tmp, 2);
        }
        else if (c < 0x20 || c >= 0x7f) {
            PyOS_snprintf(tmp, sizeof(tmp), "\\u%04x", (unsigned int)c);
            sb_puts(b, tmp);
        }
        else {
            sb_putn(b, (const char *)p, 1);
        }
    }
    sb_puts(b, "\"");
}

static const char *
report_file_path(void)
{
    if (report_file_override != NULL) {
        return report_file_override;
    }
    return getenv("ANOTA_REPORT_FILE");
}

static void
write_report_file(const char *record, size_t len)
{
    const char *path = report_file_path();
    if (path == NULL || path[0] == '\0') {
        return;
    }
    int fd;
    do {
        fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (!report_file_warned) {
            report_file_warned = 1;
            write_line_fd2("ANOTA: cannot open ANOTA_REPORT_FILE; JSON records are not written");
        }
        return;
    }
    write_all(fd, record, len);
    while (close(fd) < 0 && errno == EINTR) {
    }
}

static void
emit_record(const _PyAnotaReport *r, const char *record, const char *mode,
            const char *human)
{
    char json[ANOTA_JSON_MAX];
    sbuf b;
    sb_init(&b, json, sizeof(json));
    sb_printf(&b, "{\"%s\":\"", record);
    sb_puts(&b, kind_names[r->kind]);
    sb_puts(&b, "\"");
    json_string(&b, "op", r->op, ANOTA_SHORT_FIELD_MAX);
    json_string(&b, "target", r->target, ANOTA_FIELD_MAX);
    json_string(&b, "detail", r->detail, ANOTA_SHORT_FIELD_MAX);
    if (r->target_as_passed != NULL) {
        json_string(&b, "target_as_passed", r->target_as_passed, ANOTA_SHORT_FIELD_MAX);
    }
    json_string(&b, "policy", r->policy, ANOTA_SHORT_FIELD_MAX);
    json_string(&b, "mode", mode, ANOTA_SHORT_FIELD_MAX);
    sb_printf(&b, ",\"pid\":%ld", (long)getpid());
    json_string(&b, "message", human, ANOTA_FIELD_MAX);
    sb_puts(&b, "}\n");
    if (b.truncated) {
        sb_init(&b, json, sizeof(json));
        sb_printf(&b, "{\"%s\":\"%s\",\"mode\":%s%s%s,\"pid\":%ld,"
                  "\"truncated\":true}\n", record, kind_names[r->kind],
                  mode ? "\"" : "", mode ? mode : "null", mode ? "\"" : "",
                  (long)getpid());
    }
    write_line_fd2(human);
    write_report_file(b.buf, b.len);
}

static void
emit(const _PyAnotaReport *r, _PyAnotaResponse response, const char *human)
{
    emit_record(r, "anota_violation", response_names[response], human);
}

int
_PyAnotaReport_Violation(const _PyAnotaReport *r)
{
    PyObject *t, *v, *tb;
    int saved_errno;
    char human[ANOTA_LINE_MAX];
    _PyAnotaResponse response = _PyAnotaReport_Response(r->kind);

    save_state(&t, &v, &tb, &saved_errno);
    {
        sbuf b;
        sb_init(&b, human, sizeof(human) - 1);
        sb_puts(&b, kind_prefixes[r->kind]);
        sb_puts(&b, " violation: ");
        sb_puts(&b, r->message ? r->message : (r->detail ? r->detail : "policy violation"));
    }
    if (!reporting) {
        reporting = 1;
        emit(r, response, human);
        reporting = 0;
    }
    if (response == ANOTA_RESPONSE_ABORT) {
        abort();
    }
    if (response == ANOTA_RESPONSE_LOG) {
        restore_state(t, v, tb, saved_errno);
        return 0;
    }
    if (PyErr_Occurred()) {
        PyErr_Clear();
    }
    if (_PyExc_AnotaViolation == NULL && _PyAnotaReport_Init(NULL) < 0) {
        PyErr_Clear();
    }
    PyObject *exc_type = _PyExc_AnotaViolation ? _PyExc_AnotaViolation : PyExc_RuntimeError;
    int gc_was_enabled = PyGC_Disable();
    if (r->exc_value != NULL) {
        PyErr_SetObject(exc_type, r->exc_value);
    }
    else {
        PyErr_SetString(exc_type, r->exc_message ? r->exc_message : human);
    }
    if (t != NULL) {
        _PyErr_ChainExceptions(t, v, tb);
    }
    else {
        Py_XDECREF(v);
        Py_XDECREF(tb);
    }
    if (gc_was_enabled) {
        PyGC_Enable();
    }
    errno = saved_errno;
    return -1;
}

void
_PyAnotaReport_Trace(const char *text)
{
    int saved_errno = errno;
    if (!reporting) {
        reporting = 1;
        write_line_fd2(text);
        reporting = 0;
    }
    errno = saved_errno;
}

void
_PyAnotaReport_Diagnostic(const char *text)
{
    _PyAnotaReport_Trace(text);
}

void
_PyAnotaReport_Incomplete(const _PyAnotaReport *r)
{
    PyObject *t = NULL, *v = NULL, *tb = NULL;
    int saved_errno;
    int have_thread = PyGILState_GetThisThreadState() != NULL;
    char human[ANOTA_LINE_MAX];

    if (have_thread) {
        save_state(&t, &v, &tb, &saved_errno);
    }
    else {
        saved_errno = errno;
    }
    {
        sbuf b;
        sb_init(&b, human, sizeof(human) - 1);
        sb_puts(&b, kind_prefixes[r->kind]);
        sb_puts(&b, " incomplete: ");
        sb_puts(&b, r->message ? r->message : (r->detail ? r->detail : "tracking incomplete"));
    }
    if (!reporting) {
        reporting = 1;
        emit_record(r, "anota_incomplete", NULL, human);
        reporting = 0;
    }
    if (have_thread) {
        restore_state(t, v, tb, saved_errno);
    }
    errno = saved_errno;
}


static int
response_from_object(PyObject *value, const char *what, _PyAnotaResponse *out)
{
    if (!PyUnicode_Check(value)) {
        PyErr_Format(PyExc_TypeError, "ANOTA_CONFIG: %s must be 'log', 'raise' or 'abort'", what);
        return -1;
    }
    Py_ssize_t len;
    const char *s = PyUnicode_AsUTF8AndSize(value, &len);
    if (s == NULL) {
        return -1;
    }
    if ((size_t)len != strlen(s) || parse_response(s, out) < 0) {
        PyErr_Format(PyExc_ValueError,
                     "ANOTA_CONFIG: invalid %s %R (expected 'log', 'raise' or 'abort')",
                     what, value);
        return -1;
    }
    return 0;
}

static PyObject *
config_snapshot(void)
{
    PyObject *modes = PyDict_New();
    if (modes == NULL) {
        return NULL;
    }
    for (int i = 0; i < ANOTA_KIND_COUNT; i++) {
        PyObject *s = PyUnicode_FromString(response_names[responses[i]]);
        if (s == NULL || PyDict_SetItemString(modes, kind_names[i], s) < 0) {
            Py_XDECREF(s);
            Py_DECREF(modes);
            return NULL;
        }
        Py_DECREF(s);
    }
    const char *path = report_file_path();
    PyObject *file = path && path[0] ? PyUnicode_DecodeFSDefault(path) : Py_NewRef(Py_None);
    if (file == NULL) {
        Py_DECREF(modes);
        return NULL;
    }
    PyObject *rules = _PyAnotaSyscall_BuiltinRuleList(_PyAnotaSyscall_BuiltinRules());
    if (rules == NULL) {
        Py_DECREF(modes);
        Py_DECREF(file);
        return NULL;
    }
    int mask = _PyAnotaSyscall_ToctouSensitive();
    PyObject *sensitive = mask == ANOTA_TOCTOU_BOTH ? Py_NewRef(Py_True) :
                          mask == 0 ? Py_NewRef(Py_False) :
                          _PyAnotaSyscall_ToctouPatternList(mask);
    if (sensitive == NULL) {
        Py_DECREF(modes);
        Py_DECREF(file);
        Py_DECREF(rules);
        return NULL;
    }
    PyObject *result = Py_BuildValue("{sNsNsOsOsOsNsNsO}",
                                     "on_violation", modes,
                                     "report_file", file,
                                     "trace", trace_enabled ? Py_True : Py_False,
                                     "preview", preview_enabled ? Py_True : Py_False,
                                     "compat", compat_enabled ? Py_True : Py_False,
                                     "toctou_sensitive", sensitive,
                                     "builtin_rules", rules,
                                     "syscall_ignore_imports",
                                     _PyAnotaSyscall_IgnoreImports() ? Py_True : Py_False);
    return result;
}

PyObject *
_PyAnota_Config(PyObject *Py_UNUSED(self), PyObject *args, PyObject *kwargs)
{
    static char *kwlist[] = {"on_violation", "per_kind", "report_file", "trace",
                             "toctou_sensitive", "builtin_rules", "syscall_ignore_imports",
                             NULL};
    PyObject *on_violation = Py_None, *per_kind = Py_None, *report_file = Py_None;
    PyObject *trace = Py_None, *toctou_sensitive = Py_None, *builtin_rules = Py_None;
    PyObject *ignore_imports = Py_None;
    _PyAnotaResponse new_responses[ANOTA_KIND_COUNT];
    char *new_file = NULL;
    int clear_file = 0, new_trace = -1;
    int new_sensitive = _PyAnotaSyscall_ToctouSensitive();
    unsigned new_rules = _PyAnotaSyscall_BuiltinRules();
    int new_ignore_imports = _PyAnotaSyscall_IgnoreImports();

    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "|$OOOOOOO:ANOTA_CONFIG", kwlist,
                                     &on_violation, &per_kind, &report_file, &trace,
                                     &toctou_sensitive, &builtin_rules, &ignore_imports)) {
        return NULL;
    }
    ensure_initialized();
    memcpy(new_responses, responses, sizeof(responses));

    if (on_violation != Py_None) {
        _PyAnotaResponse r;
        if (response_from_object(on_violation, "on_violation", &r) < 0) {
            return NULL;
        }
        for (int i = 0; i < ANOTA_KIND_COUNT; i++) {
            new_responses[i] = r;
        }
    }
    if (per_kind != Py_None) {
        if (!PyDict_Check(per_kind)) {
            PyErr_SetString(PyExc_TypeError,
                            "ANOTA_CONFIG: per_kind must be a dict like {'TAINT': 'raise'}");
            return NULL;
        }
        Py_ssize_t pos = 0;
        PyObject *key, *value;
        while (PyDict_Next(per_kind, &pos, &key, &value)) {
            Py_ssize_t name_len = 0;
            const char *name = PyUnicode_Check(key) ? PyUnicode_AsUTF8AndSize(key, &name_len) : NULL;
            if (name == NULL) {
                if (!PyErr_Occurred()) {
                    PyErr_SetString(PyExc_TypeError, "ANOTA_CONFIG: per_kind keys must be str");
                }
                return NULL;
            }
            int kind = (size_t)name_len == strlen(name) ? parse_kind(name) : -1;
            if (kind < 0) {
                PyErr_Format(PyExc_ValueError,
                             "ANOTA_CONFIG: unknown violation kind %R "
                             "(expected TAINT, WATCH, EXECUTION, SYSCALL or URL)", key);
                return NULL;
            }
            if (response_from_object(value, "per_kind value", &new_responses[kind]) < 0) {
                return NULL;
            }
        }
    }
    if (trace != Py_None) {
        new_trace = PyObject_IsTrue(trace);
        if (new_trace < 0) {
            return NULL;
        }
    }
    if (toctou_sensitive != Py_None &&
        _PyAnotaSyscall_ParseToctouSensitive(toctou_sensitive, &new_sensitive) < 0) {
        return NULL;
    }
    if (builtin_rules != Py_None &&
        _PyAnotaSyscall_ParseBuiltinRules(builtin_rules, &new_rules) < 0) {
        return NULL;
    }
    if (ignore_imports != Py_None) {
        if (!PyBool_Check(ignore_imports)) {
            PyErr_Format(PyExc_TypeError,
                         "ANOTA_CONFIG: syscall_ignore_imports must be True or False, not %.100s",
                         Py_TYPE(ignore_imports)->tp_name);
            return NULL;
        }
        new_ignore_imports = ignore_imports == Py_True;
    }
    if (report_file != Py_None) {
        PyObject *encoded = NULL;
        if (!PyUnicode_FSConverter(report_file, &encoded)) {
            return NULL;
        }
        if (PyBytes_GET_SIZE(encoded) == 0) {
            clear_file = 1;
            Py_DECREF(encoded);
        }
        else {
            const char *s = PyBytes_AS_STRING(encoded);
            new_file = PyMem_RawMalloc(strlen(s) + 1);
            if (new_file == NULL) {
                Py_DECREF(encoded);
                return PyErr_NoMemory();
            }
            strcpy(new_file, s);
            Py_DECREF(encoded);
        }
    }

    memcpy(responses, new_responses, sizeof(responses));
    _PyAnotaSyscall_SetToctouOptions(new_sensitive, new_rules);
    _PyAnotaSyscall_SetIgnoreImports(new_ignore_imports);
    if (new_trace >= 0) {
        trace_enabled = new_trace;
    }
    if (new_file != NULL || clear_file) {
        PyMem_RawFree(report_file_override);
        report_file_override = new_file;
        report_file_warned = 0;
    }
    return config_snapshot();
}
