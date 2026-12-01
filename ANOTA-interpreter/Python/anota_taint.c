#include "Python.h"
#include "pycore_tuple.h"
#include "anota_taint.h"
#include "anota_policy.h"
#include "anota_report.h"
#include "pycore_pystate.h"  /* PyThreadState */
#include "pycore_interp.h"
#include "pycore_long.h"
#include "pycore_gc.h"
#include "pycore_anota_label.h"
#include "anota_label.h"
#include "pycore_anota_call.h"
#include "frameobject.h"
#include "opcode.h"
#include "structmember.h"
#include <stdio.h>
#include <string.h>

#ifdef HAVE_DLOPEN
#  include <dlfcn.h>
#endif

typedef struct {
    int kind;
    uintptr_t impl;
} sink_impl;

typedef struct taint_state {
    struct taint_state *next;
    int64_t interp_id;
    PyObject *sanitizers;
    PyObject *sinks;
    PyObject *default_write_sinks;
    PyObject *records;
    PyObject *spare;
    sink_impl *sink_index;
    Py_ssize_t sink_index_len;
    int default_write_active;
    int call_hook;
    int clearing;
    int drained;
    uint64_t generation;
} taint_state;

#define STATE_GONE ((void *)&call_hook_states)

static Py_ssize_t call_hook_states = 0;

static struct taint_state *all_states = NULL;

static taint_state *
interp_state(PyInterpreterState *interp)
{
    void *st = interp != NULL ? interp->anota_taint : NULL;
    return st == STATE_GONE ? NULL : (taint_state *)st;
}

static taint_state *
cur_state(void)
{
    PyThreadState *tstate = _PyThreadState_GET();
    return tstate != NULL ? interp_state(tstate->interp) : NULL;
}

static Py_ssize_t next_taint_id = 1;
static taint_state *active_state(void);

static const PyObject *taint_call_temporary = NULL;

#if defined(__GNUC__) || defined(__clang__)
#  define ANOTA_HOOK_ALIGN __attribute__((aligned(64)))
#else
#  define ANOTA_HOOK_ALIGN
#endif

typedef struct {
    Py_ssize_t id;
    uint64_t hash;
    int64_t owner;
    int active;
    int callable_src;
    uintptr_t src_obj;
    int keep;
    Py_ssize_t n;
    Py_ssize_t origins[1];
} label_rec;

Py_ssize_t _PyAnotaTaint_InstalledOrigins = 0;

static struct {
    label_rec **by_id;
    label_rec **by_set;
    size_t cap;
    Py_ssize_t count;
} reg;

static uint64_t
reg_mix(uint64_t x)
{
    x ^= x >> 30;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x *= UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31;
    return x;
}

static uint64_t
reg_set_hash(const Py_ssize_t *origins, Py_ssize_t n)
{
    uint64_t h = reg_mix((uint64_t)n);
    for (Py_ssize_t i = 0; i < n; i++) {
        h = reg_mix(h ^ (uint64_t)origins[i]);
    }
    return h;
}

static label_rec *
reg_get(Py_ssize_t id)
{
    size_t mask, i;
    if (reg.cap == 0 || id <= 0) {
        return NULL;
    }
    mask = reg.cap - 1;
    for (i = reg_mix((uint64_t)id) & mask; reg.by_id[i] != NULL; i = (i + 1) & mask) {
        if (reg.by_id[i]->id == id) {
            return reg.by_id[i];
        }
    }
    return NULL;
}

static label_rec *
reg_find_set(const Py_ssize_t *origins, Py_ssize_t n, uint64_t hash)
{
    size_t mask, i;
    if (reg.cap == 0) {
        return NULL;
    }
    mask = reg.cap - 1;
    for (i = hash & mask; reg.by_set[i] != NULL; i = (i + 1) & mask) {
        label_rec *r = reg.by_set[i];
        if (r->hash == hash && r->n == n &&
            memcmp(r->origins, origins, (size_t)n * sizeof(Py_ssize_t)) == 0) {
            return r;
        }
    }
    return NULL;
}

static void
reg_place(label_rec **by_id, label_rec **by_set, size_t cap, label_rec *r)
{
    size_t mask = cap - 1, i;
    for (i = reg_mix((uint64_t)r->id) & mask; by_id[i] != NULL; i = (i + 1) & mask) {}
    by_id[i] = r;
    for (i = r->hash & mask; by_set[i] != NULL; i = (i + 1) & mask) {}
    by_set[i] = r;
}

static int
reg_rebuild(size_t cap, int (*keep)(const label_rec *))
{
    label_rec **by_id = _PyAnotaLabel_FaultInjected(_PyAnotaLabel_FAULT_REGISTRY) ? NULL :
        PyMem_RawCalloc(cap, sizeof(label_rec *));
    label_rec **by_set = _PyAnotaLabel_FaultInjected(_PyAnotaLabel_FAULT_REGISTRY) ? NULL :
        PyMem_RawCalloc(cap, sizeof(label_rec *));
    Py_ssize_t count = 0;
    if (by_id == NULL || by_set == NULL) {
        PyMem_RawFree(by_id);
        PyMem_RawFree(by_set);
        return -1;
    }
    for (size_t i = 0; i < reg.cap; i++) {
        label_rec *r = reg.by_id[i];
        if (r != NULL) {
            r->keep = keep == NULL || keep(r);
            if (r->keep) {
                reg_place(by_id, by_set, cap, r);
                count++;
            }
        }
    }
    for (size_t i = 0; i < reg.cap; i++) {
        if (reg.by_id[i] != NULL && !reg.by_id[i]->keep) {
            PyMem_RawFree(reg.by_id[i]);
        }
    }
    PyMem_RawFree(reg.by_id);
    PyMem_RawFree(reg.by_set);
    reg.by_id = by_id;
    reg.by_set = by_set;
    reg.cap = cap;
    reg.count = count;
    return 0;
}

static int
reg_add(label_rec *r)
{
    if ((size_t)(reg.count + 1) > reg.cap / 2) {
        size_t cap = reg.cap ? reg.cap : 64;
        while ((size_t)(reg.count + 1) > cap / 2) {
            if (cap > PY_SSIZE_T_MAX / 2 / sizeof(label_rec *)) {
                PyErr_NoMemory();
                return -1;
            }
            cap <<= 1;
        }
        if (reg_rebuild(cap, NULL) < 0) {
            PyErr_NoMemory();
            return -1;
        }
    }
    reg_place(reg.by_id, reg.by_set, reg.cap, r);
    reg.count++;
    return 0;
}

static label_rec *
reg_new_rec(Py_ssize_t id, const Py_ssize_t *origins, Py_ssize_t n)
{
    label_rec *r;
    if ((size_t)n > (PY_SSIZE_T_MAX - sizeof(label_rec)) / sizeof(Py_ssize_t)) {
        PyErr_NoMemory();
        return NULL;
    }
    r = _PyAnotaLabel_FaultInjected(_PyAnotaLabel_FAULT_REGISTRY) ? NULL :
        PyMem_RawMalloc(sizeof(label_rec) + (size_t)n * sizeof(Py_ssize_t));
    if (r == NULL) {
        PyErr_NoMemory();
        return NULL;
    }
    r->id = id;
    r->n = n;
    memcpy(r->origins, origins, (size_t)n * sizeof(Py_ssize_t));
    r->hash = reg_set_hash(origins, n);
    r->owner = -1;
    r->active = 0;
    r->callable_src = 0;
    r->src_obj = 0;
    r->keep = 1;
    return r;
}

static int
reg_new_origin(Py_ssize_t id, int64_t owner, int callable_src, uintptr_t src_obj)
{
    label_rec *r = reg_new_rec(id, &id, 1);
    if (r == NULL) {
        return -1;
    }
    r->owner = owner;
    r->callable_src = callable_src;
    r->src_obj = src_obj;
    if (reg_add(r) < 0) {
        PyMem_RawFree(r);
        return -1;
    }
    r->active = 1;
    _PyAnotaTaint_InstalledOrigins++;
    return 0;
}

static void
reg_deactivate(Py_ssize_t id)
{
    label_rec *r = reg_get(id);
    if (r != NULL && r->n == 1 && r->origins[0] == id && r->active) {
        r->active = 0;
        _PyAnotaTaint_InstalledOrigins--;
    }
}

static Py_ssize_t
reg_label_for(const Py_ssize_t *origins, Py_ssize_t n)
{
    uint64_t hash = reg_set_hash(origins, n);
    label_rec *r = reg_find_set(origins, n, hash);
    if (r != NULL) {
        return r->id;
    }
    if (next_taint_id == PY_SSIZE_T_MAX) {
        PyErr_SetString(PyExc_OverflowError, "ANOTA taint id space exhausted");
        return -1;
    }
    r = reg_new_rec(next_taint_id, origins, n);
    if (r == NULL) {
        return -1;
    }
    if (reg_add(r) < 0) {
        PyMem_RawFree(r);
        return -1;
    }
    return next_taint_id++;
}

static int
reg_origin_installed(Py_ssize_t origin)
{
    label_rec *o = reg_get(origin);
    return o != NULL && o->active;
}

static int
reg_rec_live(const label_rec *r)
{
    for (Py_ssize_t i = 0; i < r->n; i++) {
        if (reg_origin_installed(r->origins[i])) {
            return 1;
        }
    }
    return 0;
}

static void
reg_clear(void)
{
    for (size_t i = 0; i < reg.cap; i++) {
        PyMem_RawFree(reg.by_id[i]);
    }
    PyMem_RawFree(reg.by_id);
    PyMem_RawFree(reg.by_set);
    reg.by_id = reg.by_set = NULL;
    reg.cap = 0;
    reg.count = 0;
    _PyAnotaTaint_InstalledOrigins = 0;
}

void
_PyAnotaTaint_DebugRegistry(Py_ssize_t *records, Py_ssize_t *installed,
                            Py_ssize_t *slots)
{
    *records = reg.count;
    *installed = _PyAnotaTaint_InstalledOrigins;
    *slots = (Py_ssize_t)reg.cap;
}

static int
reg_label_known(Py_ssize_t label)
{
    return reg_get(label) != NULL;
}

static int
origin_active_here(Py_ssize_t origin, const taint_state *st)
{
    label_rec *o = reg_get(origin);
    return o != NULL && o->active && st != NULL && o->owner == st->interp_id;
}

static void
reg_prune(void)
{
    size_t cap = 64;
    Py_ssize_t live = 0;
    if (_PyAnotaTaint_InstalledOrigins == 0) {
        reg_clear();
        _PyAnotaLabel_ClearAll();
        return;
    }
    for (size_t i = 0; i < reg.cap; i++) {
        if (reg.by_id[i] != NULL && reg_rec_live(reg.by_id[i])) {
            live++;
        }
    }
    while ((size_t)(live + 1) > cap / 2) {
        cap <<= 1;
    }
    if (reg_rebuild(cap, reg_rec_live) == 0) {
        _PyAnotaLabel_Sweep(reg_label_known);
    }
}

#define ANOTA_DFSAN_NATIVE_LABEL_SLOTS 8

typedef unsigned char anota_dfsan_label;
typedef void (*anota_dfsan_set_label_fn)(anota_dfsan_label, void *, size_t);
typedef anota_dfsan_label (*anota_dfsan_read_label_fn)(const void *, size_t);

static anota_dfsan_set_label_fn dfsan_set_label_fn = NULL;
static anota_dfsan_read_label_fn dfsan_read_label_fn = NULL;
static int dfsan_symbols_initialized = 0;
static Py_ssize_t native_label_taint_ids[ANOTA_DFSAN_NATIVE_LABEL_SLOTS] = {0};
static int native_label_slots_exhausted = 0;
static Py_ssize_t native_incomplete_count = 0;
static char native_incomplete_last[200];

#if defined(__GNUC__) || defined(__clang__)
#  define ANOTA_THREAD_LOCAL __thread
#else
#  define ANOTA_THREAD_LOCAL
#endif
static ANOTA_THREAD_LOCAL Py_ssize_t native_export_failures = 0;
static int native_sink_violation_pending = 0;
static char native_sink_violation_message[256];

static int has_default_write_sink(Py_ssize_t taint_id);
static int add_taint_id_to_set(PyObject *taint_ids, Py_ssize_t taint_id);

static int taint_mode = -1;
static PyObject *lookup_container(PyObject *func, PyObject *const *args, Py_ssize_t nargs);
static int container_mutator(PyObject *func, PyObject *const *args, Py_ssize_t nargs);
static int getattr_callable(PyObject *func);
static int fill_container_labels(PyObject *func, PyObject *const *args, Py_ssize_t nargs,
                                 PyObject *const *kwvalues, Py_ssize_t nkw, PyObject *kwdict);
static int native_getter(PyObject *obj, PyObject *name);
enum { SUMMARY_DEEP = 0, SUMMARY_PYTHON, SUMMARY_ENTRIES, SUMMARY_ENTRIES_KW };
static int call_summary(PyObject *func, PyObject *const *args, Py_ssize_t nargs);
static int untainted_result_callable(PyObject *func);
static PyObject *callable_own_sources(PyObject *func);
static int singleton_result_callable(PyObject *func);
static int copyable_value(PyObject *obj);
static int callable_has_active_label(PyObject *func, PyObject *survivors);
static void report_label_incomplete(const char *op, const char *detail);
static PyObject *handle_call_sources(PyObject *func, PyObject *const *args, Py_ssize_t nargs,
                                     PyObject *const *kwvalues, Py_ssize_t nkw,
                                     PyObject *kwdict);
static int handle_result(PyObject *func, PyObject *result);

static int
taint_implicit(void)
{
    if (taint_mode < 0) {
        const char *v = getenv("ANOTA_TAINT_MODE");
        taint_mode = (v != NULL && strcmp(v, "implicit") == 0) ? 1 : 0;
        if (v != NULL && v[0] != '\0' && strcmp(v, "implicit") != 0 &&
            strcmp(v, "explicit") != 0) {
            _PyAnotaReport_Diagnostic("ANOTA_TAINT_MODE: unknown value; using explicit");
        }
    }
    return taint_mode;
}

static Py_ssize_t walk_limit = -1;
static ANOTA_THREAD_LOCAL int walk_incomplete = 0;
static Py_ssize_t walk_nodes = 0;
static Py_ssize_t walk_incomplete_reports = 0;

static Py_ssize_t
taint_walk_limit(void)
{
    if (walk_limit < 0) {
        const char *v = getenv("ANOTA_TAINT_WALK_LIMIT");
        long n = v ? strtol(v, NULL, 10) : 0;
        walk_limit = n > 0 ? (Py_ssize_t)n : 1000000;
    }
    return walk_limit;
}

static void
report_walk_incomplete(const char *op, const char *detail)
{
    char message[300];
    walk_incomplete_reports++;
    if (walk_incomplete_reports > 32 && walk_incomplete_reports % 1000 != 0) {
        return;
    }
    PyOS_snprintf(message, sizeof(message),
                  "taint graph walk stopped at ANOTA_TAINT_WALK_LIMIT=%zd objects "
                  "(%s); the result is not proven clean", taint_walk_limit(), detail);
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_TAINT,
        .op = op,
        .detail = detail,
        .message = message,
    };
    _PyAnotaReport_Incomplete(&report);
}

static void
report_label_incomplete(const char *op, const char *detail)
{
    char message[300];
    walk_incomplete_reports++;
    if (walk_incomplete_reports > 32 && walk_incomplete_reports % 1000 != 0) {
        return;
    }
    PyOS_snprintf(message, sizeof(message),
                  "taint of %s could not be recorded; the result is not proven clean",
                  detail);
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_TAINT,
        .op = op,
        .detail = detail,
        .message = message,
    };
    _PyAnotaReport_Incomplete(&report);
}

static int
add_all_active_origins(PyObject *ids, const char *op, const char *detail)
{
    Py_ssize_t pos = 0;
    PyObject *origin, *token;
    taint_state *st = cur_state();
    report_walk_incomplete(op, detail);
    while (st != NULL && PyDict_Next(st->records, &pos, &origin, &token)) {
        if (origin_active_here(PyLong_AsSsize_t(origin), st) && PySet_Add(ids, origin) < 0) {
            return -1;
        }
    }
    return 0;
}

static int
is_cached_small_int(PyObject *obj)
{
#ifdef ANOTA_NO_INT_CACHE
    return obj == _PyLong_GetZero() || obj == _PyLong_GetOne();
#else
    int overflow = 0;
    long v;
    if (!PyLong_CheckExact(obj)) {
        return 0;
    }
    v = PyLong_AsLongAndOverflow(obj, &overflow);
    if (overflow || v < -5 || v > 256) {
        return 0;
    }
    PyObject *cached = PyLong_FromLong(v);
    int shared = cached == obj;
    Py_XDECREF(cached);
    return shared;
#endif
}

static int
is_shared_object(PyObject *obj)
{
    if (obj == Py_None || PyBool_Check(obj) || obj == Py_Ellipsis ||
        obj == Py_NotImplemented || PyType_Check(obj) || PyModule_Check(obj)) {
        return 1;
    }
    if (PyLong_CheckExact(obj)) {
        return is_cached_small_int(obj);
    }
    if (PyUnicode_CheckExact(obj)) {
        if (PyUnicode_READY(obj) < 0) {
            PyErr_Clear();
            return 0;
        }
        Py_ssize_t n = PyUnicode_GET_LENGTH(obj);
        if (PyUnicode_CHECK_INTERNED(obj)) {
            return 1;
        }
        if (n == 0) {
            return _PyUnicode_AnotaIsEmptySingleton(obj);
        }
#ifndef ANOTA_NO_CHAR_CACHE
        if (n == 1 && PyUnicode_READ_CHAR(obj, 0) < 256) {
            PyObject *cached = PyUnicode_FromOrdinal(PyUnicode_READ_CHAR(obj, 0));
            if (cached == NULL) {
                PyErr_Clear();
                return 1;
            }
            int shared = cached == obj;
            Py_DECREF(cached);
            return shared;
        }
#endif
        return 0;
    }
    if (PyBytes_CheckExact(obj)) {
        Py_ssize_t n = PyBytes_GET_SIZE(obj);
        if (n == 0) {
            return _PyBytes_AnotaIsEmptySingleton(obj);
        }
#ifndef ANOTA_NO_CHAR_CACHE
        if (n == 1) {
            PyObject *cached = PyBytes_FromStringAndSize(PyBytes_AS_STRING(obj), 1);
            if (cached == NULL) {
                PyErr_Clear();
                return 1;
            }
            int shared = cached == obj;
            Py_DECREF(cached);
            return shared;
        }
#endif
        return 0;
    }
    if (PyTuple_CheckExact(obj) && PyTuple_GET_SIZE(obj) == 0) {
        return 1;
    }
    return 0;
}

static PyObject *
fresh_copy(PyObject *obj)
{
    PyObject *copy = NULL;
    if (PyUnicode_CheckExact(obj) && PyUnicode_GET_LENGTH(obj) > 0) {
        copy = _PyUnicode_Copy(obj);
    }
    else if (PyBytes_CheckExact(obj) && PyBytes_GET_SIZE(obj) > 0) {
        Py_ssize_t n = PyBytes_GET_SIZE(obj);
        copy = PyBytes_FromStringAndSize(NULL, n);
        if (copy != NULL) {
            memcpy(PyBytes_AS_STRING(copy), PyBytes_AS_STRING(obj), (size_t)n);
        }
    }
    else if (PyLong_CheckExact(obj)) {
        Py_ssize_t size = Py_SIZE(obj);
        if (size >= -1 && size <= 1) {
            PyLongObject *r = _PyLong_New(size == 0 ? 0 : 1);
            if (r != NULL && size != 0) {
                r->ob_digit[0] = ((PyLongObject *)obj)->ob_digit[0];
                Py_SET_SIZE(r, size);
            }
            copy = (PyObject *)r;
        }
        else {
            copy = _PyLong_Copy((PyLongObject *)obj);
        }
    }
    if (copy != NULL && (copy == obj || is_shared_object(copy))) {
        Py_DECREF(copy);
        copy = NULL;
    }
    return copy;
}

static int
empty_value(PyObject *obj)
{
    return (PyUnicode_CheckExact(obj) && PyUnicode_GET_LENGTH(obj) == 0) ||
           (PyBytes_CheckExact(obj) && PyBytes_GET_SIZE(obj) == 0);
}

static PyObject *
fresh_value_or_empty_copy(PyObject *obj)
{
    if (PyUnicode_CheckExact(obj) && PyUnicode_GET_LENGTH(obj) == 0) {
        return _PyUnicode_AnotaNewEmpty();
    }
    if (PyBytes_CheckExact(obj) && PyBytes_GET_SIZE(obj) == 0) {
        return _PyBytes_AnotaNewEmpty();
    }
    return fresh_copy(obj);
}

static int
const_scalar(PyObject *c)
{
    return PyUnicode_CheckExact(c) || PyBytes_CheckExact(c) || PyLong_CheckExact(c) ||
           PyFloat_CheckExact(c) || PyComplex_CheckExact(c);
}

static int
const_needs_copy(PyObject *c)
{
    if (const_scalar(c)) {
        return 1;
    }
#ifdef ANOTA_COPY_CONST_CONTAINERS
    if (PyTuple_CheckExact(c)) {
        for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(c); i++) {
            if (const_needs_copy(PyTuple_GET_ITEM(c, i))) {
                return 1;
            }
        }
    }
    else if (PyFrozenSet_CheckExact(c)) {
        Py_ssize_t pos = 0;
        PyObject *item;
        Py_hash_t hash;
        while (_PySet_NextEntry(c, &pos, &item, &hash)) {
            if (const_needs_copy(item)) {
                return 1;
            }
        }
    }
#endif
    return 0;
}

static PyObject *
scalar_copy(PyObject *c)
{
    if (PyFloat_CheckExact(c)) {
        return PyFloat_FromDouble(PyFloat_AS_DOUBLE(c));
    }
    if (PyComplex_CheckExact(c)) {
        return PyComplex_FromCComplex(((PyComplexObject *)c)->cval);
    }
    PyObject *copy = fresh_value_or_empty_copy(c);
    if (copy == NULL && !PyErr_Occurred()) {
        copy = Py_NewRef(c);
    }
    return copy;
}

static PyObject *
const_copy(PyObject *c)
{
    if (const_scalar(c)) {
        return scalar_copy(c);
    }
#ifdef ANOTA_COPY_CONST_CONTAINERS
    if (PyTuple_CheckExact(c) && const_needs_copy(c)) {
        Py_ssize_t n = PyTuple_GET_SIZE(c);
        PyObject *copy = PyTuple_New(n);
        for (Py_ssize_t i = 0; copy != NULL && i < n; i++) {
            PyObject *item = const_copy(PyTuple_GET_ITEM(c, i));
            if (item == NULL) {
                Py_CLEAR(copy);
                break;
            }
            PyTuple_SET_ITEM(copy, i, item);
        }
        return copy;
    }
    if (PyFrozenSet_CheckExact(c) && const_needs_copy(c)) {
        PyObject *copy = PyFrozenSet_New(NULL);
        Py_ssize_t pos = 0;
        PyObject *item;
        Py_hash_t hash;
        while (copy != NULL && _PySet_NextEntry(c, &pos, &item, &hash)) {
            PyObject *icopy = const_copy(item);
            if (icopy == NULL || PySet_Add(copy, icopy) < 0) {
                Py_CLEAR(copy);
            }
            Py_XDECREF(icopy);
        }
        return copy;
    }
#endif
    return Py_NewRef(c);
}

PyObject *
_PyAnotaTaint_ConstCopy(PyObject *value, int next_opcode)
{
    if ((PyTuple_CheckExact(value) || PyFrozenSet_CheckExact(value)) &&
        (next_opcode == CALL_FUNCTION_KW || next_opcode == CONTAINS_OP ||
         next_opcode == IMPORT_NAME)) {
        return Py_NewRef(value);
    }
    return const_copy(value);
}

PyObject *
_PyAnotaTaint_DefaultCopy(PyObject *value)
{
    if (Py_REFCNT(value) == 1 &&
        (const_scalar(value) || PyTuple_CheckExact(value)) &&
        _PyAnotaLabel_Get(value) == 0) {
        if (const_scalar(value)) {
            return scalar_copy(value);
        }
#ifdef ANOTA_COPY_CONST_CONTAINERS
        if (PyTuple_CheckExact(value) && PyTuple_GET_SIZE(value) > 0) {
            Py_ssize_t n = PyTuple_GET_SIZE(value);
            PyObject *copy = PyTuple_New(n);
            for (Py_ssize_t i = 0; copy != NULL && i < n; i++) {
                PyObject *item = _PyAnotaTaint_DefaultCopy(PyTuple_GET_ITEM(value, i));
                if (item == NULL) {
                    Py_CLEAR(copy);
                    break;
                }
                PyTuple_SET_ITEM(copy, i, item);
            }
            return copy;
        }
#endif
    }
    return Py_NewRef(value);
}

#include "anota_native_capability.h"

#define ANOTA_CAPABILITY_CACHE 64
static struct {
    void *base;
    int capable;
} capability_cache[ANOTA_CAPABILITY_CACHE];
static int capability_cache_len = 0;

static int
extension_has_dfsan_capability(PyObject *func)
{
#ifdef HAVE_DLOPEN
    Dl_info info, sym_info;
    void *handle;
    const struct _anota_dfsan_capability *cap;
    int capable = 0;

    if (!PyCFunction_Check(func)) {
        return 0;
    }
    if (dladdr((void *)PyCFunction_GET_FUNCTION(func), &info) == 0 ||
        info.dli_fname == NULL || info.dli_fbase == NULL) {
        return 0;
    }
    for (int i = 0; i < capability_cache_len; i++) {
        if (capability_cache[i].base == info.dli_fbase) {
            return capability_cache[i].capable;
        }
    }
    handle = dlopen(info.dli_fname, RTLD_LAZY | RTLD_NOLOAD);
    if (handle != NULL) {
        cap = (const struct _anota_dfsan_capability *)dlsym(
            handle, ANOTA_DFSAN_CAPABILITY_SYMBOL);
        if (cap != NULL && dladdr((void *)cap, &sym_info) != 0 &&
            sym_info.dli_fbase == info.dli_fbase &&
            cap->magic == ANOTA_DFSAN_CAPABILITY_MAGIC &&
            cap->version == ANOTA_DFSAN_CAPABILITY_VERSION) {
            capable = 1;
        }
        dlclose(handle);
    }
    if (capability_cache_len < ANOTA_CAPABILITY_CACHE) {
        capability_cache[capability_cache_len].base = info.dli_fbase;
        capability_cache[capability_cache_len].capable = capable;
        capability_cache_len++;
    }
    return capable;
#else
    (void)func;
    return 0;
#endif
}

static void
native_incomplete(PyObject *func, const char *reason)
{
    char func_text[160];
    char message[400];
    const char *name = PyCFunction_Check(func) ?
        ((PyCFunctionObject *)func)->m_ml->ml_name : "native call";
    native_incomplete_count++;
    PyOS_snprintf(native_incomplete_last, sizeof(native_incomplete_last),
                  "%.80s: %.100s", name, reason);
    _PyAnotaReport_DescribeCallable(func, func_text, sizeof(func_text));
    PyOS_snprintf(message, sizeof(message),
                  "native taint of %s is incomplete (%s); tracked conservatively "
                  "at the call boundary", func_text, reason);
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_TAINT,
        .op = "native-call",
        .target = func_text,
        .detail = reason,
        .message = message,
    };
    _PyAnotaReport_Incomplete(&report);
}

static int
native_sources_unlabelled(PyObject *sources)
{
    PyObject *covered;
    int rc = 0;

    if (!native_label_slots_exhausted || PyTuple_GET_SIZE(sources) == 0) {
        return 0;
    }
    covered = PySet_New(NULL);
    if (covered == NULL) {
        return -1;
    }
    for (int i = 0; i < ANOTA_DFSAN_NATIVE_LABEL_SLOTS && rc == 0; i++) {
        if (native_label_taint_ids[i] > 0 &&
            add_taint_id_to_set(covered, native_label_taint_ids[i]) < 0) {
            rc = -1;
        }
    }
    for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(sources) && rc == 0; i++) {
        int has = PySet_Contains(covered, PyTuple_GET_ITEM(sources, i));
        if (has < 0) {
            rc = -1;
        }
        else if (!has) {
            rc = 1;
        }
    }
    Py_DECREF(covered);
    return rc;
}
/* --- internal helpers -------------------------------------------------- */

static taint_state *
ensure_state(void)
{
    PyThreadState *tstate = _PyThreadState_GET();
    taint_state *st;
    if (tstate == NULL) {
        PyErr_SetString(PyExc_SystemError, "ANOTA_TAINT without a thread state");
        return NULL;
    }
    if (tstate->interp->anota_taint == STATE_GONE) {
        PyErr_SetString(PyExc_RuntimeError,
                        "ANOTA_TAINT: the interpreter is finalizing");
        return NULL;
    }
    st = interp_state(tstate->interp);
    if (st != NULL) {
        return st;
    }
    st = PyMem_RawCalloc(1, sizeof(taint_state));
    if (st == NULL) {
        PyErr_NoMemory();
        return NULL;
    }
    st->interp_id = tstate->interp->id;
    st->sanitizers = PyDict_New();
    st->sinks = PyDict_New();
    st->default_write_sinks = PyDict_New();
    st->records = PyDict_New();
    st->spare = PyDict_New();
    if (st->sanitizers == NULL || st->sinks == NULL ||
        st->default_write_sinks == NULL || st->records == NULL ||
        st->spare == NULL || tstate->interp->anota_taint != NULL) {
        Py_XDECREF(st->sanitizers);
        Py_XDECREF(st->sinks);
        Py_XDECREF(st->default_write_sinks);
        Py_XDECREF(st->records);
        Py_XDECREF(st->spare);
        PyMem_RawFree(st);
        if (PyErr_Occurred()) {
            return NULL;
        }
        return ensure_state();
    }
    tstate->interp->anota_taint = st;
    st->next = all_states;
    all_states = st;
    return st;
}

static taint_state *
active_state(void)
{
    taint_state *st;
    if (_PyAnotaTaint_InstalledOrigins == 0) {
        return NULL;
    }
    st = cur_state();
    return st != NULL && PyDict_GET_SIZE(st->records) > 0 ? st : NULL;
}

static int
ensure_dfsan_symbols(void)
{
#ifdef HAVE_DLOPEN
    if (!dfsan_symbols_initialized) {
        dfsan_set_label_fn = (anota_dfsan_set_label_fn)dlsym(RTLD_DEFAULT, "dfsan_set_label");
        dfsan_read_label_fn = (anota_dfsan_read_label_fn)dlsym(RTLD_DEFAULT, "dfsan_read_label");
        dfsan_symbols_initialized = 1;
    }
    return dfsan_set_label_fn != NULL && dfsan_read_label_fn != NULL;
#else
    return 0;
#endif
}

static unsigned int
native_label_for_taint_id(Py_ssize_t taint_id)
{
    for (int i = 0; i < ANOTA_DFSAN_NATIVE_LABEL_SLOTS; i++) {
        if (native_label_taint_ids[i] == taint_id) {
            return 1u << i;
        }
    }
    for (int i = 0; i < ANOTA_DFSAN_NATIVE_LABEL_SLOTS; i++) {
        if (native_label_taint_ids[i] == 0) {
            native_label_taint_ids[i] = taint_id;
            return 1u << i;
        }
    }

    if (!native_label_slots_exhausted) {
        _PyAnotaReport_Diagnostic(
            "ANOTA_TAINT native export warning: DFSan label slots exhausted; "
            "native taint propagation disabled for additional sources");
        native_label_slots_exhausted = 1;
    }
    return 0;
}

static int
native_label_has_default_write_sink(unsigned int label)
{
    PyObject *ids = PySet_New(NULL);
    if (!ids) return -1;
    for (int i = 0; i < ANOTA_DFSAN_NATIVE_LABEL_SLOTS; i++) {
        if ((label & (1u << i)) && add_taint_id_to_set(ids, native_label_taint_ids[i]) < 0) {
            Py_DECREF(ids); return -1;
        }
    }
    Py_ssize_t pos = 0;
    PyObject *id;
    Py_hash_t hash;
    int rc = 0;
    while (_PySet_NextEntry(ids, &pos, &id, &hash)) {
        rc = has_default_write_sink(PyLong_AsSsize_t(id));
        if (rc != 0) break;
    }
    Py_DECREF(ids);
    return rc;
}

static int
add_native_label_ids_to_set(PyObject *taint_ids, unsigned int label)
{
    for (int i = 0; i < ANOTA_DFSAN_NATIVE_LABEL_SLOTS; i++) {
        Py_ssize_t taint_id;

        if ((label & (1u << i)) == 0) {
            continue;
        }
        taint_id = native_label_taint_ids[i];
        if (taint_id <= 0) {
            continue;
        }
        if (add_taint_id_to_set(taint_ids, taint_id) < 0) {
            return -1;
        }
    }
    return 0;
}

static Py_ssize_t
get_taint_id(PyObject *obj)
{
    if (obj == NULL) {
        return 0;
    }
    return _PyAnotaLabel_Get(obj);
}

static PyObject *
taint_id_to_key(Py_ssize_t taint_id)
{
    return PyLong_FromSsize_t(taint_id);
}

static PyObject *
get_policy_dict(PyObject *policy_map, Py_ssize_t taint_id)
{
    PyObject *key;
    PyObject *policy_dict;

    key = taint_id_to_key(taint_id);
    if (key == NULL) {
        return NULL;
    }
    policy_dict = PyDict_GetItemWithError(policy_map, key);
    Py_DECREF(key);
    if (policy_dict == NULL && PyErr_Occurred()) {
        return NULL;
    }
    return policy_dict;
}

static PyObject *
ensure_policy_dict(PyObject *policy_map, Py_ssize_t taint_id)
{
    PyObject *key;
    PyObject *policy_dict;

    key = taint_id_to_key(taint_id);
    if (key == NULL) {
        return NULL;
    }
    policy_dict = PyDict_GetItemWithError(policy_map, key);
    if (policy_dict == NULL) {
        if (PyErr_Occurred()) {
            Py_DECREF(key);
            return NULL;
        }
        policy_dict = PyDict_New();
        if (policy_dict == NULL) {
            Py_DECREF(key);
            return NULL;
        }
        if (PyDict_SetItem(policy_map, key, policy_dict) < 0) {
            Py_DECREF(policy_dict);
            Py_DECREF(key);
            return NULL;
        }
        Py_DECREF(policy_dict);
        policy_dict = PyDict_GetItemWithError(policy_map, key);
    }
    Py_DECREF(key);
    return policy_dict;
}

static int
mark_default_write_sink(Py_ssize_t taint_id)
{
    PyObject *key;
    int rc;

    key = taint_id_to_key(taint_id);
    if (key == NULL) {
        return -1;
    }
    rc = PyDict_SetItem(cur_state()->default_write_sinks, key, Py_True);
    Py_DECREF(key);
    return rc;
}

static int
has_default_write_sink(Py_ssize_t taint_id)
{
    PyObject *key;
    int rc;

    taint_state *st = cur_state();
    if (st == NULL) {
        return 0;
    }

    key = taint_id_to_key(taint_id);
    if (key == NULL) {
        return -1;
    }
    rc = PyDict_Contains(st->default_write_sinks, key);
    Py_DECREF(key);
    return rc;
}

enum { IDENT_OBJECT = 0, IDENT_FUNCTION = 1, IDENT_METHODDEF = 2, IDENT_SLOT = 3 };

typedef struct {
    int kind;
    uintptr_t impl;
    uintptr_t recv;
} call_ident;

static int collect_lookup_sources(PyObject *func, call_ident id, PyObject *container,
                                  PyObject *const *args, Py_ssize_t nargs, PyObject *ids);

static int
is_module_function(PyObject *func)
{
    PyObject *self = PyCFunction_GET_SELF(func);
    if (self == NULL) {
        return 1;
    }
    if (!PyModule_Check(self)) {
        return 0;
    }
    PyModuleDef *def = PyModule_GetDef(self);
    if (def == NULL) {
        PyErr_Clear();
        return 0;
    }
    PyMethodDef *ml = ((PyCFunctionObject *)func)->m_ml;
    for (PyMethodDef *m = def->m_methods; m != NULL && m->ml_name != NULL; m++) {
        if (m == ml) {
            return 1;
        }
    }
    return 0;
}

static call_ident
unbound_identity(PyObject *func)
{
    call_ident id = {IDENT_OBJECT, (uintptr_t)func, 0};
    if (PyFunction_Check(func)) {
        id.kind = IDENT_FUNCTION;
    }
    else if (PyCFunction_Check(func)) {
        id.kind = IDENT_METHODDEF;
        id.impl = (uintptr_t)((PyCFunctionObject *)func)->m_ml;
        id.recv = is_module_function(func) ? 0 : (uintptr_t)PyCFunction_GET_SELF(func);
    }
    else if (Py_IS_TYPE(func, &PyMethodDescr_Type)) {
        id.kind = IDENT_METHODDEF;
        id.impl = (uintptr_t)((PyMethodDescrObject *)func)->d_method;
    }
    else if (Py_IS_TYPE(func, &PyWrapperDescr_Type)) {
        id.kind = IDENT_SLOT;
    }
    else {
        PyObject *descr, *self;
        if (_PyAnota_MethodWrapperParts(func, &descr, &self)) {
            id.kind = IDENT_SLOT;
            id.impl = (uintptr_t)descr;
            id.recv = (uintptr_t)self;
        }
    }
    return id;
}

static PyObject *
first_parameter_name(PyObject *func)
{
    PyCodeObject *co;
    if (!PyFunction_Check(func)) {
        return NULL;
    }
    co = (PyCodeObject *)PyFunction_GET_CODE(func);
    if (co->co_argcount < 1 || PyTuple_GET_SIZE(co->co_varnames) < 1) {
        return NULL;
    }
    return PyTuple_GET_ITEM(co->co_varnames, 0);
}

static int
same_name(PyObject *a, PyObject *b)
{
    if (a == b) {
        return 1;
    }
    if (!PyUnicode_Check(a) || !PyUnicode_Check(b) ||
        PyUnicode_READY(a) < 0 || PyUnicode_READY(b) < 0) {
        PyErr_Clear();
        return 0;
    }
    return _PyUnicode_EQ(a, b);
}

#define RECV_AMBIGUOUS ((uintptr_t)1)

static PyObject *
first_parameter_default(PyObject *func)
{
    PyCodeObject *co = (PyCodeObject *)PyFunction_GET_CODE(func);
    PyObject *defaults = PyFunction_GET_DEFAULTS(func);
    Py_ssize_t ndef = defaults ? PyTuple_GET_SIZE(defaults) : 0;
    if (co->co_argcount >= 1 && ndef >= co->co_argcount) {
        return PyTuple_GET_ITEM(defaults, ndef - co->co_argcount);
    }
    return NULL;
}

static int
keyword_matches(PyObject *kw, PyObject *name)
{
    if (kw == name) {
        return 1;
    }
    if (!PyUnicode_Check(kw)) {
        return 0;
    }
    if (Py_TYPE(kw)->tp_richcompare != PyUnicode_Type.tp_richcompare) {
        return -1;
    }
    return same_name(kw, name);
}

static uintptr_t
call_receiver(PyObject *func, PyObject *const *args, Py_ssize_t nargs,
              PyObject *kwnames, PyObject *kwdict)
{
    if (!(PyFunction_Check(func) || Py_IS_TYPE(func, &PyMethodDescr_Type) ||
          Py_IS_TYPE(func, &PyWrapperDescr_Type))) {
        return 0;
    }
    if (nargs > 0) {
        return (uintptr_t)args[0];
    }
    PyObject *name = first_parameter_name(func);
    if (name == NULL) {
        return 0;
    }
    PyCodeObject *co = (PyCodeObject *)PyFunction_GET_CODE(func);
    if (co->co_posonlyargcount < 1) {
        int ambiguous = 0;
        if (kwnames != NULL) {
            for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(kwnames); i++) {
                int m = keyword_matches(PyTuple_GET_ITEM(kwnames, i), name);
                if (m > 0) {
                    return (uintptr_t)args[nargs + i];
                }
                ambiguous |= m < 0;
            }
        }
        if (kwdict != NULL) {
            PyObject *key, *value;
            Py_ssize_t pos = 0;
            while (PyDict_Next(kwdict, &pos, &key, &value)) {
                int m = keyword_matches(key, name);
                if (m > 0) {
                    return (uintptr_t)value;
                }
                ambiguous |= m < 0;
            }
        }
        if (ambiguous) {
            return RECV_AMBIGUOUS;
        }
    }
    return (uintptr_t)first_parameter_default(func);
}

static call_ident
callable_identity(PyObject *func)
{
    if (PyMethod_Check(func)) {
        PyObject *inner = PyMethod_GET_FUNCTION(func);
        call_ident id = unbound_identity(inner);
        if (id.kind == IDENT_OBJECT || id.recv != 0 || PyCFunction_Check(inner)) {
            call_ident own = {IDENT_OBJECT, (uintptr_t)func, 0};
            return own;
        }
        id.recv = (uintptr_t)PyMethod_GET_SELF(func);
        return id;
    }
    return unbound_identity(func);
}

static int
entry_checked_callable(PyObject *func)
{
    if (PyMethod_Check(func)) {
        PyObject *inner = PyMethod_GET_FUNCTION(func);
        return PyFunction_Check(inner) || Py_IS_TYPE(inner, &PyMethodDescr_Type);
    }
    if (PyFunction_Check(func) || PyCFunction_Check(func) ||
        Py_IS_TYPE(func, &PyMethodDescr_Type)) {
        return 1;
    }
    return PyType_Check(func) && Py_TYPE(func)->tp_call == PyType_Type.tp_call &&
           ((PyTypeObject *)func)->tp_vectorcall == NULL;
}

static PyObject *
identity_key(int kind, uintptr_t impl, uintptr_t recv)
{
    return Py_BuildValue("(iNN)", kind, PyLong_FromVoidPtr((void *)impl),
                         PyLong_FromVoidPtr((void *)recv));
}

static int
policy_identity_match(PyObject *policy_map, Py_ssize_t taint_id, call_ident id)
{
    PyObject *policy_dict = get_policy_dict(policy_map, taint_id);
    if (policy_dict == NULL) {
        return PyErr_Occurred() ? -1 : 0;
    }
    if (id.recv == RECV_AMBIGUOUS) {
        Py_ssize_t pos = 0;
        PyObject *key, *value;
        while (PyDict_Next(policy_dict, &pos, &key, &value)) {
            if (PyLong_AsLong(PyTuple_GET_ITEM(key, 0)) == id.kind &&
                (uintptr_t)PyLong_AsVoidPtr(PyTuple_GET_ITEM(key, 1)) == id.impl) {
                return 1;
            }
        }
        return PyErr_Occurred() ? -1 : 0;
    }
    for (int pass = 0; pass < 2; pass++) {
        uintptr_t recv = pass == 0 ? 0 : id.recv;
        if (pass == 1 && recv == 0) {
            break;
        }
        PyObject *key = identity_key(id.kind, id.impl, recv);
        if (key == NULL) {
            return -1;
        }
        int rc = PyDict_Contains(policy_dict, key);
        Py_DECREF(key);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

static void
set_call_hook(taint_state *st, int needed)
{
    if (needed != st->call_hook) {
        call_hook_states += needed ? 1 : -1;
        st->call_hook = needed;
    }
    _PyAnota_SetEffectiveCallHook(_PyAnota_CALLHOOK_TAINT, call_hook_states > 0);
}

static void
rebuild_sink_index(taint_state *st)
{
    Py_ssize_t n = 0, cap = 0, pos = 0;
    sink_impl *index = NULL;
    PyObject *id, *policy_dict;
    while (PyDict_Next(st->sinks, &pos, &id, &policy_dict)) {
        if (PyDict_Check(policy_dict)) {
            cap += PyDict_GET_SIZE(policy_dict);
        }
    }
    if (cap > 0) {
        index = PyMem_RawMalloc(sizeof(sink_impl) * (size_t)cap);
        pos = 0;
        while (index != NULL && PyDict_Next(st->sinks, &pos, &id, &policy_dict)) {
            Py_ssize_t kpos = 0;
            PyObject *key, *value;
            while (PyDict_Check(policy_dict) &&
                   PyDict_Next(policy_dict, &kpos, &key, &value) && n < cap) {
                index[n].kind = (int)PyLong_AsLong(PyTuple_GET_ITEM(key, 0));
                index[n].impl = (uintptr_t)PyLong_AsVoidPtr(PyTuple_GET_ITEM(key, 1));
                n++;
            }
        }
    }
    PyMem_RawFree(st->sink_index);
    st->sink_index = index;
    st->sink_index_len = index != NULL ? n : 0;
    st->default_write_active = PyDict_GET_SIZE(st->default_write_sinks) > 0;
    if (index == NULL && cap > 0) {
        st->sink_index_len = -1;
    }
    set_call_hook(st, st->sink_index_len != 0 || st->default_write_active);
    PyErr_Clear();
}

static int
sink_index_hit(const taint_state *st, call_ident id)
{
    if (st->sink_index_len < 0) {
        return 1;
    }
    for (Py_ssize_t i = 0; i < st->sink_index_len; i++) {
        if (st->sink_index[i].kind == id.kind && st->sink_index[i].impl == id.impl) {
            return 1;
        }
    }
    return 0;
}

static int
callable_name_is(PyObject *func, const char *name)
{
    if (PyMethod_Check(func)) {
        func = PyMethod_GET_FUNCTION(func);
    }
    if (PyFunction_Check(func)) {
        PyObject *n = ((PyFunctionObject *)func)->func_name;
        return n != NULL && PyUnicode_Check(n) &&
               PyUnicode_CompareWithASCIIString(n, name) == 0;
    }
    if (PyCFunction_Check(func)) {
        return strcmp(((PyCFunctionObject *)func)->m_ml->ml_name, name) == 0;
    }
    if (Py_IS_TYPE(func, &PyMethodDescr_Type)) {
        return strcmp(((PyMethodDescrObject *)func)->d_method->ml_name, name) == 0;
    }
    return 0;
}

static int
default_write_sink_name(PyObject *func)
{
    if (PyMethod_Check(func)) {
        return 0;
    }
    return callable_name_is(func, "write") || callable_name_is(func, "writelines") ||
           (PyCFunction_Check(func) && callable_name_is(func, "print"));
}

static int
register_funcs_from_seq(PyObject *seq, PyObject *policy_map,
                        Py_ssize_t taint_id, const char *role)
{
    PyObject *fast;
    PyObject *policy_dict;
    if (seq == NULL || Py_IsNone(seq)) {
        return 0;
    }

    fast = PySequence_Fast(
        seq,
        role && *role ? "ANOTA_TAINT: expected a sequence for argument"
                      : "ANOTA_TAINT: bad sequence");
    if (fast == NULL) {
        return -1;
    }

    policy_dict = ensure_policy_dict(policy_map, taint_id);
    if (policy_dict == NULL) {
        Py_DECREF(fast);
        return -1;
    }
    Py_INCREF(policy_dict);

    for (Py_ssize_t i = 0; i < PySequence_Fast_GET_SIZE(fast); i++) {
        PyObject *func = PySequence_Fast_GET_ITEM(fast, i);
        if (!PyCallable_Check(func)) {
            Py_DECREF(policy_dict);
            Py_DECREF(fast);
            PyErr_Format(PyExc_TypeError,
                         "ANOTA_TAINT: %s entry at index %zd is not callable",
                         role ? role : "list", i);
            return -1;
        }
        Py_INCREF(func);
        call_ident id = callable_identity(func);
        PyObject *key = identity_key(id.kind, id.impl, id.recv);
        if (key == NULL || PyDict_SetItem(policy_dict, key, func) < 0) {
            Py_XDECREF(key);
            Py_DECREF(func);
            Py_DECREF(policy_dict);
            Py_DECREF(fast);
            return -1;
        }
        Py_DECREF(key);
        Py_DECREF(func);
    }

    Py_DECREF(policy_dict);
    Py_DECREF(fast);
    return 0;
}

static int
is_sink_for_taint_id(Py_ssize_t taint_id, PyObject *func, call_ident id)
{
    taint_state *st = cur_state();
    if (st == NULL) {
        return 0;
    }
    int rc = policy_identity_match(st->sinks, taint_id, id);
    if (rc != 0) {
        return rc;
    }
    rc = has_default_write_sink(taint_id);
    if (rc <= 0) {
        return rc;
    }
    return default_write_sink_name(func);
}

static int
is_sanitizer_for_taint_id(Py_ssize_t taint_id, call_ident id)
{
    taint_state *st = cur_state();
    return st != NULL ? policy_identity_match(st->sanitizers, taint_id, id) : 0;
}

static int
add_taint_id_to_set(PyObject *ids, Py_ssize_t id)
{
    taint_state *st = cur_state();
    for (Py_ssize_t i = 0; ; i++) {
        label_rec *r = reg_get(id);
        if (r == NULL || i >= r->n) {
            return 0;
        }
        if (origin_active_here(r->origins[i], st)) {
            PyObject *origin = PyLong_FromSsize_t(r->origins[i]);
            if (origin == NULL || PySet_Add(ids, origin) < 0) {
                Py_XDECREF(origin);
                return -1;
            }
            Py_DECREF(origin);
        }
    }
}

static int
add_object_taint_to_set(PyObject *taint_ids, PyObject *obj)
{
    return add_taint_id_to_set(taint_ids, get_taint_id(obj));
}

static int
report_sink_violation(PyObject *func, PyObject *arg, PyObject *key, PyObject *origin)
{
    char object_text[512], sink_text[512], key_text[320];
    char detail[1024], human[1024], policy[64];
    _PyAnotaReport_DescribeObject(arg, object_text, sizeof(object_text));
    _PyAnotaReport_DescribeCallable(func, sink_text, sizeof(sink_text));
    if (key != NULL) {
        _PyAnotaReport_DescribeSelector(key, key_text, sizeof(key_text));
    }
    PyOS_snprintf(detail, sizeof(detail), "passed to sink %s%s%s", sink_text,
                  key ? " via keyword argument " : "", key ? key_text : "");
    PyOS_snprintf(human, sizeof(human), "tainted object %s %s", object_text, detail);
    PyOS_snprintf(policy, sizeof(policy), "ANOTA_TAINT source #%zd",
                  origin ? PyLong_AsSsize_t(origin) : (Py_ssize_t)-1);
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_TAINT,
        .op = "sink-call",
        .target = object_text,
        .detail = detail,
        .policy = policy,
        .message = human,
        .exc_message = "ANOTA_TAINT sink violation",
    };
    return _PyAnotaReport_Violation(&report);
}

typedef struct {
    PyObject *obj;
    Py_ssize_t pos;
    PyObject *pending;
} walk_frame;

static int
walk_container(PyObject *obj)
{
    return PyList_Check(obj) || PyTuple_Check(obj) || PyDict_Check(obj) ||
           PyAnySet_Check(obj);
}

static PyObject *
walk_next_child(walk_frame *f)
{
    PyObject *obj = f->obj;
    if (PyList_Check(obj)) {
        return f->pos < PyList_GET_SIZE(obj) ? PyList_GET_ITEM(obj, f->pos++) : NULL;
    }
    if (PyTuple_Check(obj)) {
        return f->pos < PyTuple_GET_SIZE(obj) ? PyTuple_GET_ITEM(obj, f->pos++) : NULL;
    }
    if (PyDict_Check(obj)) {
        PyObject *k, *v;
        if (f->pending != NULL) {
            v = f->pending;
            f->pending = NULL;
            return v;
        }
        if (!PyDict_Next(obj, &f->pos, &k, &v)) {
            return NULL;
        }
        f->pending = v;
        return k;
    }
    {
        PyObject *item;
        Py_hash_t hash;
        return _PySet_NextEntry(obj, &f->pos, &item, &hash) ? item : NULL;
    }
}

static int
walk_examine(PyObject *obj, PyObject *ids, PyObject *seen, Py_ssize_t *budget)
{
    if (--*budget < 0) {
        walk_incomplete = 1;
        return 0;
    }
    walk_nodes++;
    PyObject *key = PyLong_FromVoidPtr(obj);
    if (key == NULL) {
        return -1;
    }
    int visited = PySet_Contains(seen, key);
    if (visited != 0) {
        Py_DECREF(key);
        return visited < 0 ? -1 : 0;
    }
    int rc = PySet_Add(seen, key);
    Py_DECREF(key);
    if (rc < 0 || add_object_taint_to_set(ids, obj) < 0) {
        return -1;
    }
    return 1;
}

typedef struct {
    PyObject **items;
    Py_ssize_t n, cap;
} walk_list;

static int native_type(PyTypeObject *t);

static int
field_walkable(PyObject *obj)
{
    PyTypeObject *t = Py_TYPE(obj);
    if (!(t->tp_flags & Py_TPFLAGS_HEAPTYPE) || PyType_Check(obj) || PyModule_Check(obj) ||
        PyFunction_Check(obj) || PyCode_Check(obj) || PyFrame_Check(obj)) {
        return 0;
    }
    return !native_type(t);
}

static int
walk_list_add(walk_list *list, PyObject *obj)
{
    if (list->n == list->cap) {
        Py_ssize_t cap = list->cap ? list->cap * 2 : 16;
        PyObject **grown = PyMem_Realloc(list->items, sizeof(PyObject *) * (size_t)cap);
        if (grown == NULL) {
            PyErr_NoMemory();
            return -1;
        }
        list->items = grown;
        list->cap = cap;
    }
    list->items[list->n++] = obj;
    return 0;
}

static int
collect_object(PyObject *root, PyObject *ids, PyObject *seen, Py_ssize_t *pbudget,
               walk_list *found)
{
    Py_ssize_t budget = *pbudget;
    Py_ssize_t cap = 16, top = 0;
    walk_frame *stack;
    int rc;

    if (root == NULL) {
        return 0;
    }
    rc = walk_examine(root, ids, seen, &budget);
    *pbudget = budget;
    if (rc > 0 && found != NULL && field_walkable(root) && walk_list_add(found, root) < 0) {
        return -1;
    }
    if (rc <= 0 || !walk_container(root)) {
        return rc < 0 ? -1 : 0;
    }
    stack = PyMem_Malloc(sizeof(walk_frame) * (size_t)cap);
    if (stack == NULL) {
        PyErr_NoMemory();
        return -1;
    }
    stack[top++] = (walk_frame){root, 0, NULL};
    rc = 0;
    while (top > 0 && rc == 0 && budget >= 0) {
        PyObject *child = walk_next_child(&stack[top - 1]);
        if (child == NULL) {
            top--;
            continue;
        }
        int fresh = walk_examine(child, ids, seen, &budget);
        if (fresh < 0) {
            rc = -1;
            break;
        }
        if (fresh > 0 && found != NULL && field_walkable(child) &&
            walk_list_add(found, child) < 0) {
            rc = -1;
            break;
        }
        if (fresh == 0 || !walk_container(child)) {
            continue;
        }
        if (top == cap) {
            walk_frame *grown = PyMem_Realloc(stack, sizeof(walk_frame) * (size_t)cap * 2);
            if (grown == NULL) {
                PyErr_NoMemory();
                rc = -1;
                break;
            }
            stack = grown;
            cap *= 2;
        }
        stack[top++] = (walk_frame){child, 0, NULL};
    }
    PyMem_Free(stack);
    *pbudget = budget;
    return rc;
}

static int
collect_deep(PyObject *ids, PyObject *obj)
{
    Py_ssize_t budget = taint_walk_limit();
    PyObject *seen = PySet_New(NULL);
    if (!seen) return -1;
    int rc = collect_object(obj, ids, seen, &budget, NULL);
    Py_DECREF(seen);
    return rc;
}

#define FIELD_DEPTH_DEFAULT 2
static int field_depth = -1;

static int
taint_field_depth(void)
{
    if (field_depth < 0) {
        const char *v = getenv("ANOTA_TAINT_FIELD_DEPTH");
        field_depth = FIELD_DEPTH_DEFAULT;
        if (v != NULL && v[0] != '\0') {
            char *end = NULL;
            long n;
            errno = 0;
            n = strtol(v, &end, 10);
            if (errno == 0 && end != v && *end == '\0' && v[0] >= '0' && v[0] <= '9' &&
                n >= 0 && n <= 1000) {
                field_depth = (int)n;
            }
            else {
                char line[160] = "ANOTA: ignoring ANOTA_TAINT_FIELD_DEPTH=";
                size_t len = strlen(line);
                for (size_t i = 0; v[i] != '\0' && i < 32 && len + 1 < sizeof(line); i++) {
                    unsigned char c = (unsigned char)v[i];
                    line[len++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
                }
                line[len] = '\0';
                PyOS_snprintf(line + len, sizeof(line) - len,
                              "%s (expected an integer 0..1000); using %d",
                              strlen(v) > 32 ? "..." : "", FIELD_DEPTH_DEFAULT);
                _PyAnotaReport_Diagnostic(line);
            }
        }
    }
    return field_depth;
}

typedef struct {
    PyObject *obj;
    PyTypeObject *type;
    Py_ssize_t pos;
} field_iter;

static PyObject *
field_next(field_iter *it)
{
    if (it->pos < 0) {
        PyObject **dictptr = _PyObject_GetDictPtr(it->obj);
        it->pos = 0;
        if (dictptr != NULL && *dictptr != NULL) {
            return *dictptr;
        }
    }
    for (; it->type != NULL; it->type = it->type->tp_base, it->pos = 0) {
        PyTypeObject *t = it->type;
        PyMemberDef *members = t->tp_members;
        if (!(t->tp_flags & Py_TPFLAGS_HEAPTYPE) || members == NULL || native_type(t)) {
            continue;
        }
        while (members[it->pos].name != NULL) {
            PyMemberDef *m = &members[it->pos++];
            if (m->type == T_OBJECT_EX && m->offset >= (Py_ssize_t)sizeof(PyObject) &&
                m->offset + (Py_ssize_t)sizeof(PyObject *) <= t->tp_basicsize) {
                PyObject *value = *(PyObject **)((char *)it->obj + m->offset);
                if (value != NULL) {
                    return value;
                }
            }
        }
    }
    return NULL;
}

static int
collect_fields(walk_list *found, PyObject *ids, PyObject *seen, Py_ssize_t *budget,
               int depth)
{
    walk_list next = {NULL, 0, 0};
    int rc = 0;
    for (int level = 1; level <= depth && found->n > 0 && rc == 0 && *budget >= 0; level++) {
        walk_list *out = level < depth ? &next : NULL;
        for (Py_ssize_t i = 0; i < found->n && rc == 0 && *budget >= 0; i++) {
            field_iter it = {found->items[i], Py_TYPE(found->items[i]), -1};
            PyObject *value;
            while (rc == 0 && *budget >= 0 && (value = field_next(&it)) != NULL) {
                rc = collect_object(value, ids, seen, budget, out);
            }
        }
        PyMem_Free(found->items);
        *found = next;
        next = (walk_list){NULL, 0, 0};
    }
    PyMem_Free(found->items);
    *found = (walk_list){NULL, 0, 0};
    PyMem_Free(next.items);
    return rc;
}

static int
collect_sink(PyObject *ids, PyObject *obj, PyObject *field_ids)
{
    int depth = taint_field_depth();
    if (depth == 0 || obj == NULL) {
        return collect_deep(ids, obj);
    }
    Py_ssize_t budget = taint_walk_limit();
    walk_list found = {NULL, 0, 0};
    PyObject *seen = PySet_New(NULL);
    if (!seen) return -1;
    int rc = collect_object(obj, ids, seen, &budget, NULL);
    if (rc == 0 && budget >= 0 && field_walkable(obj)) {
        rc = walk_list_add(&found, obj);
        if (rc == 0) {
            rc = collect_fields(&found, field_ids != NULL ? field_ids : ids, seen,
                                &budget, depth);
        }
    }
    PyMem_Free(found.items);
    Py_DECREF(seen);
    return rc;
}

static int sink_check_arg(PyObject *func, call_ident id, PyObject *arg, PyObject *key,
                          int containers);

static int
explicit_sink_hit(call_ident id)
{
    taint_state *st = cur_state();
    return st != NULL && sink_index_hit(st, id);
}

static int
check_arg_taint_id(PyObject *func, call_ident id, PyObject *arg, PyObject *key,
                   PyObject *ids)
{
    PyObject *sources = PySet_New(NULL);
    if (!sources) return -1;
    walk_incomplete = 0;
    int rc = collect_deep(sources, arg);
    Py_ssize_t pos = 0;
    PyObject *origin;
    Py_hash_t hash;
    int reported = 0;
    int check_sinks = !entry_checked_callable(func);
    if (rc == 0 && walk_incomplete) {
        rc = add_all_active_origins(sources, check_sinks ? "sink-call" : "propagation",
                                    "argument of a call");
    }
    while (rc == 0 && _PySet_NextEntry(sources, &pos, &origin, &hash)) {
        int sink = check_sinks ?
            is_sink_for_taint_id(PyLong_AsSsize_t(origin), func, id) : 0;
        if (sink < 0) rc = -1;
        else if (sink && !reported) {
            reported = 1;
            rc = report_sink_violation(func, arg, key, origin);
            if (rc == 0) rc = PySet_Add(ids, origin);
        }
        else rc = PySet_Add(ids, origin);
    }
    Py_DECREF(sources);
    if (rc == 0 && check_sinks && !reported && !walk_incomplete && taint_field_depth() > 0 &&
        explicit_sink_hit(id)) {
        rc = sink_check_arg(func, id, arg, key, 0);
    }
    return rc;
}

static int
check_arg_taint(PyObject *func, PyObject *arg, PyObject *key, PyObject *ids)
{
    return check_arg_taint_id(func, callable_identity(func), arg, key, ids);
}

static int
check_arg_own(PyObject *func, call_ident id, PyObject *arg, PyObject *key,
              PyObject *ids)
{
    if (!entry_checked_callable(func)) {
        PyObject *scratch = PySet_New(NULL);
        int rc = scratch == NULL ? -1 :
                 check_arg_taint_id(func, id, arg, key, scratch);
        Py_XDECREF(scratch);
        if (rc < 0) {
            return -1;
        }
    }
    return ids == NULL ? 0 : add_object_taint_to_set(ids, arg);
}

static PyObject *build_source_tuple(PyObject *taint_ids);
static int apply_sources_to_target(PyObject *target, PyObject *sources);

static int
apply_id_set(PyObject *target, PyObject *ids)
{
    PyObject *sources;
    int rc;
    if (PySet_GET_SIZE(ids) == 0) {
        Py_DECREF(ids);
        return 0;
    }
    if (add_object_taint_to_set(ids, target) < 0) {
        Py_DECREF(ids);
        return -1;
    }
    sources = build_source_tuple(ids);
    if (sources == NULL) {
        return -1;
    }
    rc = apply_sources_to_target(target, sources);
    Py_DECREF(sources);
    return rc;
}

static int
plain_sequence(PyObject *obj)
{
    return (PyList_Check(obj) && Py_TYPE(obj)->tp_iter == PyList_Type.tp_iter) ||
           (PyTuple_Check(obj) && Py_TYPE(obj)->tp_iter == PyTuple_Type.tp_iter);
}

static int
label_pair_items(PyObject *arg, PyObject *ids)
{
    int rc = 0;
    if (!plain_sequence(arg)) {
        return 0;
    }
    Py_INCREF(arg);
    for (Py_ssize_t i = 0; rc == 0 && i < PySequence_Fast_GET_SIZE(arg); i++) {
        PyObject *pair = PySequence_Fast_GET_ITEM(arg, i);
        if (!plain_sequence(pair) || PySequence_Fast_GET_SIZE(pair) != 2 ||
            _PyAnotaLabel_Get(pair) == 0) {
            continue;
        }
        Py_INCREF(pair);
        for (Py_ssize_t k = 0; rc == 0 && k < 2 && k < PySequence_Fast_GET_SIZE(pair); k++) {
            PyObject *item = PySequence_Fast_GET_ITEM(pair, k), *set, *sources;
            Py_INCREF(item);
            if (is_shared_object(item)) {
                if (ids != NULL && add_object_taint_to_set(ids, pair) < 0) {
                    rc = -1;
                }
                Py_DECREF(item);
                continue;
            }
            set = PySet_New(NULL);
            if (set == NULL || add_object_taint_to_set(set, pair) < 0 ||
                add_object_taint_to_set(set, item) < 0) {
                Py_XDECREF(set);
                rc = -1;
            }
            else {
                sources = build_source_tuple(set);
                rc = sources == NULL ? -1 : apply_sources_to_target(item, sources);
                Py_XDECREF(sources);
            }
            Py_DECREF(item);
        }
        Py_DECREF(pair);
    }
    Py_DECREF(arg);
    return rc;
}

static call_ident
call_site_identity(PyObject *func, PyObject *const *args, Py_ssize_t nargs,
                   PyObject *kwnames, PyObject *kwdict)
{
    call_ident id = callable_identity(func);
    if (id.recv == 0 && id.kind != IDENT_OBJECT) {
        id.recv = call_receiver(func, args, nargs, kwnames, kwdict);
    }
    return id;
}

static int
add_callable_source_origins(PyObject *ids, PyObject *obj)
{
    taint_state *st = cur_state();
    Py_ssize_t label = get_taint_id(obj);
    for (Py_ssize_t i = 0; ; i++) {
        label_rec *r = reg_get(label);
        if (r == NULL || i >= r->n) {
            return 0;
        }
        Py_ssize_t origin = r->origins[i];
        label_rec *o = reg_get(origin);
        if (o != NULL && o->callable_src && o->src_obj == (uintptr_t)obj &&
            origin_active_here(origin, st)) {
            PyObject *key = PyLong_FromSsize_t(origin);
            if (key == NULL || PySet_Add(ids, key) < 0) {
                Py_XDECREF(key);
                return -1;
            }
            Py_DECREF(key);
        }
    }
}

static int
append_callable_taint_mode(PyObject *func, PyObject *ids, int summary)
{
    int own_only = summary != SUMMARY_DEEP;
    if (summary == SUMMARY_PYTHON) {
        return add_callable_source_origins(ids, func) < 0 ||
               (PyMethod_Check(func) &&
                add_callable_source_origins(ids, PyMethod_GET_FUNCTION(func)) < 0) ? -1 : 0;
    }
    if (add_object_taint_to_set(ids, func) < 0) return -1;
    PyObject *owner = PyCFunction_Check(func) ? PyCFunction_GET_SELF(func) :
                      PyMethod_Check(func) ? PyMethod_GET_SELF(func) : NULL;
    PyObject *descr;
    if (owner == NULL) {
        (void)_PyAnota_MethodWrapperParts(func, &descr, &owner);
    }
    if (owner && !(PyCFunction_Check(func) && is_module_function(func)) &&
        !(PyModule_Check(owner) && !PyCFunction_Check(func))) {
        return own_only ? check_arg_own(func, callable_identity(func), owner, NULL, ids)
                        : check_arg_taint(func, owner, NULL, ids);
    }
    return 0;
}

static int apply_sources_impl(PyObject *target, PyObject *sources);

static int
apply_sources_to_target(PyObject *target, PyObject *sources)
{
    if (!target || !sources) return 0;
    if (is_shared_object(target))
        return 0;
    if (empty_value(target) && _PyAnotaLabel_Get(target) == 0)
        return 0;
    return apply_sources_impl(target, sources);
}

static int
compare_ids(const void *a, const void *b)
{
    Py_ssize_t x = *(const Py_ssize_t *)a, y = *(const Py_ssize_t *)b;
    return x < y ? -1 : x > y;
}

static int
append_origins(Py_ssize_t label, int (*pick)(Py_ssize_t, const taint_state *),
               const taint_state *st, Py_ssize_t **buf, Py_ssize_t *n, Py_ssize_t *cap)
{
    label_rec *r = reg_get(label);
    if (r == NULL) {
        return 0;
    }
    for (Py_ssize_t i = 0; i < r->n; i++) {
        if (!pick(r->origins[i], st)) {
            continue;
        }
        if (*n == *cap) {
            Py_ssize_t ncap = *cap ? *cap * 2 : 16;
            Py_ssize_t *nbuf =
                ((size_t)ncap > PY_SSIZE_T_MAX / sizeof(Py_ssize_t) ||
                 _PyAnotaLabel_FaultInjected(_PyAnotaLabel_FAULT_REGISTRY)) ? NULL :
                PyMem_RawRealloc(*buf, (size_t)ncap * sizeof(Py_ssize_t));
            if (nbuf == NULL) {
                PyErr_NoMemory();
                return -1;
            }
            *buf = nbuf;
            *cap = ncap;
        }
        (*buf)[(*n)++] = r->origins[i];
    }
    return 0;
}

static int
origin_active_elsewhere(Py_ssize_t origin, const taint_state *st)
{
    label_rec *o = reg_get(origin);
    return o != NULL && o->active && (st == NULL || o->owner != st->interp_id);
}

static int
apply_sources_impl(PyObject *target, PyObject *sources)
{
    taint_state *st = cur_state();
    Py_ssize_t *buf = NULL, n = 0, cap = 0, k = 0, label;
    int rc = -1;
    for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(sources); i++) {
        Py_ssize_t id = PyLong_AsSsize_t(PyTuple_GET_ITEM(sources, i));
        if (id == -1 && PyErr_Occurred()) {
            goto done;
        }
        if (append_origins(id, origin_active_here, st, &buf, &n, &cap) < 0) {
            goto done;
        }
    }
    if (append_origins(_PyAnotaLabel_Get(target), origin_active_elsewhere, st,
                       &buf, &n, &cap) < 0) {
        goto done;
    }
    if (n == 0) {
        _PyAnotaLabel_Clear(target);
        rc = 0;
        goto done;
    }
    qsort(buf, (size_t)n, sizeof(Py_ssize_t), compare_ids);
    for (Py_ssize_t i = 0; i < n; i++) {
        if (k == 0 || buf[k - 1] != buf[i]) {
            buf[k++] = buf[i];
        }
    }
    label = reg_label_for(buf, k);
    if (label >= 0) {
        rc = _PyAnotaLabel_Set(target, label);
    }
 done:
    PyMem_RawFree(buf);
    return rc;
}

#ifdef ANOTA_COPY_ALIASED
static int labelling_borrowed_target = 0;

static int
is_aliased_clean_value(PyObject *obj)
{
    return !labelling_borrowed_target && Py_REFCNT(obj) > 1 &&
           _PyAnotaLabel_Get(obj) == 0 &&
           (PyUnicode_CheckExact(obj) || PyBytes_CheckExact(obj) ||
            PyLong_CheckExact(obj));
}
#  define BORROWED_TARGET_BEGIN() (labelling_borrowed_target++)
#  define BORROWED_TARGET_END() (labelling_borrowed_target--)
#else
#  define is_aliased_clean_value(obj) 0
#  define BORROWED_TARGET_BEGIN() ((void)0)
#  define BORROWED_TARGET_END() ((void)0)
#endif

static int
apply_sources_to_target_ref(PyObject **ptarget, PyObject *sources)
{
    PyObject *target = *ptarget;
    if (target == NULL || sources == NULL) return 0;
    if (PyTuple_GET_SIZE(sources) > 0 &&
        (is_shared_object(target) || is_aliased_clean_value(target))) {
        PyObject *ids = PySet_New(NULL);
        int active = 0;
        if (ids == NULL) return -1;
        for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(sources) && active == 0; i++) {
            if (add_taint_id_to_set(ids, PyLong_AsSsize_t(PyTuple_GET_ITEM(sources, i))) < 0) {
                Py_DECREF(ids);
                return -1;
            }
            active = PySet_GET_SIZE(ids) > 0;
        }
        Py_DECREF(ids);
        if (!active) return 0;
        PyObject *copy = fresh_copy(target);
        if (copy == NULL) {
            return PyErr_Occurred() ? -1 : 0;
        }
        Py_SETREF(*ptarget, copy);
        target = copy;
    }
    return apply_sources_to_target(target, sources);
}

static PyObject *
build_source_tuple(PyObject *taint_ids)
{
    PyObject *tuple;

    tuple = PySequence_Tuple(taint_ids);
    Py_DECREF(taint_ids);
    return tuple;
}

static PyObject *
collect_vectorcall_sources(PyObject *func,
                           PyObject *const *stack,
                           Py_ssize_t nargs,
                           PyObject *kwnames,
                           PyObject **phandle)
{
    PyObject *taint_ids;
    Py_ssize_t nkw = kwnames ? PyTuple_GET_SIZE(kwnames) : 0;
    call_ident id = call_site_identity(func, stack, nargs, kwnames, NULL);

    if (!taint_implicit() &&
        fill_container_labels(func, stack, nargs, stack + nargs, nkw, NULL) < 0) {
        return NULL;
    }
    if (!taint_implicit() &&
        (container_mutator(func, stack, nargs) ||
         (untainted_result_callable(func) && entry_checked_callable(func)))) {
        return callable_own_sources(func);
    }

    taint_ids = PySet_New(NULL);
    if (taint_ids == NULL) {
        return NULL;
    }

    if (!taint_implicit() && nkw == 0 && getattr_callable(func)) {
        if (add_object_taint_to_set(taint_ids, func) < 0 ||
            (nargs > 1 && check_arg_taint_id(func, id, stack[1], NULL, taint_ids) < 0) ||
            (nargs > 1 && native_getter(stack[0], stack[1]) &&
             add_object_taint_to_set(taint_ids, stack[0]) < 0)) {
            Py_DECREF(taint_ids);
            return NULL;
        }
        return build_source_tuple(taint_ids);
    }
    PyObject *lookup = (taint_implicit() || nkw > 0) ? NULL :
                       lookup_container(func, stack, nargs);
    if (lookup != NULL) {
        if (collect_lookup_sources(func, id, lookup, stack, nargs, taint_ids) < 0) {
            Py_DECREF(taint_ids);
            return NULL;
        }
        return build_source_tuple(taint_ids);
    }
    int summary = taint_implicit() ? SUMMARY_DEEP : call_summary(func, stack, nargs);
    int own = summary != SUMMARY_DEEP;
    if (append_callable_taint_mode(func, taint_ids, summary) < 0) {
        Py_DECREF(taint_ids);
        return NULL;
    }

    for (Py_ssize_t i = 0; i < nargs + nkw; i++) {
        PyObject *key = i < nargs ? NULL : PyTuple_GET_ITEM(kwnames, i - nargs);
        int rc;
        if (!own) {
            rc = check_arg_taint_id(func, id, stack[i], key, taint_ids);
        }
        else if (summary == SUMMARY_PYTHON ||
                 (key != NULL && summary == SUMMARY_ENTRIES_KW)) {
            rc = check_arg_own(func, id, stack[i], key, NULL);
        }
        else {
            rc = check_arg_own(func, id, stack[i], key, taint_ids);
        }
        if (rc < 0) {
            Py_DECREF(taint_ids);
            return NULL;
        }
    }
    if ((summary == SUMMARY_ENTRIES || summary == SUMMARY_ENTRIES_KW) && nargs >= 1 &&
        PyType_Check(func) && PyType_IsSubtype((PyTypeObject *)func, &PyDict_Type) &&
        label_pair_items(stack[0], taint_ids) < 0) {
        Py_DECREF(taint_ids);
        return NULL;
    }
    if (summary == SUMMARY_DEEP && !taint_implicit() && PySet_GET_SIZE(taint_ids) > 0) {
        PyObject *h = handle_call_sources(func, stack, nargs, stack + nargs, nkw, NULL);
        *phandle = h == NULL ? NULL : build_source_tuple(h);
        if (*phandle == NULL) {
            Py_DECREF(taint_ids);
            return NULL;
        }
    }

    return build_source_tuple(taint_ids);
}

static PyObject *
collect_tupledict_sources(PyObject *func,
                          PyObject *args_tuple,
                          PyObject *kwargs_dict,
                          PyObject **phandle)
{
    PyObject *taint_ids;
    Py_ssize_t nargs;
    if (!taint_implicit() &&
        fill_container_labels(func, args_tuple ? &PyTuple_GET_ITEM(args_tuple, 0) : NULL,
                              args_tuple ? PyTuple_GET_SIZE(args_tuple) : 0,
                              NULL, 0, kwargs_dict) < 0) {
        return NULL;
    }
    if (!taint_implicit() &&
        (container_mutator(func, args_tuple ? &PyTuple_GET_ITEM(args_tuple, 0) : NULL,
                           args_tuple ? PyTuple_GET_SIZE(args_tuple) : 0) ||
         (untainted_result_callable(func) && entry_checked_callable(func)))) {
        return callable_own_sources(func);
    }
    call_ident id = call_site_identity(
        func, args_tuple ? &PyTuple_GET_ITEM(args_tuple, 0) : NULL,
        args_tuple ? PyTuple_GET_SIZE(args_tuple) : 0, NULL, kwargs_dict);

    taint_ids = PySet_New(NULL);
    if (taint_ids == NULL) {
        return NULL;
    }

    if (!taint_implicit() && getattr_callable(func) &&
        (kwargs_dict == NULL || PyDict_GET_SIZE(kwargs_dict) == 0)) {
        if (add_object_taint_to_set(taint_ids, func) < 0 ||
            (args_tuple != NULL && PyTuple_GET_SIZE(args_tuple) > 1 &&
             (check_arg_taint_id(func, id, PyTuple_GET_ITEM(args_tuple, 1), NULL,
                                 taint_ids) < 0 ||
              (native_getter(PyTuple_GET_ITEM(args_tuple, 0), PyTuple_GET_ITEM(args_tuple, 1)) &&
               add_object_taint_to_set(taint_ids, PyTuple_GET_ITEM(args_tuple, 0)) < 0)))) {
            Py_DECREF(taint_ids);
            return NULL;
        }
        return build_source_tuple(taint_ids);
    }
    PyObject *lookup = (taint_implicit() || args_tuple == NULL ||
                        (kwargs_dict != NULL && PyDict_GET_SIZE(kwargs_dict) > 0)) ? NULL :
        lookup_container(func, &PyTuple_GET_ITEM(args_tuple, 0), PyTuple_GET_SIZE(args_tuple));
    if (lookup != NULL) {
        if (collect_lookup_sources(func, id, lookup, &PyTuple_GET_ITEM(args_tuple, 0),
                                   PyTuple_GET_SIZE(args_tuple), taint_ids) < 0) {
            Py_DECREF(taint_ids);
            return NULL;
        }
        return build_source_tuple(taint_ids);
    }

    int summary = taint_implicit() ? SUMMARY_DEEP :
        call_summary(func, args_tuple ? &PyTuple_GET_ITEM(args_tuple, 0) : NULL,
                     args_tuple ? PyTuple_GET_SIZE(args_tuple) : 0);
    int own = summary != SUMMARY_DEEP;
    PyObject *argids = summary == SUMMARY_PYTHON ? NULL : taint_ids;
    if (append_callable_taint_mode(func, taint_ids, summary) < 0) {
        Py_DECREF(taint_ids);
        return NULL;
    }

    if (args_tuple != NULL) {
        nargs = PyTuple_GET_SIZE(args_tuple);
        for (Py_ssize_t i = 0; i < nargs; i++) {
            PyObject *arg = PyTuple_GET_ITEM(args_tuple, i);
            if ((own ? check_arg_own(func, id, arg, NULL, argids)
                     : check_arg_taint_id(func, id, arg, NULL, taint_ids)) < 0) {
                Py_DECREF(taint_ids);
                return NULL;
            }
        }
    }

    if (kwargs_dict != NULL) {
        PyObject *key;
        PyObject *value;
        Py_ssize_t pos = 0;
        while (PyDict_Next(kwargs_dict, &pos, &key, &value)) {
            int rc = !own ? check_arg_taint_id(func, id, value, key, taint_ids) :
                     check_arg_own(func, id, value, key,
                                   summary == SUMMARY_ENTRIES_KW ? NULL : argids);
            if (rc < 0) {
                Py_DECREF(taint_ids);
                return NULL;
            }
        }
    }
    if ((summary == SUMMARY_ENTRIES || summary == SUMMARY_ENTRIES_KW) &&
        args_tuple != NULL && PyTuple_GET_SIZE(args_tuple) >= 1 &&
        PyType_Check(func) && PyType_IsSubtype((PyTypeObject *)func, &PyDict_Type) &&
        label_pair_items(PyTuple_GET_ITEM(args_tuple, 0), taint_ids) < 0) {
        Py_DECREF(taint_ids);
        return NULL;
    }
    if (summary == SUMMARY_DEEP && !taint_implicit() && PySet_GET_SIZE(taint_ids) > 0) {
        PyObject *h = handle_call_sources(
            func, args_tuple ? &PyTuple_GET_ITEM(args_tuple, 0) : NULL,
            args_tuple ? PyTuple_GET_SIZE(args_tuple) : 0, NULL, 0, kwargs_dict);
        *phandle = h == NULL ? NULL : build_source_tuple(h);
        if (*phandle == NULL) {
            Py_DECREF(taint_ids);
            return NULL;
        }
    }

    return build_source_tuple(taint_ids);
}

static PyObject *
filter_sanitized_sources(PyObject *func, PyObject *taint_sources, uintptr_t recv_hint)
{
    PyObject *survivors;
    Py_ssize_t n;
    call_ident id = callable_identity(func);
    if (id.recv == 0 && id.kind != IDENT_OBJECT) {
        id.recv = recv_hint;
    }

    survivors = PySet_New(NULL);
    if (survivors == NULL) {
        return NULL;
    }

    n = PyTuple_GET_SIZE(taint_sources);
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *id_obj = PyTuple_GET_ITEM(taint_sources, i);
        Py_ssize_t taint_id = PyLong_AsSsize_t(id_obj);
        int sanitized;

        if (taint_id == -1 && PyErr_Occurred()) {
            Py_DECREF(survivors);
            return NULL;
        }
        sanitized = is_sanitizer_for_taint_id(taint_id, id);
        if (sanitized < 0) {
            Py_DECREF(survivors);
            return NULL;
        }
        if (!sanitized && PySet_Add(survivors, id_obj) < 0) {
            Py_DECREF(survivors);
            return NULL;
        }
    }

    return build_source_tuple(survivors);
}

static PyObject *
fresh_value_copy(PyObject *obj)
{
    return fresh_copy(obj);
}

static int
own_label_sanitized(PyObject *obj, PyObject *survivors)
{
    PyObject *own = PySet_New(NULL);
    PyObject *origin;
    Py_ssize_t pos = 0;
    Py_hash_t hash;
    int rc = 0;
    if (own == NULL || add_object_taint_to_set(own, obj) < 0) {
        Py_XDECREF(own);
        return -1;
    }
    while (rc == 0 && _PySet_NextEntry(own, &pos, &origin, &hash)) {
        int kept = PySequence_Contains(survivors, origin);
        rc = kept < 0 ? -1 : !kept;
    }
    Py_DECREF(own);
    return rc;
}

static PyObject *
callable_own_sources(PyObject *func)
{
    PyObject *ids = PySet_New(NULL);
    if (ids == NULL || add_object_taint_to_set(ids, func) < 0) {
        Py_XDECREF(ids);
        return NULL;
    }
    return build_source_tuple(ids);
}

static int
copyable_value(PyObject *obj)
{
    return (PyUnicode_CheckExact(obj) && PyUnicode_GET_LENGTH(obj) > 0) ||
           (PyBytes_CheckExact(obj) && PyBytes_GET_SIZE(obj) > 0) ||
           PyLong_CheckExact(obj);
}

static int
callable_has_active_label(PyObject *func, PyObject *survivors)
{
    PyObject *own = PySet_New(NULL);
    PyObject *origin;
    Py_ssize_t pos = 0;
    Py_hash_t hash;
    int rc = 0;
    if (own == NULL || add_object_taint_to_set(own, func) < 0) {
        Py_XDECREF(own);
        return -1;
    }
    while (rc == 0 && _PySet_NextEntry(own, &pos, &origin, &hash)) {
        label_rec *r = reg_get(PyLong_AsSsize_t(origin));
        if (r == NULL || !r->callable_src) {
            continue;
        }
        rc = PySequence_Contains(survivors, origin);
    }
    Py_DECREF(own);
    return rc;
}

static int
copy_on_sanitize(PyObject **presult, PyObject *survivors)
{
    int own = own_label_sanitized(*presult, survivors);
    if (own <= 0) {
        return own;
    }
    PyObject *copy = fresh_value_copy(*presult);
    if (copy == NULL) {
        return PyErr_Occurred() ? -1 : 0;
    }
    Py_SETREF(*presult, copy);
    return 0;
}

static int
singleton_result_callable(PyObject *func)
{
    static const char *const names[] = {
        "isinstance", "issubclass", "callable", "hasattr", NULL
    };
    if (!PyCFunction_Check(func) || !untainted_result_callable(func)) {
        return 0;
    }
    for (int i = 0; names[i] != NULL; i++) {
        if (strcmp(((PyCFunctionObject *)func)->m_ml->ml_name, names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int
builtin_function_in(PyObject *func, const char *const *names)
{
    PyObject *self;
    const char *module;
    if (!PyCFunction_Check(func)) {
        return 0;
    }
    self = PyCFunction_GET_SELF(func);
    if (self == NULL || !PyModule_Check(self)) {
        return 0;
    }
    module = PyModule_GetName(self);
    if (module == NULL) {
        PyErr_Clear();
        return 0;
    }
    if (strcmp(module, "builtins") != 0) {
        return 0;
    }
    for (int i = 0; names[i] != NULL; i++) {
        if (strcmp(((PyCFunctionObject *)func)->m_ml->ml_name, names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int
untainted_result_callable(PyObject *func)
{
    static const char *const names[] = {
        "len", "hash", "id", "isinstance", "issubclass", "callable", "hasattr",
        NULL
    };
    if (func == (PyObject *)&PyType_Type || func == (PyObject *)&PyBool_Type) {
        return 1;
    }
    return builtin_function_in(func, names);
}

static int
getattr_callable(PyObject *func)
{
    static const char *const names[] = {"getattr", NULL};
    return builtin_function_in(func, names);
}

static PyObject *
lookup_container(PyObject *func, PyObject *const *args, Py_ssize_t nargs)
{
    static const char *const names[] = {
        "get", "__getitem__", "pop", "setdefault", NULL
    };
    const char *name = NULL;
    PyObject *container = NULL;
    if (PyCFunction_Check(func)) {
        container = PyCFunction_GET_SELF(func);
        name = ((PyCFunctionObject *)func)->m_ml->ml_name;
    }
    else if (Py_IS_TYPE(func, &PyMethodDescr_Type) && nargs > 0) {
        container = args[0];
        name = ((PyMethodDescrObject *)func)->d_method->ml_name;
    }
    if (container == NULL ||
        !(PyDict_Check(container) || PyList_Check(container) ||
          PyTuple_Check(container))) {
        return NULL;
    }
    for (int i = 0; names[i] != NULL; i++) {
        if (strcmp(name, names[i]) == 0) {
            return container;
        }
    }
    return NULL;
}

static int
collect_lookup_sources(PyObject *func, call_ident id, PyObject *container,
                       PyObject *const *args, Py_ssize_t nargs, PyObject *ids)
{
    int bound = PyCFunction_Check(func);
    Py_ssize_t key_index = bound ? 0 : 1;
    if (add_object_taint_to_set(ids, func) < 0 ||
        add_object_taint_to_set(ids, container) < 0) {
        return -1;
    }
    if (key_index < nargs &&
        check_arg_taint_id(func, id, args[key_index], NULL, ids) < 0) {
        return -1;
    }
    return 0;
}

static int
container_mutator(PyObject *func, PyObject *const *args, Py_ssize_t nargs)
{
    static const char *const names[] = {
        "append", "extend", "insert", "remove", "clear", "reverse", "sort",
        "__setitem__", "__delitem__", "update", "add", "discard", NULL
    };
    const char *name = NULL;
    PyObject *container = NULL;
    if (PyCFunction_Check(func)) {
        container = PyCFunction_GET_SELF(func);
        name = ((PyCFunctionObject *)func)->m_ml->ml_name;
    }
    else if (Py_IS_TYPE(func, &PyMethodDescr_Type) && nargs > 0) {
        container = args[0];
        name = ((PyMethodDescrObject *)func)->d_method->ml_name;
    }
    if (container == NULL ||
        !(PyList_CheckExact(container) || PyDict_CheckExact(container) ||
          PyAnySet_CheckExact(container) || PyByteArray_CheckExact(container))) {
        return 0;
    }
    for (int i = 0; names[i] != NULL; i++) {
        if (strcmp(name, names[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int
entries_type(PyTypeObject *t)
{
    return PyType_IsSubtype(t, &PyDict_Type) || PyType_IsSubtype(t, &PyList_Type) ||
           PyType_IsSubtype(t, &PyTuple_Type) || PyType_IsSubtype(t, &PySet_Type) ||
           PyType_IsSubtype(t, &PyFrozenSet_Type);
}

static int
container_constructor_summary(PyTypeObject *t)
{
    static PyTypeObject *const bases[] = {
        &PyDict_Type, &PyList_Type, &PySet_Type, &PyTuple_Type, &PyFrozenSet_Type, NULL
    };
    _Py_IDENTIFIER(__init__);
    for (int i = 0; bases[i] != NULL; i++) {
        PyTypeObject *b = bases[i];
        int mutable = i < 3;
        PyObject *init;
        if (!PyType_IsSubtype(t, b)) {
            continue;
        }
        if (t->tp_new != b->tp_new) {
            return -1;
        }
        if (t->tp_init == b->tp_init) {
            return b == &PyDict_Type ? SUMMARY_ENTRIES_KW : SUMMARY_ENTRIES;
        }
        if (!mutable && t->tp_init == PyBaseObject_Type.tp_init) {
            return SUMMARY_ENTRIES;
        }
        init = _PyType_LookupId(t, &PyId___init__);
        if (init == NULL || !PyFunction_Check(init)) {
            return -1;
        }
        return mutable ? SUMMARY_PYTHON : SUMMARY_ENTRIES;
    }
    return -1;
}

static int
entries_object(PyObject *obj)
{
    return PyDict_Check(obj) || PyList_Check(obj) || PyTuple_Check(obj) ||
           PyAnySet_Check(obj);
}

static int
native_getter(PyObject *obj, PyObject *name)
{
    PyTypeObject *t = Py_TYPE(obj);
    PyObject *descr;
    if (!PyUnicode_CheckExact(name)) {
        return 0;
    }
    descr = _PyType_Lookup(t, name);
    if (descr == NULL ||
        !(Py_IS_TYPE(descr, &PyGetSetDescr_Type) || Py_IS_TYPE(descr, &PyMemberDescr_Type))) {
        return 0;
    }
    return !(PyDescr_TYPE(descr)->tp_flags & Py_TPFLAGS_HEAPTYPE);
}

static int
python_level_type(PyTypeObject *t)
{
    _Py_IDENTIFIER(__new__);
    _Py_IDENTIFIER(__init__);
    PyObject *attr;
    if (!(t->tp_flags & Py_TPFLAGS_HEAPTYPE) ||
        Py_TYPE(t)->tp_call != PyType_Type.tp_call) {
        return 0;
    }
    if (t->tp_new != PyBaseObject_Type.tp_new) {
        PyObject *fn;
        int python;
        attr = _PyType_LookupId(t, &PyId___new__);
        if (attr == NULL || !Py_IS_TYPE(attr, &PyStaticMethod_Type)) {
            return 0;
        }
        fn = PyStaticMethod_Type.tp_descr_get(attr, (PyObject *)t, (PyObject *)t);
        if (fn == NULL) {
            PyErr_Clear();
            return 0;
        }
        python = PyFunction_Check(fn);
        Py_DECREF(fn);
        if (!python) {
            return 0;
        }
    }
    if (t->tp_init != PyBaseObject_Type.tp_init) {
        attr = _PyType_LookupId(t, &PyId___init__);
        if (attr == NULL || !PyFunction_Check(attr)) {
            return 0;
        }
    }
    return 1;
}

static int
call_summary(PyObject *func, PyObject *const *args, Py_ssize_t nargs)
{
    static const char *const entry_builtins[] = {
        "sorted", "iter", "next", "min", "max", NULL
    };
    static const char *const entry_methods[] = {
        "copy", "keys", "values", "items", "__iter__", "__reversed__", NULL
    };
    const char *name = NULL;
    PyObject *self = NULL;
    if (PyFunction_Check(func) ||
        (PyMethod_Check(func) && PyFunction_Check(PyMethod_GET_FUNCTION(func)))) {
        return SUMMARY_PYTHON;
    }
    if (PyType_Check(func)) {
        PyTypeObject *t = (PyTypeObject *)func;
        if (python_level_type(t)) {
            return SUMMARY_PYTHON;
        }
        if (Py_TYPE(t)->tp_call != PyType_Type.tp_call) {
            return SUMMARY_DEEP;
        }
        if (entries_type(t)) {
            int summary = container_constructor_summary(t);
            return summary < 0 ? SUMMARY_DEEP : summary;
        }
        return t == &PyEnum_Type || t == &PyReversed_Type || t == &PyZip_Type ||
               t == &PyFilter_Type ? SUMMARY_ENTRIES : SUMMARY_DEEP;
    }
    if (builtin_function_in(func, entry_builtins)) {
        return SUMMARY_ENTRIES;
    }
    if (PyCFunction_Check(func)) {
        self = PyCFunction_GET_SELF(func);
        name = ((PyCFunctionObject *)func)->m_ml->ml_name;
    }
    else if (Py_IS_TYPE(func, &PyMethodDescr_Type) && nargs > 0) {
        self = args[0];
        name = ((PyMethodDescrObject *)func)->d_method->ml_name;
    }
    else if (Py_IS_TYPE(func, &PyClassMethodDescr_Type) ||
             Py_IS_TYPE(func, &PyWrapperDescr_Type)) {
        return SUMMARY_DEEP;
    }
    if (self == NULL || name == NULL) {
        return SUMMARY_DEEP;
    }
    if (PyType_Check(self)) {
        if (entries_type((PyTypeObject *)self) &&
            (strcmp(name, "__new__") == 0 || strcmp(name, "fromkeys") == 0)) {
            return SUMMARY_ENTRIES;
        }
        return SUMMARY_DEEP;
    }
    if (entries_object(self)) {
        for (int i = 0; entry_methods[i] != NULL; i++) {
            if (strcmp(name, entry_methods[i]) == 0) {
                return SUMMARY_ENTRIES;
            }
        }
    }
    return SUMMARY_DEEP;
}

static int
data_accumulator_type(PyTypeObject *t)
{
    static const char *const prefixes[] = {
        "_io.BytesIO", "array.array", "mmap.mmap", "_hashlib.", "_sha1.", "_sha256.", "_sha512.",
        "_sha3.", "_md5.", "_blake2.", "zlib.", NULL
    };
    PyObject *mro;
    if (PyType_IsSubtype(t, &PyByteArray_Type)) {
        return 1;
    }
    mro = t->tp_mro;
    for (Py_ssize_t k = 0; mro != NULL && k < PyTuple_GET_SIZE(mro); k++) {
        const char *name = ((PyTypeObject *)PyTuple_GET_ITEM(mro, k))->tp_name;
        for (int i = 0; prefixes[i] != NULL; i++) {
            if (strncmp(name, prefixes[i], strlen(prefixes[i])) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static int
data_accumulator(PyObject *obj)
{
    return data_accumulator_type(Py_TYPE(obj));
}

static int
deque_object(PyObject *obj)
{
    PyObject *mro = Py_TYPE(obj)->tp_mro;
    for (Py_ssize_t k = 0; mro != NULL && k < PyTuple_GET_SIZE(mro); k++) {
        PyTypeObject *t = (PyTypeObject *)PyTuple_GET_ITEM(mro, k);
        if (!(t->tp_flags & Py_TPFLAGS_HEAPTYPE) &&
            strcmp(t->tp_name, "collections.deque") == 0) {
            return 1;
        }
    }
    return 0;
}

static int
native_type(PyTypeObject *t)
{
    PyObject *name;
    const char *utf8;
    if (!(t->tp_flags & Py_TPFLAGS_HEAPTYPE)) {
        return 1;
    }
    name = ((PyHeapTypeObject *)t)->ht_name;
    if (name == NULL || !PyUnicode_Check(name)) {
        return 0;
    }
    utf8 = PyUnicode_AsUTF8(name);
    if (utf8 == NULL) {
        PyErr_Clear();
        return 0;
    }
    return strcmp(t->tp_name, utf8) != 0;
}

static int
value_type(PyTypeObject *t)
{
    return PyType_IsSubtype(t, &PyUnicode_Type) || PyType_IsSubtype(t, &PyBytes_Type) ||
           PyType_IsSubtype(t, &PyByteArray_Type) || PyType_IsSubtype(t, &PyLong_Type) ||
           PyType_IsSubtype(t, &PyFloat_Type) || PyType_IsSubtype(t, &PyComplex_Type) ||
           entries_type(t);
}

static int
native_base_named(PyTypeObject *t, const char *const *names)
{
    PyObject *mro = t->tp_mro;
    for (Py_ssize_t k = 0; mro != NULL && k < PyTuple_GET_SIZE(mro); k++) {
        PyTypeObject *b = (PyTypeObject *)PyTuple_GET_ITEM(mro, k);
        if (!native_type(b)) {
            continue;
        }
        for (int i = 0; names[i] != NULL; i++) {
            if (strcmp(b->tp_name, names[i]) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static int
handle_type(PyTypeObject *t)
{
    static const char *const names[] = {
        "sqlite3.Connection", "sqlite3.Cursor", "sqlite3.Blob",
        "_socket.socket", "_ssl._SSLContext", "_ssl._SSLSocket",
        "_io.FileIO", "_io.BufferedReader", "_io.BufferedWriter",
        "_io.BufferedRandom", "_io.BufferedRWPair", "_io.TextIOWrapper",
        "_thread.lock", "_thread.RLock", "re.Pattern",
        "select.epoll", "select.poll", "select.devpoll", "select.kqueue", NULL
    };
    _Py_IDENTIFIER(cursor);
    _Py_IDENTIFIER(commit);
    _Py_IDENTIFIER(rollback);
    _Py_IDENTIFIER(execute);
    _Py_IDENTIFIER(fetchone);
    _Py_IDENTIFIER(fetchall);
    _Py_Identifier *const protocols[2][3] = {
        {&PyId_cursor, &PyId_commit, &PyId_rollback},
        {&PyId_execute, &PyId_fetchone, &PyId_fetchall},
    };
    if (value_type(t)) {
        return 0;
    }
    if (native_base_named(t, names)) {
        return 1;
    }
    for (int p = 0; p < 2; p++) {
        int found = 1;
        for (int i = 0; found && i < 3; i++) {
            PyObject *m = _PyType_LookupId(t, protocols[p][i]);
            if (m == NULL && PyErr_Occurred()) {
                return -1;
            }
            found = m != NULL && Py_IS_TYPE(m, &PyMethodDescr_Type) &&
                    native_type(PyDescr_TYPE(m)) &&
                    PyType_IsSubtype(t, PyDescr_TYPE(m)) &&
                    strcmp(((PyMethodDescrObject *)m)->d_method->ml_name,
                           protocols[p][i]->string) == 0;
        }
        if (found) {
            return 1;
        }
    }
    return 0;
}

static int
handle_input(PyObject *obj)
{
    return !(PyUnicode_Check(obj) || PyBytes_Check(obj) || PyLong_Check(obj) ||
             PyFloat_Check(obj) || PyComplex_Check(obj) || entries_object(obj));
}

static int
add_descriptor_origins(PyObject *ids, PyObject *obj)
{
    taint_state *st = cur_state();
    Py_ssize_t label = get_taint_id(obj);
    for (Py_ssize_t i = 0; ; i++) {
        label_rec *r = reg_get(label);
        if (r == NULL || i >= r->n) {
            return 0;
        }
        Py_ssize_t origin = r->origins[i];
        label_rec *o = reg_get(origin);
        if (o != NULL && (o->callable_src || o->src_obj == (uintptr_t)obj) &&
            origin_active_here(origin, st)) {
            PyObject *key = PyLong_FromSsize_t(origin);
            if (key == NULL || PySet_Add(ids, key) < 0) {
                Py_XDECREF(key);
                return -1;
            }
            Py_DECREF(key);
        }
    }
}

static int
os_open_callable(PyObject *func)
{
    PyObject *self;
    const char *module;
    if (!PyCFunction_Check(func) ||
        strcmp(((PyCFunctionObject *)func)->m_ml->ml_name, "open") != 0) {
        return 0;
    }
    self = PyCFunction_GET_SELF(func);
    if (self == NULL || !PyModule_Check(self)) {
        return 0;
    }
    module = PyModule_GetName(self);
    if (module == NULL) {
        PyErr_Clear();
        return 0;
    }
    return strcmp(module, "posix") == 0 || strcmp(module, "nt") == 0;
}

static int
handle_result(PyObject *func, PyObject *result)
{
    if (os_open_callable(func) && PyLong_CheckExact(result)) {
        return 1;
    }
    return handle_type(Py_TYPE(result));
}

static int
add_handle_input(PyObject *ids, PyObject *obj)
{
    if (PyLong_Check(obj)) {
        return add_descriptor_origins(ids, obj);
    }
    return handle_input(obj) ? add_object_taint_to_set(ids, obj)
                             : add_callable_source_origins(ids, obj);
}

static PyObject *
handle_call_sources(PyObject *func, PyObject *const *args, Py_ssize_t nargs,
                    PyObject *const *kwvalues, Py_ssize_t nkw, PyObject *kwdict)
{
    PyObject *ids = PySet_New(NULL), *owner = NULL, *descr;
    if (ids == NULL) {
        return NULL;
    }
    if (add_callable_source_origins(ids, func) < 0 ||
        (PyMethod_Check(func) &&
         add_callable_source_origins(ids, PyMethod_GET_FUNCTION(func)) < 0)) {
        goto error;
    }
    owner = PyCFunction_Check(func) ? PyCFunction_GET_SELF(func) :
            PyMethod_Check(func) ? PyMethod_GET_SELF(func) : NULL;
    if (owner == NULL) {
        (void)_PyAnota_MethodWrapperParts(func, &descr, &owner);
    }
    if (owner != NULL && !PyModule_Check(owner) && add_handle_input(ids, owner) < 0) {
        goto error;
    }
    for (Py_ssize_t i = 0; i < nargs; i++) {
        if (add_handle_input(ids, args[i]) < 0) {
            goto error;
        }
    }
    for (Py_ssize_t i = 0; i < nkw; i++) {
        if (add_handle_input(ids, kwvalues[i]) < 0) {
            goto error;
        }
    }
    if (kwdict != NULL) {
        PyObject *key, *value;
        Py_ssize_t pos = 0;
        while (PyDict_Next(kwdict, &pos, &key, &value)) {
            if (add_handle_input(ids, value) < 0) {
                goto error;
            }
        }
    }
    return ids;
 error:
    Py_DECREF(ids);
    return NULL;
}

static int
absorb_labels(PyObject *target, PyObject *const *items, Py_ssize_t n, int deep)
{
    PyObject *ids, *sources;
    int rc = 0;
    ids = PySet_New(NULL);
    if (ids == NULL) {
        return -1;
    }
    walk_incomplete = 0;
    for (Py_ssize_t k = 0; k < n && rc == 0; k++) {
        rc = deep ? collect_deep(ids, items[k]) : add_object_taint_to_set(ids, items[k]);
    }
    if (rc == 0 && deep && walk_incomplete) {
        rc = add_all_active_origins(ids, "propagation", "data written into a buffer");
    }
    if (rc < 0) {
        Py_DECREF(ids);
        return -1;
    }
    if (PySet_GET_SIZE(ids) == 0) {
        Py_DECREF(ids);
        return 0;
    }
    if (add_object_taint_to_set(ids, target) < 0) {
        Py_DECREF(ids);
        return -1;
    }
    sources = build_source_tuple(ids);
    if (sources == NULL) {
        return -1;
    }
    rc = apply_sources_to_target(target, sources);
    Py_DECREF(sources);
    return rc;
}

static int
fill_container_labels(PyObject *func, PyObject *const *args, Py_ssize_t nargs,
                      PyObject *const *kwvalues, Py_ssize_t nkw, PyObject *kwdict)
{
    static const char *const names[] = {
        "extend", "extendleft", "update", "__init__", "__iadd__", "__ior__",
        "__iand__", "__ixor__", "__isub__", "intersection_update",
        "difference_update", "symmetric_difference_update", NULL
    };
    static const char *const writers[] = {
        "update", "write", "writelines", "extend", "append", "insert",
        "frombytes", "fromlist", "fromunicode", "fromfile", "compress",
        "decompress", "__init__", "__setitem__", "__iadd__", "__imul__", NULL
    };
    const char *name = NULL;
    PyObject *self = NULL, *descr, *wself;
    Py_ssize_t first = 0;
    if (PyCFunction_Check(func)) {
        self = PyCFunction_GET_SELF(func);
        name = ((PyCFunctionObject *)func)->m_ml->ml_name;
    }
    else if (Py_IS_TYPE(func, &PyMethodDescr_Type) && nargs > 0) {
        self = args[0];
        first = 1;
        name = ((PyMethodDescrObject *)func)->d_method->ml_name;
    }
    else if (Py_IS_TYPE(func, &PyWrapperDescr_Type) && nargs > 0) {
        self = args[0];
        first = 1;
        name = ((PyWrapperDescrObject *)func)->d_base->name;
    }
    else if (_PyAnota_MethodWrapperParts(func, &descr, &wself) &&
             Py_IS_TYPE(descr, &PyWrapperDescr_Type)) {
        self = wself;
        name = ((PyWrapperDescrObject *)descr)->d_base->name;
    }
    if (self == NULL || name == NULL || PyModule_Check(self) || PyType_Check(self)) {
        return 0;
    }
    if (data_accumulator(self)) {
        for (int i = 0; writers[i] != NULL; i++) {
            if (strcmp(name, writers[i]) != 0) {
                continue;
            }
            if (absorb_labels(self, args + first, nargs > first ? nargs - first : 0, 1) < 0 ||
                (nkw > 0 && absorb_labels(self, kwvalues, nkw, 1) < 0)) {
                return -1;
            }
            if (kwdict != NULL && PyDict_GET_SIZE(kwdict) > 0) {
                PyObject *values = PyDict_Values(kwdict);
                int rc;
                if (values == NULL) {
                    return -1;
                }
                rc = absorb_labels(self, &PyList_GET_ITEM(values, 0),
                                   PyList_GET_SIZE(values), 1);
                Py_DECREF(values);
                return rc;
            }
            return 0;
        }
        return 0;
    }
    if (first >= nargs) {
        return 0;
    }
    if (!(PyList_Check(self) || PyDict_Check(self) || PyAnySet_Check(self) ||
          deque_object(self)) || PyFrozenSet_Check(self)) {
        return 0;
    }
    if (strcmp(name, "__setitem__") == 0) {
        return nargs - first == 2 && PySlice_Check(args[first]) ?
               absorb_labels(self, args + first + 1, 1, 0) : 0;
    }
    for (int i = 0; names[i] != NULL; i++) {
        if (strcmp(name, names[i]) == 0) {
            if (PyDict_Check(self)) {
                PyObject *ids = PySet_New(NULL);
                int rc = ids == NULL ? -1 : 0;
                for (Py_ssize_t k = first; k < nargs && rc == 0; k++) {
                    rc = label_pair_items(args[k], ids);
                }
                if (rc < 0) {
                    Py_XDECREF(ids);
                    return -1;
                }
                if (apply_id_set(self, ids) < 0) {
                    return -1;
                }
            }
            return absorb_labels(self, args + first, nargs - first, 0);
        }
    }
    return 0;
}

int
_PyAnotaTaint_PropagateStore(PyObject *container, PyObject *sub, PyObject *v)
{
    if (active_state() == NULL || taint_implicit() || PyDict_Check(container) ||
        (PyList_Check(container) && !PySlice_Check(sub))) {
        return 0;
    }
    if (data_accumulator(container)) {
        return absorb_labels(container, &v, 1, 1);
    }
    if ((PyList_Check(container) || deque_object(container)) && PySlice_Check(sub)) {
        return absorb_labels(container, &v, 1, 0);
    }
    return 0;
}

/* --- public registration helpers -------------------------------------- */

static taint_state *
owner_state(int64_t owner)
{
    for (taint_state *st = all_states; st != NULL; st = st->next) {
        if (st->interp_id == owner) {
            return st;
        }
    }
    return NULL;
}

static int
remove_source(PyObject *token)
{
    PyObject *id = PyList_GET_ITEM(token, 1);
    int64_t owner = PyLong_AsLongLong(PyList_GET_ITEM(token, 3));
    taint_state *st;
    int rc = 0;
    PyObject *removed[4] = {NULL, NULL, NULL, NULL};
    reg_deactivate(PyLong_AsSsize_t(id));
    st = owner_state(owner);
    if (st == NULL) {
        return 0;
    }
    PyObject *maps[] = {st->sanitizers, st->sinks, st->default_write_sinks, st->records};
    for (int i = 0; i < 4; i++) {
        removed[i] = _PyDict_Pop(maps[i], id, Py_None);
        if (removed[i] == NULL) {
            rc = -1;
            break;
        }
    }
    PyObject *t, *v, *tb;
    PyErr_Fetch(&t, &v, &tb);
    rebuild_sink_index(st);
    for (int i = 0; i < 4; i++) {
        Py_XDECREF(removed[i]);
    }
    PyErr_Restore(t, v, tb);
    return rc;
}

static int
same_source_policy(PyObject *map, PyObject *id_a, PyObject *id_b)
{
    PyObject *a = PyDict_GetItemWithError(map, id_a);
    PyObject *b = PyDict_GetItemWithError(map, id_b);
    PyObject *key, *value;
    Py_ssize_t pos = 0;
    if (PyErr_Occurred()) return -1;
    if (a == NULL || b == NULL || !PyDict_Check(a) || !PyDict_Check(b)) {
        return (a == NULL || (PyDict_Check(a) && PyDict_GET_SIZE(a) == 0)) ==
               (b == NULL || (PyDict_Check(b) && PyDict_GET_SIZE(b) == 0));
    }
    if (PyDict_GET_SIZE(a) != PyDict_GET_SIZE(b)) return 0;
    while (PyDict_Next(a, &pos, &key, &value)) {
        int has = PyDict_Contains(b, key);
        if (has <= 0) return has;
    }
    return 1;
}

static int
source_twin(PyObject *token, PyObject **twin)
{
    taint_state *st = owner_state(PyLong_AsLongLong(PyList_GET_ITEM(token, 3)));
    PyObject *self_key = PyList_GET_ITEM(token, 1);
    Py_ssize_t self_id = PyLong_AsSsize_t(self_key), best = -1;
    PyObject *key, *r, *found = NULL;
    Py_ssize_t pos = 0;
    if (st == NULL) return 0;
    while (PyDict_Next(st->records, &pos, &key, &r)) {
        Py_ssize_t id = PyLong_AsSsize_t(key);
        if (id == self_id || id < best || PyList_GET_ITEM(r, 0) != Py_True ||
            PyList_GET_ITEM(r, 2) != PyList_GET_ITEM(token, 2)) continue;
        int same = same_source_policy(st->sanitizers, key, self_key);
        if (same == 1) same = same_source_policy(st->sinks, key, self_key);
        if (same == 1) same = same_source_policy(st->default_write_sinks, key, self_key);
        if (same < 0) return -1;
        if (same) {
            best = id;
            found = r;
        }
    }
    Py_XINCREF(found);
    *twin = found;
    return 0;
}

#define SKIP_SITES 128
static struct {
    Py_uhash_t key;
    Py_ssize_t count;
} skip_sites[SKIP_SITES + 1];

static int
skip_report_due(const char *where)
{
    Py_uhash_t key = (Py_uhash_t)1469598103934665603ULL;
    Py_ssize_t slot = SKIP_SITES;
    for (const unsigned char *p = (const unsigned char *)where; *p; p++) {
        key = (key ^ *p) * (Py_uhash_t)1099511628211ULL;
    }
    if (key == 0) {
        key = 1;
    }
    for (Py_ssize_t i = 0; i < SKIP_SITES; i++) {
        Py_ssize_t j = (Py_ssize_t)((key + (Py_uhash_t)i) % SKIP_SITES);
        if (skip_sites[j].key == key || skip_sites[j].key == 0) {
            skip_sites[j].key = key;
            slot = j;
            break;
        }
    }
    Py_ssize_t n = ++skip_sites[slot].count;
    return n <= 32 || n % 1000 == 0;
}

static PyObject *
skip_source(PyObject *obj, taint_state *st, const char *detail, const char *format)
{
    char where[200] = "?";
    PyFrameObject *frame = PyEval_GetFrame();
    if (frame != NULL) {
        const char *file = PyUnicode_AsUTF8(frame->f_code->co_filename);
        if (file == NULL) {
            PyErr_Clear();
            file = "?";
        }
        PyOS_snprintf(where, sizeof(where), "%.180s:%d", file, PyFrame_GetLineNumber(frame));
    }
    if (skip_report_due(where)) {
        char what[300], message[560];
        PyOS_snprintf(what, sizeof(what), format, Py_TYPE(obj)->tp_name);
        PyOS_snprintf(message, sizeof(message), "%s (annotation at %s)", what, where);
        _PyAnotaReport report = {
            .kind = ANOTA_KIND_TAINT,
            .op = "ANOTA_TAINT",
            .target = where,
            .detail = detail,
            .message = message,
        };
        _PyAnotaReport_Incomplete(&report);
    }
    PyObject *token = Py_BuildValue("[OnOL]", Py_False, (Py_ssize_t)-1, obj,
                                    (long long)st->interp_id);
    if (token == NULL) return NULL;
    PyObject *handle = _PyAnotaPolicy_New(token, remove_source, NULL);
    Py_DECREF(token);
    return handle;
}

static PyObject *
skip_shared_source(PyObject *obj, taint_state *st)
{
    return skip_source(obj, st, "shared source not tainted",
                       "a shared %.100s object was not tainted: one object stands for "
                       "unrelated values (a singleton or an interned str); taint the "
                       "container that holds it");
}

static PyObject *
skip_temporary_source(PyObject *obj, taint_state *st)
{
    return skip_source(obj, st, "temporary source not tainted",
                       "a temporary %.100s object was not tainted: nothing else refers to "
                       "it, so the annotation has no effect; taint the object the program "
                       "keeps");
}


#define DEEP_TAINT_MAX_DEPTH 32
#define DEEP_TAINT_MAX_NODES 100000

static int
deep_apply_sources(PyObject *root, Py_ssize_t id)
{
    PyObject *seen = PySet_New(NULL);
    PyObject *stack = PyList_New(0);
    PyObject *depths = PyList_New(0);
    Py_ssize_t nodes = 0;
    int truncated = 0, rc = -1;
    if (seen == NULL || stack == NULL || depths == NULL) goto done;
    PyObject *zero = PyLong_FromLong(0);
    if (zero == NULL || PyList_Append(stack, root) < 0 || PyList_Append(depths, zero) < 0) {
        Py_XDECREF(zero);
        goto done;
    }
    Py_DECREF(zero);
    while (PyList_GET_SIZE(stack) > 0) {
        Py_ssize_t last = PyList_GET_SIZE(stack) - 1;
        PyObject *o = PyList_GET_ITEM(stack, last);
        Py_INCREF(o);
        long depth = PyLong_AsLong(PyList_GET_ITEM(depths, last));
        if (PyList_SetSlice(stack, last, last + 1, NULL) < 0 ||
            PyList_SetSlice(depths, last, last + 1, NULL) < 0) {
            Py_DECREF(o);
            goto done;
        }
        if (++nodes > DEEP_TAINT_MAX_NODES) { truncated = 1; Py_DECREF(o); break; }
        if (PyUnicode_Check(o) || PyBytes_Check(o) || PyByteArray_Check(o)) {
            Py_ssize_t len = PyUnicode_Check(o) ? PyUnicode_GET_LENGTH(o) : Py_SIZE(o);
            if (len > 0 && !is_shared_object(o)) {
                PyObject *sources = Py_BuildValue("(nn)", get_taint_id(o), id);
                int ok = sources != NULL ? apply_sources_impl(o, sources) : -1;
                Py_XDECREF(sources);
                if (ok < 0) { Py_DECREF(o); goto done; }
            }
            Py_DECREF(o);
            continue;
        }
        if (!(PyDict_Check(o) || PyList_Check(o) || PyTuple_Check(o) || PyAnySet_Check(o))) {
            Py_DECREF(o);
            continue;
        }
        PyObject *key = PyLong_FromVoidPtr(o);
        int fresh = key != NULL ? !PySet_Contains(seen, key) : -1;
        if (fresh > 0 && PySet_Add(seen, key) < 0) fresh = -1;
        Py_XDECREF(key);
        if (fresh < 0) { Py_DECREF(o); goto done; }
        if (!fresh) { Py_DECREF(o); continue; }
        if (depth >= DEEP_TAINT_MAX_DEPTH) { truncated = 1; Py_DECREF(o); continue; }
        PyObject *items = PyDict_Check(o) ? PyDict_Values(o) : PySequence_List(o);
        Py_DECREF(o);
        if (items == NULL) goto done;
        PyObject *d = PyLong_FromLong(depth + 1);
        if (d == NULL) { Py_DECREF(items); goto done; }
        for (Py_ssize_t i = 0; i < PyList_GET_SIZE(items); i++) {
            if (PyList_Append(stack, PyList_GET_ITEM(items, i)) < 0 || PyList_Append(depths, d) < 0) {
                Py_DECREF(d); Py_DECREF(items); goto done;
            }
        }
        Py_DECREF(d);
        Py_DECREF(items);
    }
    rc = 0;
    if (truncated) {
        report_walk_incomplete("taint-deep",
                               "ANOTA_TAINT(deep=True): container walk stopped at its depth or size "
                               "limit; deeper values were not tainted");
    }
done:
    Py_XDECREF(seen); Py_XDECREF(stack); Py_XDECREF(depths);
    return rc;
}

static PyObject *
register_source(PyObject *obj, PyObject *sanitizers, PyObject *sinks, int temporary,
                PyObject *deep_root)
{
    taint_state *st = ensure_state();
    if (st == NULL) return NULL;
    if (st->clearing) {
        PyErr_SetString(PyExc_RuntimeError,
                        "ANOTA_TAINT: cannot register a source while this "
                        "interpreter's taint policies are being cleared");
        return NULL;
    }
    uint64_t generation = st->generation;
    if (temporary) {
        return skip_temporary_source(obj, st);
    }
    if (is_shared_object(obj) && !PyType_Check(obj)) {
        return skip_shared_source(obj, st);
    }
    if (singleton_result_callable(obj)) {
        PyErr_Format(PyExc_ValueError,
                     "ANOTA_TAINT: %.100s returns only True/False, shared singletons "
                     "that cannot carry taint; it cannot be a callable source",
                     ((PyCFunctionObject *)obj)->m_ml->ml_name);
        return NULL;
    }
    if (next_taint_id == PY_SSIZE_T_MAX) {
        PyErr_SetString(PyExc_OverflowError, "ANOTA taint id space exhausted"); return NULL;
    }
    Py_ssize_t id = next_taint_id++;
    PyObject *token = Py_BuildValue("[OnOL]", Py_True, id, obj, (long long)st->interp_id);
    if (!token) return NULL;
    PyObject *id_obj = PyList_GET_ITEM(token, 1);
    PyObject *handle = NULL;
    if (reg_new_origin(id, st->interp_id, PyCallable_Check(obj), (uintptr_t)obj) < 0 ||
        register_funcs_from_seq(sanitizers, st->sanitizers, id, "sanitization") < 0 ||
        register_funcs_from_seq(sinks, st->sinks, id, "Sink") < 0 ||
        ((sinks == NULL || sinks == Py_None) && mark_default_write_sink(id) < 0) ||
        PyDict_SetItem(st->records, id_obj, token) < 0) goto fail;
    handle = _PyAnotaPolicy_New(token, remove_source, source_twin);
    if (!handle) goto fail;
    rebuild_sink_index(st);
    PyObject *sources = Py_BuildValue("(nn)", get_taint_id(obj), id);
    if (!sources) goto fail;
    int rc = deep_root != NULL ? deep_apply_sources(deep_root, id)
                               : apply_sources_impl(obj, sources);
    Py_DECREF(sources);
    if (rc < 0) goto fail;
    if (st->generation != generation || !reg_origin_installed(id)) {
        PyErr_SetString(PyExc_RuntimeError,
                        "ANOTA_TAINT: the source was revoked while being registered");
        goto fail;
    }
    Py_DECREF(token);
    return handle;
 fail: {
    PyObject *type, *value, *tb;
    PyErr_Fetch(&type, &value, &tb);
    remove_source(token);
    PyErr_Clear();
    PyErr_Restore(type, value, tb);
    Py_XDECREF(handle); Py_DECREF(token);
    return NULL;
 }
}

int
_PyAnotaTaint_Register(PyObject *obj, PyObject *sanitizers, PyObject *sinks)
{
    PyObject *handle = register_source(obj, sanitizers, sinks, 0, NULL);
    if (!handle) return -1;
    Py_DECREF(handle);
    return 0;
}

int
_PyAnotaTaint_IsTainted(PyObject *obj)
{
    if (active_state() == NULL) return 0;
    PyObject *ids = PySet_New(NULL);
    if (!ids) { PyErr_Clear(); return 1; }
    walk_incomplete = 0;
    int rc = collect_deep(ids, obj);
    int tainted = rc < 0 || PySet_GET_SIZE(ids) > 0;
    if (rc == 0 && walk_incomplete && !tainted) {
        report_walk_incomplete("is-tainted", "object graph of IS_TAINTED");
        tainted = 1;
    }
    Py_DECREF(ids);
    if (rc < 0) PyErr_Clear();
    return tainted;
}

static void
clear_policies(taint_state *st)
{
    Py_ssize_t pos = 0;
    PyObject *id, *token;
    int clearing = st->clearing;
    st->generation++;
    while (PyDict_Next(st->records, &pos, &id, &token)) {
        reg_deactivate(PyLong_AsSsize_t(id));
        _PyAnotaPolicy_Invalidate(token);
    }
    st->clearing = 1;
    PyDict_Clear(st->records);
    PyDict_Clear(st->sanitizers);
    PyDict_Clear(st->sinks);
    PyDict_Clear(st->default_write_sinks);
    st->clearing = clearing;
    rebuild_sink_index(st);
}

void
_PyAnotaTaint_ClearAll(void)
{
    taint_state *st = cur_state();
    if (st != NULL) {
        clear_policies(st);
    }
    reg_prune();
    native_sink_violation_pending = 0;
}

#define DICT_VERSION(d) (((PyDictObject *)(d))->ma_version_tag)

static Py_ssize_t
release_policy_objects(taint_state *st)
{
    Py_ssize_t n = 0, pos;
    PyObject *id, *token, *policy;
    uint64_t version, policy_version;

    if (st->spare != NULL) {
        PyObject *sanitizers = st->sanitizers;
        n += PyDict_GET_SIZE(sanitizers);
        st->sanitizers = st->spare;
        st->spare = NULL;
        Py_DECREF(sanitizers);
    }

 sources:
    pos = 0;
    while (PyDict_Next(st->records, &pos, &id, &token)) {
        PyObject *obj = PyList_GET_ITEM(token, 2);
        if (obj == Py_None) {
            continue;
        }
        Py_INCREF(Py_None);
        PyList_SET_ITEM(token, 2, Py_None);
        version = DICT_VERSION(st->records);
        n++;
        Py_DECREF(obj);
        if (DICT_VERSION(st->records) != version) {
            goto sources;
        }
    }

 sinks:
    pos = 0;
    while (PyDict_Next(st->sinks, &pos, &id, &policy)) {
        Py_ssize_t kpos = 0;
        PyObject *key, *func;
        if (!PyDict_Check(policy)) {
            continue;
        }
        while (PyDict_Next(policy, &kpos, &key, &func)) {
            if (func == Py_None) {
                continue;
            }
            Py_INCREF(func);
            Py_INCREF(key);
            if (PyDict_SetItem(policy, key, Py_None) < 0) {
                PyErr_Clear();
                Py_DECREF(key);
                Py_DECREF(func);
                continue;
            }
            Py_DECREF(key);
            version = DICT_VERSION(st->sinks);
            policy_version = DICT_VERSION(policy);
            n++;
            Py_DECREF(func);
            if (DICT_VERSION(st->sinks) != version ||
                DICT_VERSION(policy) != policy_version) {
                goto sinks;
            }
        }
    }
    return n;
}

static void
untrack_container(PyObject *op)
{
    if (op != NULL && PyObject_IS_GC(op) && _PyObject_GC_IS_TRACKED(op)) {
        PyObject_GC_UnTrack(op);
    }
}

static void
untrack_dict(PyObject *dict, int depth)
{
    Py_ssize_t pos = 0;
    PyObject *key, *value;
    while (PyDict_Next(dict, &pos, &key, &value)) {
        untrack_container(key);
        if (depth > 0 && PyDict_CheckExact(value)) {
            untrack_dict(value, depth - 1);
        }
        else {
            untrack_container(value);
        }
    }
    untrack_container(dict);
}

static void
untrack_registry(taint_state *st)
{
    PyObject *maps[] = {st->records, st->sanitizers, st->sinks,
                        st->default_write_sinks, st->spare};
    for (int m = 0; m < 5; m++) {
        if (maps[m] != NULL) {
            untrack_dict(maps[m], 1);
        }
    }
}

void
_PyAnotaTaint_InterpDrain(PyInterpreterState *interp)
{
    taint_state *st = interp_state(interp);
    PyThreadState *tstate = _PyThreadState_GET();
    if (st == NULL) {
        interp->anota_taint = STATE_GONE;
        return;
    }
    if (st->drained) {
        return;
    }
    st->clearing = 1;
    for (int pass = 0; pass < 32; pass++) {
        Py_ssize_t released = release_policy_objects(st);
        Py_ssize_t collected = 0;
        if (tstate != NULL && tstate->interp == interp) {
            collected = _PyGC_CollectNoFail(tstate);
        }
        if (released == 0 && collected == 0) {
            break;
        }
    }
    untrack_registry(st);
    st->drained = 1;
}

void
_PyAnotaTaint_InterpClear(PyInterpreterState *interp)
{
    taint_state *st = interp_state(interp);
    if (st == NULL) {
        interp->anota_taint = STATE_GONE;
        return;
    }
    _PyAnotaTaint_InterpDrain(interp);
    interp->anota_taint = STATE_GONE;
    for (taint_state **p = &all_states; *p != NULL; p = &(*p)->next) {
        if (*p == st) {
            *p = st->next;
            break;
        }
    }
    clear_policies(st);
    set_call_hook(st, 0);
    Py_CLEAR(st->records);
    Py_CLEAR(st->sanitizers);
    Py_CLEAR(st->sinks);
    Py_CLEAR(st->default_write_sinks);
    Py_CLEAR(st->spare);
    PyMem_RawFree(st->sink_index);
    PyMem_RawFree(st);
    reg_prune();
}

void
_PyAnotaTaint_Fini(void)
{
    reg_clear();
    all_states = NULL;
    call_hook_states = 0;
    _PyAnota_SetEffectiveCallHook(_PyAnota_CALLHOOK_TAINT, 0);
}

static PyObject *
environ_marker_repr(PyObject *self)
{
    return PyUnicode_FromString("ANOTA_TAINT.ENVIRON");
}

static PyTypeObject EnvironMarker_Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "ANOTA_TAINT.ENVIRON",
    .tp_basicsize = sizeof(PyObject),
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_repr = environ_marker_repr,
    .tp_doc = "ANOTA_TAINT(ANOTA_TAINT.ENVIRON, ...): the environment values the "
              "process inherited at start-up are the source (not values it wrote).",
};

static PyObject environ_marker = {
    _PyObject_EXTRA_INIT
    1, &EnvironMarker_Type
};

static PyObject *
register_environ_source(PyObject *sanitizers, PyObject *sinks)
{
    PyObject *values, *handle;
    if (PyType_Ready(&EnvironMarker_Type) < 0) {
        return NULL;
    }
    values = _PyAnota_InheritedEnvironValues();
    if (values == NULL) {
        taint_state *st;
        if (!PyErr_ExceptionMatches(PyExc_NotImplementedError)) {
            return NULL;
        }
        PyErr_Clear();
        st = ensure_state();
        if (st == NULL) {
            return NULL;
        }
        return skip_source(&environ_marker, st, "annotation ignored",
                           "ANOTA_TAINT.ENVIRON ignored: the environment the interpreter "
                           "inherited is unknown here (%.100s marker; no posix environ "
                           "recorded at start-up)");
    }
    handle = register_source(&environ_marker, sanitizers, sinks, 0, values);
    Py_DECREF(values);
    return handle;
}

static PyObject *
taint_environ_get(PyObject *self, void *closure)
{
    if (PyType_Ready(&EnvironMarker_Type) < 0) {
        return NULL;
    }
    Py_INCREF(&environ_marker);
    return &environ_marker;
}

static PyObject *
taint_clear_environ(void)
{
    taint_state *st = cur_state();
    PyObject *found, *key, *r;
    Py_ssize_t pos = 0;
    if (st == NULL) {
        Py_RETURN_NONE;
    }
    found = PyList_New(0);
    if (found == NULL) return NULL;
    while (PyDict_Next(st->records, &pos, &key, &r)) {
        if (PyList_GET_ITEM(r, 0) == Py_True && PyList_GET_ITEM(r, 2) == &environ_marker &&
            PyList_Append(found, r) < 0) {
            Py_DECREF(found);
            return NULL;
        }
    }
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(found); i++) {
        PyObject *token = PyList_GET_ITEM(found, i);
        if (remove_source(token) < 0) {
            Py_DECREF(found);
            return NULL;
        }
        _PyAnotaPolicy_Invalidate(token);
    }
    Py_DECREF(found);
    Py_RETURN_NONE;
}

static PyObject *
taint_clear(PyObject *self, PyObject *obj)
{
    if (obj == &environ_marker) {
        return taint_clear_environ();
    }
    PyObject *ids = PySet_New(NULL);
    if (!ids) return NULL;
    walk_incomplete = 0;
    if (collect_deep(ids, obj) < 0) { Py_DECREF(ids); return NULL; }
    if (walk_incomplete) {
        report_walk_incomplete("clear", "object graph of CLEAR; unreached sources stay active");
    }
    Py_ssize_t pos = 0;
    PyObject *id;
    Py_hash_t hash;
    while (_PySet_NextEntry(ids, &pos, &id, &hash)) {
        taint_state *st = cur_state();
        PyObject *token = st ? PyDict_GetItemWithError(st->records, id) : NULL;
        if (!token) continue;
        Py_INCREF(token);
        if (remove_source(token) < 0) { Py_DECREF(token); Py_DECREF(ids); return NULL; }
        _PyAnotaPolicy_Invalidate(token);
        Py_DECREF(token);
    }
    Py_DECREF(ids);
    Py_RETURN_NONE;
}

static PyObject *
taint_clear_all(PyObject *self, PyObject *unused)
{
    _PyAnotaTaint_ClearAll();
    Py_RETURN_NONE;
}

static PyObject *
taint_is_tainted(PyObject *self, PyObject *obj)
{
    return PyBool_FromLong(_PyAnotaTaint_IsTainted(obj));
}

static PyObject *
taint_walk_stats(PyObject *self, PyObject *unused)
{
    return Py_BuildValue("{s:n,s:n,s:n}", "nodes", walk_nodes,
                         "incomplete", walk_incomplete_reports,
                         "limit", taint_walk_limit());
}

static PyObject *
taint_mode_method(PyObject *self, PyObject *unused)
{
    return PyUnicode_FromString(taint_implicit() ? "implicit" : "explicit");
}

static PyObject *
taint_native_status(PyObject *self, PyObject *unused)
{
    int used = 0;
    for (int i = 0; i < ANOTA_DFSAN_NATIVE_LABEL_SLOTS; i++) {
        used += native_label_taint_ids[i] != 0;
    }
    return Py_BuildValue(
        "{s:n,s:N,s:i,s:i,s:N}",
        "incomplete", native_incomplete_count,
        "last_incomplete", native_incomplete_count ?
            PyUnicode_FromString(native_incomplete_last) : Py_NewRef(Py_None),
        "label_slots", ANOTA_DFSAN_NATIVE_LABEL_SLOTS,
        "label_slots_used", used,
        "label_slots_exhausted", PyBool_FromLong(native_label_slots_exhausted));
}

static PyMethodDef taint_methods[] = {
    {"CLEAR", taint_clear, METH_O, "Revoke the sources reaching this object, including container members."},
    {"CLEAR_ALL", taint_clear_all, METH_NOARGS, "Revoke all taint sources of this interpreter, including derived labels."},
    {"IS_TAINTED", taint_is_tainted, METH_O, "Inspect active taint, including builtin container members."},
    {"WALK_STATS", taint_walk_stats, METH_NOARGS,
     "Taint graph walk statistics: objects visited, incomplete walks, limit."},
    {"MODE", taint_mode_method, METH_NOARGS,
     "The taint model: 'explicit' (default) or 'implicit' (ANOTA_TAINT_MODE)."},
    {"NATIVE_STATUS", taint_native_status, METH_NOARGS,
     "Native (DFSan) taint status: incomplete-call count, last reason, label slot use."},
    {NULL, NULL}
};
static PyGetSetDef taint_getset[] = {
    {"ENVIRON", taint_environ_get, NULL,
     "ANOTA_TAINT(ANOTA_TAINT.ENVIRON, Sink=[...]): the environment values the process "
     "inherited at start-up are the source; values the program wrote are not.", NULL},
    {NULL}
};
static PyTypeObject Taint_Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "ANOTA_TAINT",
    .tp_basicsize = sizeof(PyObject),
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_call = _PyAnota_Taint,
    .tp_methods = taint_methods,
    .tp_getset = taint_getset,
};
PyObject *
_PyAnotaTaint_GetSingleton(void)
{
    if (PyType_Ready(&Taint_Type) < 0) return NULL;
    return PyObject_New(PyObject, &Taint_Type);
}

int
_PyAnotaTaint_ExportBuffer(PyObject *source, void *buf, Py_ssize_t size)
{
    Py_ssize_t taint_id;
    unsigned int native_label;

    if (source == NULL || buf == NULL || size <= 0) {
        return 0;
    }
    if (!ensure_dfsan_symbols()) {
        return 0;
    }

    taint_id = get_taint_id(source);
    if (taint_id <= 0) {
        dfsan_set_label_fn(0, buf, (size_t)size);
        return 0;
    }

    native_label = native_label_for_taint_id(taint_id);
    if (native_label == 0) {
        native_export_failures++;
        return 0;
    }

    dfsan_set_label_fn((anota_dfsan_label)native_label, buf, (size_t)size);
    return 0;
}

int
_PyAnotaTaint_ImportBuffer(PyObject *target, const void *buf, Py_ssize_t size)
{
    PyObject *taint_ids;
    PyObject *sources;
    unsigned int native_label;

    if (target == NULL || buf == NULL || size <= 0) {
        return 0;
    }
    if (!ensure_dfsan_symbols()) {
        return 0;
    }

    native_label = (unsigned int)dfsan_read_label_fn(buf, (size_t)size);
    if (native_label == 0) {
        return 0;
    }

    taint_ids = PySet_New(NULL);
    if (taint_ids == NULL) {
        return -1;
    }

    if (add_object_taint_to_set(taint_ids, target) < 0 ||
        add_native_label_ids_to_set(taint_ids, native_label) < 0) {
        Py_DECREF(taint_ids);
        return -1;
    }

    sources = build_source_tuple(taint_ids);
    if (sources == NULL) {
        return -1;
    }

    if (apply_sources_to_target(target, sources) < 0) {
        Py_DECREF(sources);
        return -1;
    }

    Py_DECREF(sources);
    return 0;
}

ANOTA_HOOK_ALIGN void
_PyAnotaTaint_NativeCallBegin(void)
{
    native_sink_violation_pending = 0;
    native_sink_violation_message[0] = '\0';
}

int
_PyAnotaTaint_RecordNativeSinkLabel(const char *sink_name, int fd, unsigned int label)
{
    int sink_match;

    if (label == 0) {
        return 0;
    }

    sink_match = native_label_has_default_write_sink(label);
    if (sink_match < 0) {
        return -1;
    }
    if (!sink_match) {
        return 0;
    }

    native_sink_violation_pending = 1;
    PyOS_snprintf(
        native_sink_violation_message,
        sizeof(native_sink_violation_message),
        "%.128s(fd=%d)",
        sink_name ? sink_name : "native-sink",
        fd);
    return -1;
}

ANOTA_HOOK_ALIGN int
_PyAnotaTaint_NativeCallEnd(PyObject *func)
{
    if (!native_sink_violation_pending) {
        return 0;
    }

    char func_text[512], detail[1024], human[1024];
    _PyAnotaReport_DescribeCallable(func, func_text, sizeof(func_text));
    PyOS_snprintf(detail, sizeof(detail), "tainted data reached native sink %s",
                  native_sink_violation_message);
    PyOS_snprintf(human, sizeof(human), "%s via %s", detail, func_text);
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_TAINT,
        .op = "native-sink",
        .target = native_sink_violation_message,
        .detail = detail,
        .policy = "ANOTA_TAINT default write sink",
        .message = human,
        .exc_message = "ANOTA_TAINT native sink violation",
    };
    native_sink_violation_pending = 0;
    int rc = _PyAnotaReport_Violation(&report);
    native_sink_violation_message[0] = '\0';
    return rc;
}

static int
func_is_external_c_extension(PyObject *func)
{
#ifdef HAVE_DLOPEN
    Dl_info info;
    const char *filename;
    const char *suffix;

    if (!PyCFunction_Check(func) && !PyCMethod_Check(func)) {
        return 0;
    }
    if (dladdr((void *)PyCFunction_GET_FUNCTION(func), &info) == 0) {
        return 0;
    }
    filename = info.dli_fname;
    if (filename == NULL) {
        return 0;
    }
    suffix = strrchr(filename, '.');
    if (suffix == NULL) {
        return 0;
    }
    if (strcmp(suffix, ".so") == 0) {
        return 1;
    }
    return strstr(filename, ".so.") != NULL;
#else
    return 0;
#endif
}

static int
result_supports_precise_native_taint(PyObject *result)
{
    if (result == NULL) {
        return 0;
    }
    return PyBytes_Check(result) ||
           PyByteArray_Check(result) ||
           PyUnicode_Check(result);
}

static int
apply_precise_native_postcall(PyObject *func,
                              PyObject **presult,
                              PyObject *survivors,
                              int failed_export,
                              int uncovered)
{
    PyObject *taint_ids;
    PyObject *sources;
    PyObject *result = *presult;
    int unlabelled;

    if (!func_is_external_c_extension(func) ||
        !extension_has_dfsan_capability(func)) {
        return 0;
    }
    if (!ensure_dfsan_symbols()) {
        native_incomplete(func, "DFSan runtime not loaded");
        return 0;
    }
    if (uncovered) {
        native_incomplete(func, "tainted argument of a type DFSan cannot observe");
        return 0;
    }
    unlabelled = failed_export ? 1 : native_sources_unlabelled(survivors);
    if (unlabelled < 0) {
        return -1;
    }
    if (unlabelled) {
        native_incomplete(func, "DFSan label slots exhausted");
        return 0;
    }
    if (!result_supports_precise_native_taint(result)) {
        return 0;
    }
    if (is_shared_object(result)) {
        if (PyTuple_GET_SIZE(survivors) > 0) {
            native_incomplete(func, "shared (cached) result tracked at the boundary");
        }
        return 0;
    }

    taint_ids = PySet_New(NULL);
    if (taint_ids == NULL) {
        return -1;
    }

    if (add_object_taint_to_set(taint_ids, result) < 0) {
        Py_DECREF(taint_ids);
        return -1;
    }

    if (add_object_taint_to_set(taint_ids, func) < 0) {
        Py_DECREF(taint_ids);
        return -1;
    }

    sources = build_source_tuple(taint_ids);
    if (sources == NULL) {
        return -1;
    }

    PyObject *filtered = filter_sanitized_sources(func, sources, 0);
    Py_ssize_t before = PyTuple_GET_SIZE(sources);
    Py_DECREF(sources);
    sources = filtered;
    if (sources == NULL) return -1;
    if (PyTuple_GET_SIZE(sources) < before) {
        if (copy_on_sanitize(presult, sources) < 0) {
            Py_DECREF(sources);
            return -1;
        }
    }
    if (apply_sources_to_target_ref(presult, sources) < 0) {
        Py_DECREF(sources);
        return -1;
    }

    if (PyTuple_GET_SIZE(sources) > 0 && _PyAnotaReport_TraceEnabled()) {
        char func_text[512], result_text[512], line[1100];
        _PyAnotaReport_DescribeCallable(func, func_text, sizeof(func_text));
        _PyAnotaReport_DescribeObject(*presult, result_text, sizeof(result_text));
        PyOS_snprintf(line, sizeof(line),
                      "ANOTA_TAINT native propagation: call to %s returned %s (tainted)",
                      func_text, result_text);
        _PyAnotaReport_Trace(line);
    }

    Py_DECREF(sources);
    return 1;
}

/* --- Python-level ANOTA_TAINT builtin --------------------------------- */

PyObject *
_PyAnota_Taint(PyObject *self, PyObject *args, PyObject *kwds)
{
    static char *kwlist[] = {"obj", "sanitization", "Sink", "deep", NULL};
    PyObject *obj;
    PyObject *sanitization = Py_None;
    PyObject *sink = Py_None;
    int deep = 0;
    const PyObject *temporary = taint_call_temporary;

    taint_call_temporary = NULL;
    if (!PyArg_ParseTupleAndKeywords(
            args, kwds, "O|OO$p:ANOTA_TAINT", kwlist,
            &obj, &sanitization, &sink, &deep)) {
        return NULL;
    }
    if (obj == &environ_marker) {
        return register_environ_source(sanitization, sink);
    }
    deep = deep && (PyDict_Check(obj) || PyList_Check(obj) || PyTuple_Check(obj) || PyAnySet_Check(obj));

    return register_source(obj, sanitization, sink,
                           temporary == obj && Py_REFCNT(obj) == 2, deep ? obj : NULL);
}

/* --- sink checks for various call paths ------------------------------- */

static int
bridge_covered(PyObject *obj)
{
    return obj == Py_None || PyBytes_CheckExact(obj) || PyByteArray_CheckExact(obj) ||
           PyUnicode_CheckExact(obj);
}

static int
native_input_uncovered(PyObject *func, PyObject *const *args, Py_ssize_t nargs,
                       PyObject *kwargs)
{
    PyObject *self;
    if (!func_is_external_c_extension(func) || !extension_has_dfsan_capability(func)) {
        return 0;
    }
    self = PyCFunction_GET_SELF(func);
    if (self != NULL && !PyModule_Check(self) && !bridge_covered(self) &&
        _PyAnotaTaint_IsTainted(self)) {
        return 1;
    }
    for (Py_ssize_t i = 0; i < nargs; i++) {
        if (!bridge_covered(args[i]) && _PyAnotaTaint_IsTainted(args[i])) {
            return 1;
        }
    }
    if (kwargs != NULL) {
        PyObject *key, *value;
        Py_ssize_t pos = 0;
        while (PyDict_Next(kwargs, &pos, &key, &value)) {
            if (!bridge_covered(value) && _PyAnotaTaint_IsTainted(value)) {
                return 1;
            }
        }
    }
    return 0;
}

static uintptr_t
sanitizer_receiver(uintptr_t recv)
{
    return recv == RECV_AMBIGUOUS ? 0 : recv;
}

static PyObject *
wrap_call_context(PyObject *sources, int uncovered, uintptr_t recv_hint, PyObject *handle)
{
    if (sources == NULL) {
        Py_XDECREF(handle);
        return NULL;
    }
    if (handle == NULL) {
        handle = Py_NewRef(Py_None);
    }
    return Py_BuildValue("(NniNN)", sources, native_export_failures, uncovered,
                         PyLong_FromVoidPtr((void *)recv_hint), handle);
}



static PyObject *
unwrap_call_context(PyObject *context, int *failed_export, int *uncovered,
                    uintptr_t *recv_hint, PyObject **handle)
{
    *failed_export = 0;
    *uncovered = 0;
    *recv_hint = 0;
    *handle = NULL;
    if (PyTuple_GET_SIZE(context) == 5 &&
        PyTuple_Check(PyTuple_GET_ITEM(context, 0)) &&
        PyLong_Check(PyTuple_GET_ITEM(context, 1))) {
        Py_ssize_t before = PyLong_AsSsize_t(PyTuple_GET_ITEM(context, 1));
        *failed_export = before != native_export_failures;
        *uncovered = PyLong_AsLong(PyTuple_GET_ITEM(context, 2)) != 0;
        *recv_hint = (uintptr_t)PyLong_AsVoidPtr(PyTuple_GET_ITEM(context, 3));
        if (PyTuple_Check(PyTuple_GET_ITEM(context, 4))) {
            *handle = PyTuple_GET_ITEM(context, 4);
        }
        return PyTuple_GET_ITEM(context, 0);
    }
    return context;
}

ANOTA_HOOK_ALIGN PyObject *
_PyAnotaTaint_CheckVectorcall(PyThreadState *tstate,
                              PyObject *func,
                              PyObject *const *stack,
                              Py_ssize_t nargs,
                              Py_ssize_t nkwargs,
                              PyObject *kwnames)
{
    (void)tstate;
    if (Py_TYPE(func) == &Taint_Type) {
        PyObject *obj = nargs >= 1 ? stack[0] : NULL;
        for (Py_ssize_t i = 0; obj == NULL && i < nkwargs; i++) {
            if (_PyUnicode_EqualToASCIIString(PyTuple_GET_ITEM(kwnames, i), "obj")) {
                obj = stack[nargs + i];
            }
        }
        taint_call_temporary = obj != NULL && Py_REFCNT(obj) == 1 ? obj : NULL;
        return PyTuple_New(0);
    }
    if (active_state() == NULL || _PyAnotaPolicy_IsControl(func))
        return PyTuple_New(0);
    PyObject *handle = NULL;
    PyObject *sources = collect_vectorcall_sources(func, stack, nargs, kwnames, &handle);
    if (sources == NULL) {
        Py_XDECREF(handle);
        return NULL;
    }
    return wrap_call_context(sources,
                             native_input_uncovered(func, stack, nargs + nkwargs, NULL),
                             sanitizer_receiver(call_receiver(func, stack, nargs, kwnames, NULL)),
                             handle);
}

PyObject *
_PyAnotaTaint_CheckTupleDictCall(PyThreadState *tstate,
                                 PyObject *func,
                                 PyObject *args_tuple,
                                 PyObject *kwargs_dict)
{
    (void)tstate;
    if (active_state() == NULL || _PyAnotaPolicy_IsControl(func))
        return PyTuple_New(0);
    PyObject *handle = NULL;
    PyObject *sources = collect_tupledict_sources(func, args_tuple, kwargs_dict, &handle);
    if (sources == NULL) {
        Py_XDECREF(handle);
        return NULL;
    }
    return wrap_call_context(
        sources,
        native_input_uncovered(func,
                               args_tuple ? &PyTuple_GET_ITEM(args_tuple, 0) : NULL,
                               args_tuple ? PyTuple_GET_SIZE(args_tuple) : 0,
                               kwargs_dict),
        sanitizer_receiver(call_receiver(
            func, args_tuple ? &PyTuple_GET_ITEM(args_tuple, 0) : NULL,
            args_tuple ? PyTuple_GET_SIZE(args_tuple) : 0, NULL, kwargs_dict)),
        handle);
}

/* --- post-call sanitizer handling ------------------------------------- */

void
_PyAnotaTaint_PostCall(PyObject *func, PyObject *result, PyObject *taint_sources)
{
    PyObject *tmp = result;
    if (result == NULL) {
        return;
    }
    Py_INCREF(tmp);
    BORROWED_TARGET_BEGIN();
    _PyAnotaTaint_PostCallRef(func, &tmp, taint_sources);
    BORROWED_TARGET_END();
    if (tmp == NULL) {
        PyErr_Clear();
        report_label_incomplete("propagation", "a call result (legacy API)");
    }
    else if (tmp != result) {
        report_label_incomplete("propagation",
                                "a shared call result (legacy API, use _PyAnotaTaint_PostCallRef)");
    }
    Py_XDECREF(tmp);
}

ANOTA_HOOK_ALIGN void
_PyAnotaTaint_PostCallRef(PyObject *func, PyObject **presult, PyObject *taint_sources)
{
    PyObject *all = NULL, *combined = NULL, *survivors = NULL, *handle;
    int precise_native;
    int untainted;
    int failed_export;
    int uncovered;
    uintptr_t recv_hint;

    if (*presult == NULL || taint_sources == NULL || active_state() == NULL ||
        _PyAnotaPolicy_IsControl(func)) {
        return;
    }
    taint_sources = unwrap_call_context(taint_sources, &failed_export, &uncovered,
                                        &recv_hint, &handle);
    untainted = !taint_implicit() && untainted_result_callable(func);
    if (!untainted && handle != NULL) {
        int is_handle = handle_result(func, *presult);
        if (is_handle < 0) goto done;
        if (is_handle) {
            taint_sources = handle;
        }
    }

    if (untainted) {
        all = PySet_New(NULL);
        if (all == NULL || add_object_taint_to_set(all, func) < 0) goto done;
        if (PySet_GET_SIZE(all) == 0) goto done;
    }
    else {
        all = PySet_New(taint_sources);
        if (all == NULL || add_object_taint_to_set(all, *presult) < 0) goto done;
    }
    combined = build_source_tuple(all);
    all = NULL;
    if (combined == NULL) goto done;
    survivors = filter_sanitized_sources(func, combined, recv_hint);
    if (survivors == NULL) goto done;

    precise_native = apply_precise_native_postcall(func, presult, survivors,
                                                   failed_export, uncovered);
    if (precise_native != 0) goto done;

    if (PyTuple_GET_SIZE(survivors) > 0 && is_shared_object(*presult) &&
        !copyable_value(*presult)) {
        int own = callable_has_active_label(func, survivors);
        if (own < 0) goto done;
        if (own) {
            report_label_incomplete("propagation",
                                    "a callable source's singleton result (None, bool, type)");
        }
    }

    if (PyTuple_GET_SIZE(survivors) < PyTuple_GET_SIZE(combined) &&
        copy_on_sanitize(presult, survivors) < 0) {
        goto done;
    }
    if (apply_sources_to_target_ref(presult, survivors) == 0 &&
        PyTuple_GET_SIZE(survivors) > 0 && _PyAnotaReport_TraceEnabled()) {
        char func_text[512], result_text[512], line[1100];
        _PyAnotaReport_DescribeCallable(func, func_text, sizeof(func_text));
        _PyAnotaReport_DescribeObject(*presult, result_text, sizeof(result_text));
        PyOS_snprintf(line, sizeof(line),
                      "ANOTA_TAINT propagation: call to %s returned %s (tainted)",
                      func_text, result_text);
        _PyAnotaReport_Trace(line);
    }

 done:
    Py_XDECREF(all);
    Py_XDECREF(combined);
    Py_XDECREF(survivors);
    if (PyErr_Occurred()) {
        Py_CLEAR(*presult);
    }
}

/* --- propagation helpers ---------------------------------------------- */

static void
propagate_ref(PyObject *left, PyObject *right, PyObject **presult,
              int container_shallow)
{
    PyObject *taint_ids = NULL, *sources = NULL;
    int rc;

    if (*presult == NULL || active_state() == NULL) return;

    taint_ids = PySet_New(NULL);
    if (taint_ids == NULL) goto fail;
    walk_incomplete = 0;
    if (!taint_implicit() && !container_shallow && entries_object(*presult)) {
        rc = add_object_taint_to_set(taint_ids, left) < 0 ||
             add_object_taint_to_set(taint_ids, right) < 0 ? -1 : 0;
    }
    else if (container_shallow && !taint_implicit()) {
        rc = add_object_taint_to_set(taint_ids, left) < 0 ||
             collect_deep(taint_ids, right) < 0 ? -1 : 0;
    }
    else {
        rc = collect_deep(taint_ids, left) < 0 ||
             collect_deep(taint_ids, right) < 0 ? -1 : 0;
    }
    if (rc < 0 || add_object_taint_to_set(taint_ids, *presult) < 0) goto fail;
    if (walk_incomplete &&
        add_all_active_origins(taint_ids, "propagation", "operands of an operation") < 0) {
        goto fail;
    }
    sources = build_source_tuple(taint_ids);
    taint_ids = NULL;
    if (sources == NULL) goto fail;
    if (apply_sources_to_target_ref(presult, sources) < 0) goto fail;
    if (PyTuple_GET_SIZE(sources) > 0 && _PyAnotaReport_TraceEnabled()) {
        char l_text[384], r_text[384], res_text[384], line[1200];
        _PyAnotaReport_DescribeObject(left ? left : Py_None, l_text, sizeof(l_text));
        _PyAnotaReport_DescribeObject(right ? right : Py_None, r_text, sizeof(r_text));
        _PyAnotaReport_DescribeObject(*presult, res_text, sizeof(res_text));
        PyOS_snprintf(line, sizeof(line), "ANOTA_TAINT propagation: %s, %s -> %s",
                      l_text, r_text, res_text);
        _PyAnotaReport_Trace(line);
    }
    Py_DECREF(sources);
    return;

 fail:
    Py_XDECREF(taint_ids);
    Py_XDECREF(sources);
    if (!PyErr_Occurred()) {
        PyErr_NoMemory();
    }
    Py_CLEAR(*presult);
}

void
_PyAnotaTaint_Propagate(PyObject *source, PyObject *target)
{
    _PyAnotaTaint_PropagateBinary(source, NULL, target);
}

void
_PyAnotaTaint_PropagateBinary(PyObject *left, PyObject *right, PyObject *result)
{
    PyObject *tmp = result;
    if (result == NULL) {
        return;
    }
    Py_INCREF(tmp);
    BORROWED_TARGET_BEGIN();
    propagate_ref(left, right, &tmp, 0);
    BORROWED_TARGET_END();
    if (tmp == NULL) {
        PyErr_Clear();
        report_label_incomplete("propagation", "an operation result (legacy API)");
    }
    else if (tmp != result) {
        report_label_incomplete("propagation",
                                "a shared operation result (legacy API, use the Ref variant)");
    }
    Py_XDECREF(tmp);
}

void
_PyAnotaTaint_PropagateRef(PyObject *source, PyObject **target)
{
    propagate_ref(source, NULL, target, 0);
}

void
_PyAnotaTaint_PropagateBinaryRef(PyObject *left, PyObject *right, PyObject **result)
{
    propagate_ref(left, right, result, 0);
}

void
_PyAnotaTaint_PropagateSubscrRef(PyObject *container, PyObject *key, PyObject **result)
{
    propagate_ref(container, key, result, 1);
}

int
_PyAnotaTaint_PropagateMatchKeys(PyObject *subject, PyObject *keys, PyObject *values)
{
    if (active_state() == NULL || !PyTuple_Check(keys) || !PyTuple_Check(values) ||
        PyTuple_GET_SIZE(keys) != PyTuple_GET_SIZE(values)) {
        return 0;
    }
    for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(values); i++) {
        PyObject **item = &((PyTupleObject *)values)->ob_item[i];
        propagate_ref(subject, PyTuple_GET_ITEM(keys, i), item, 1);
        if (*item == NULL) {
            return -1;
        }
    }
    return 0;
}

int
_PyAnotaTaint_PrepareInplace(PyObject *left, PyObject *right)
{
    PyObject *ids, *sources;
    int rc, containers;
    if (active_state() == NULL || left == NULL || right == NULL) {
        return 0;
    }
    containers = PyList_Check(left) || PyDict_Check(left) || PySet_Check(left) ||
                 deque_object(left);
    if (!containers && !data_accumulator(left)) {
        return 0;
    }
    ids = PySet_New(NULL);
    if (ids == NULL) {
        return -1;
    }
    walk_incomplete = 0;
    if (containers && !taint_implicit()) {
        rc = add_object_taint_to_set(ids, left) < 0 ||
             add_object_taint_to_set(ids, right) < 0 ||
             (PyDict_Check(left) && label_pair_items(right, ids) < 0) ? -1 : 0;
    }
    else {
        rc = collect_deep(ids, left) < 0 || collect_deep(ids, right) < 0 ? -1 : 0;
    }
    if (rc == 0 && walk_incomplete) {
        rc = add_all_active_origins(ids, "propagation", "operands of an operation");
    }
    if (rc < 0 || PySet_GET_SIZE(ids) == 0) {
        Py_DECREF(ids);
        return rc;
    }
    sources = build_source_tuple(ids);
    if (sources == NULL) {
        return -1;
    }
    rc = apply_sources_to_target(left, sources);
    Py_DECREF(sources);
    return rc;
}

void
_PyAnotaTaint_PropagateElementRef(PyObject *src, PyObject **result)
{
    if (active_state() == NULL || *result == NULL || src == NULL ||
        _PyAnotaLabel_Get(src) == 0) {
        return;
    }
    propagate_ref(src, NULL, result, 1);
}

int
_PyAnotaTaint_PropagateOwnLabel(PyObject *src, PyObject *target)
{
    PyObject *tmp;
    if (active_state() == NULL || src == NULL || target == NULL ||
        _PyAnotaLabel_Get(src) == 0) {
        return 0;
    }
    Py_INCREF(target);
    tmp = target;
    propagate_ref(src, NULL, &tmp, 1);
    if (tmp == NULL) {
        return -1;
    }
    Py_DECREF(tmp);
    return 0;
}

int
_PyAnotaTaint_PropagateDictValues(PyObject *dict)
{
    PyObject *key, *value;
    Py_ssize_t pos = 0;
    Py_hash_t hash;
    int exact_keys = 1;
    if (active_state() == NULL || dict == NULL || _PyAnotaLabel_Get(dict) == 0) {
        return 0;
    }
    while (_PyDict_Next(dict, &pos, &key, &value, &hash)) {
        exact_keys &= PyUnicode_CheckExact(key);
    }
    pos = 0;
    while (_PyDict_Next(dict, &pos, &key, &value, &hash)) {
        PyObject *v = value;
        Py_INCREF(v);
        propagate_ref(dict, NULL, &v, 1);
        if (v == NULL) {
            return -1;
        }
        if (v != value && !exact_keys) {
            Py_DECREF(v);
        }
        else if (v != value) {
            int rc = _PyDict_SetItem_KnownHash(dict, key, v, hash);
            Py_DECREF(v);
            if (rc < 0) {
                return -1;
            }
        }
        else {
            Py_DECREF(v);
        }
    }
    return 0;
}

int
_PyAnotaTaint_PropagateStarArgs(PyObject **pargs)
{
    PyObject *args = *pargs, *fresh;
    if (active_state() == NULL || args == NULL || _PyAnotaLabel_Get(args) == 0) {
        return 0;
    }
    fresh = _PyTuple_FromArray(&PyTuple_GET_ITEM(args, 0), PyTuple_GET_SIZE(args));
    if (fresh == NULL) {
        return -1;
    }
    if (_PyAnotaTaint_PropagateElements(args, &PyTuple_GET_ITEM(fresh, 0),
                                        PyTuple_GET_SIZE(fresh)) < 0) {
        Py_DECREF(fresh);
        return -1;
    }
    Py_SETREF(*pargs, fresh);
    return 0;
}

void
_PyAnotaTaint_PropagateAttrRef(PyObject *obj, PyObject *name, PyObject **result)
{
    if (active_state() == NULL || *result == NULL || _PyAnotaLabel_Get(obj) == 0 ||
        !native_getter(obj, name)) {
        return;
    }
    propagate_ref(obj, NULL, result, 1);
}

int
_PyAnotaTaint_PropagateElements(PyObject *src, PyObject **items, Py_ssize_t n)
{
    if (active_state() == NULL || src == NULL || _PyAnotaLabel_Get(src) == 0) {
        return 0;
    }
    for (Py_ssize_t i = 0; i < n; i++) {
        propagate_ref(src, NULL, &items[i], 1);
        if (items[i] == NULL) {
            return -1;
        }
    }
    return 0;
}

int
_PyAnotaTaint_IsController(PyObject *obj)
{ return Py_TYPE(obj) == &Taint_Type; }

static int
sink_check_arg(PyObject *func, call_ident id, PyObject *arg, PyObject *key, int containers)
{
    int fields = taint_field_depth() > 0 && explicit_sink_hit(id) && field_walkable(arg);
    if (!containers && !fields) {
        return 0;
    }
    PyObject *sources = PySet_New(NULL);
    PyObject *field_sources = fields ? PySet_New(NULL) : NULL;
    if (sources == NULL || (fields && field_sources == NULL)) {
        Py_XDECREF(sources);
        Py_XDECREF(field_sources);
        return -1;
    }
    walk_incomplete = 0;
    int rc = fields ? collect_sink(sources, arg, field_sources) : collect_deep(sources, arg);
    if (rc == 0 && walk_incomplete) {
        rc = add_all_active_origins(sources, "sink-call", "argument of a sink call");
    }
    int reported = 0;
    for (int part = 0; part < 2 && rc == 0 && !reported; part++) {
        PyObject *set = part == 0 ? sources : field_sources;
        Py_ssize_t pos = 0;
        PyObject *origin;
        Py_hash_t hash;
        while (set != NULL && rc == 0 && _PySet_NextEntry(set, &pos, &origin, &hash)) {
            Py_ssize_t taint_id = PyLong_AsSsize_t(origin);
            int sink;
            if (part == 0) {
                sink = is_sink_for_taint_id(taint_id, func, id);
            }
            else {
                taint_state *st = cur_state();
                sink = st != NULL ? policy_identity_match(st->sinks, taint_id, id) : 0;
            }
            if (sink < 0) {
                rc = -1;
            }
            else if (sink) {
                rc = report_sink_violation(func, arg, key, origin);
                reported = 1;
                break;
            }
        }
    }
    Py_DECREF(sources);
    Py_XDECREF(field_sources);
    return rc < 0 ? -1 : 0;
}

static int
entry_check_arg(PyObject *func, call_ident id, PyObject *arg, PyObject *key)
{
    return sink_check_arg(func, id, arg, key, 1);
}

int
_PyAnotaTaint_OnEffectiveCall(const _PyAnotaEffectiveCall *call)
{
    PyObject *func = call->callable;
    call_ident id = unbound_identity(func);
    PyObject *const *args = call->args;
    Py_ssize_t nargs = call->nargs;
    PyObject *self = NULL;

    taint_state *st = active_state();
    if (st == NULL) {
        return 0;
    }
    if (!sink_index_hit(st, id) && !(st->default_write_active && default_write_sink_name(func))) {
        return 0;
    }
    if (_PyAnotaPolicy_IsControl(func)) {
        return 0;
    }
    int tuple_form = call->argstuple != NULL;
    if (tuple_form) {
        args = &PyTuple_GET_ITEM(call->argstuple, 0);
        nargs = PyTuple_GET_SIZE(call->argstuple);
    }
    if (PyCFunction_Check(func)) {
        self = PyCFunction_GET_SELF(func);
        if (self != NULL && is_module_function(func)) {
            self = NULL;
        }
    }
    else if (id.kind != IDENT_OBJECT) {
        id.recv = call_receiver(func, args, nargs,
                                tuple_form ? NULL : call->kwnames,
                                tuple_form ? call->kwdict : NULL);
    }
    if (self != NULL && entry_check_arg(func, id, self, NULL) < 0) {
        return -1;
    }
    for (Py_ssize_t i = 0; i < nargs; i++) {
        if (entry_check_arg(func, id, args[i], NULL) < 0) {
            return -1;
        }
    }
    if (!tuple_form && call->kwnames != NULL) {
        for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(call->kwnames); i++) {
            if (entry_check_arg(func, id, call->args[nargs + i],
                                PyTuple_GET_ITEM(call->kwnames, i)) < 0) {
                return -1;
            }
        }
    }
    if (tuple_form && call->kwdict != NULL) {
        PyObject *key, *value;
        Py_ssize_t pos = 0;
        while (PyDict_Next(call->kwdict, &pos, &key, &value)) {
            if (entry_check_arg(func, id, value, key) < 0) {
                return -1;
            }
        }
    }
    return 0;
}
