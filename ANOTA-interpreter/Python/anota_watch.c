#include "Python.h"
#include "anota_watch.h"
#include "anota_policy.h"
#include "anota_taint.h"
#include "methodobject.h"
#include "pycore_pystate.h"   // _PyThreadState_GET()
#include "pycore_pyerrors.h"  // _PyErr_SetString
#include "pycore_interp.h"
#include "pycore_long.h"
#include "pycore_gc.h"
#include "pycore_anota_call.h"
#include "anota_report.h"
#include "frameobject.h"
#include "genobject.h"
#include <math.h>
#include <time.h>
#include <string.h>

#if defined(__linux__) && defined(__x86_64__)
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define ANOTA_MODE_R 0x01
#define ANOTA_MODE_W 0x02
#define ANOTA_MODE_X 0x04

enum {
    WK_OBJECT = 0,
    WK_ATTR = 1,
    WK_ITEM = 2,
    WK_POS = 3,
    WK_FAST = 4,
    WK_DEREF = 5,
    WK_CELL = 6,
};

enum {
    WT_OWNER = 0,
    WT_SLOT = 1,
    WT_TYPE = 2,
    WT_TYPE_SUB = 3,
    WT_NKINDS = 4,
};

#define WQ_RANGE 10
#define WQ_ALL   11
#define WQ_ATTRS 12

enum {
    TOK_ACTIVE = 0, TOK_TKIND, TOK_TARGET, TOK_MKIND, TOK_KEY, TOK_POS,
    TOK_BITS, TOK_ALLOW, TOK_IMPLS, TOK_WHEN, TOK_WHERE, TOK_WHEN_ERR, TOK_LEN
};

typedef struct {
    unsigned char kind, allow, block;
    PyObject *key;
    Py_ssize_t pos;
    PyObject *impls;
    PyObject *when;
    PyObject *token;
} WMember;

typedef struct {
    PyObject *owner;
    unsigned char obj_allow, obj_block, has_obj;
    unsigned char has_cobj;
    Py_ssize_t nmembers, cap;
    WMember *members;
} WEntry;

typedef struct {
    Py_ssize_t n;
    WEntry *entries;
    Py_ssize_t *slots;
    size_t mask;
    Py_ssize_t nbacked;
    Py_ssize_t *backed;
} WTable;

typedef struct {
    int kind;
    PyObject *key;
    Py_ssize_t lo;
    Py_ssize_t step, count;
    int stored;
} WQuery;

static WTable w_tables[WT_NKINDS];
static int w_tmpl_any = 0, w_tmpl_members = 0;
static int w_tmpl_obj = 0;
#define W_TMPL_FAST 4
static PyObject *w_tmpl_fast[W_TMPL_FAST];
static int w_tmpl_fast_n = -1;

typedef struct { PyObject *dict, *owner; } WTDict;
static WTDict *w_td = NULL;
static size_t w_td_mask = 0;
static Py_ssize_t w_td_n = 0, w_td_limit = 0;
static void w_td_clear(void);
static int w_tmpl_covers(PyObject *obj, int members_only);

static PyObject *w_slot_cells = NULL;
static Py_ssize_t w_slot_cells_pruned = 0;

static PyObject **w_xdescr = NULL;
static Py_ssize_t w_xdescr_n = 0;
static int w_x_active = 0, w_r_active = 0;
static int w_mx_active = 0;
static int w_mx_namespace_write(uintptr_t sp, PyObject *dict, const WQuery *q);
static uint64_t w_generation = 0;
uint64_t _PyAnota_WatchGeneration = 0;
static void w_bury(PyObject *obj);
static void w_release_graveyard(void);
static void w_prune_slot_cells(void);
static int w_prune_pending = 0;

static void
w_finish(void)
{
    if (w_prune_pending) {
        w_prune_pending = 0;
        if (w_slot_cells != NULL) {
            w_prune_slot_cells();
        }
    }
    w_release_graveyard();
}

int _PyAnota_WatchActive = 0;

typedef struct {
    PyObject_HEAD
    PyObject *records;
} AnotaWatchObject;

static PyTypeObject AnotaWatch_Type;
static PyTypeObject AnotaWatchSelector_Type;
static PyObject *anota_singleton = NULL;

#ifndef CLOCK_MONOTONIC_RAW
#define CLOCK_MONOTONIC_RAW CLOCK_MONOTONIC
#endif

typedef struct {
    double mean[2];
    double m2[2];
    double n[2];
} AnotaConTTest;

#if defined(__linux__) && defined(__x86_64__)
typedef struct {
    uintptr_t address;
    unsigned long long dr7;
} AnotaNativeWatchSpec;

typedef struct {
    int kind;
    int signal_no;
    int slot;
    int error_no;
    unsigned long long dr6;
    unsigned long long address;
} AnotaNativeWatchMessage;

#define ANOTA_NATIVE_MSG_READY 1
#define ANOTA_NATIVE_MSG_EVENT 2
#define ANOTA_NATIVE_MSG_DONE 3
#define ANOTA_NATIVE_MSG_ERROR 4
#endif

static int w_str_ready(PyObject *s);

static int
w_str_eq(PyObject *a, PyObject *b, int on_error)
{
    if (a == b) {
        return 1;
    }
    if (!w_str_ready(a) || !w_str_ready(b)) {
        return on_error;
    }
    return _PyUnicode_EQ(a, b);
}

static int
w_str_ready(PyObject *s)
{
    PyObject *et, *ev, *etb;
    int ok;
    if (PyUnicode_IS_READY(s)) {
        return 1;
    }
    PyErr_Fetch(&et, &ev, &etb);
    ok = PyUnicode_READY(s) == 0;
    PyErr_Clear();
    PyErr_Restore(et, ev, etb);
    return ok;
}

static inline int
w_is_attr_name(PyObject *name, const char *s)
{
    return PyUnicode_Check(name) && w_str_ready(name) &&
           _PyUnicode_EqualToASCIIString(name, s);
}

static int anota_native_watch_depth = 0;
static int access_check_depth = 0;

static int w_when_running = 0;
static __thread int w_when_suspended = 0;
static int w_cond_any = 0;
static int w_cond_state = 0;
#define W_COND_STATE_UPDATE() (w_cond_state = w_cond_any || w_when_running)
static struct {
    int active;
    uint64_t thread_id;
    void *frame;
    int lasti;
    uintptr_t sp;
    PyObject *token, *arg;
    int holds;
} w_when_memo;
#define W_CHECKS_SUSPENDED() \
    (access_check_depth || (w_when_running && w_when_suspended))

static int w_store_known = 0;
static PyObject *w_store_value = NULL;

static struct {
    int active;
    uint64_t thread_id;
    void *frame;
    int lasti;
    uintptr_t sp;
    PyObject *obj;
    PyObject *key;
    int key_owned;
    int has_pos;
    Py_ssize_t pos;
    unsigned char mode;
} last_watch_report;

static void
watch_dedupe_forget(void)
{
    if (last_watch_report.key_owned) {
        Py_CLEAR(last_watch_report.key);
    }
    last_watch_report.key = NULL;
    last_watch_report.key_owned = 0;
    last_watch_report.active = 0;
}

static void w_when_memo_forget_at(uintptr_t sp);

static inline void
watch_dedupe_enter(uintptr_t sp)
{
    if (last_watch_report.active &&
        last_watch_report.thread_id == PyThreadState_GET()->id &&
        sp >= last_watch_report.sp) {
        watch_dedupe_forget();
    }
    if (w_cond_state) {
        w_when_memo_forget_at(sp);
    }
}

static int
watch_keys_equal(PyObject *a, int a_owned, PyObject *b)
{
    if (a == b) {
        return 1;
    }
    if (a == NULL || b == NULL || !a_owned) {
        return 0;
    }
    if (PyUnicode_CheckExact(a) && PyUnicode_CheckExact(b)) {
        return w_str_eq(a, b, 0);
    }
    if (PyLong_CheckExact(a) && PyLong_CheckExact(b)) {
        int eq = PyObject_RichCompareBool(a, b, Py_EQ);
        if (eq < 0) {
            PyErr_Clear();
            return 0;
        }
        return eq;
    }
    return 0;
}

static int
watch_dedupe_report(uintptr_t sp, PyObject *obj, PyObject *key,
                    int has_pos, Py_ssize_t pos, unsigned char mode)
{
    PyThreadState *tstate = PyThreadState_GET();
    uint64_t thread_id = tstate->id;
    void *frame = tstate->frame;
    int lasti = tstate->frame ? tstate->frame->f_lasti : -1;
    if (last_watch_report.active && last_watch_report.thread_id == thread_id &&
        last_watch_report.frame == frame && last_watch_report.lasti == lasti &&
        sp < last_watch_report.sp &&
        last_watch_report.obj == obj && last_watch_report.mode == mode &&
        last_watch_report.has_pos == has_pos &&
        (has_pos ? last_watch_report.pos == pos
                 : watch_keys_equal(last_watch_report.key,
                                    last_watch_report.key_owned, key))) {
        return 1;
    }
    watch_dedupe_forget();
    last_watch_report.active = 1;
    last_watch_report.thread_id = thread_id;
    last_watch_report.frame = frame;
    last_watch_report.lasti = lasti;
    last_watch_report.sp = sp;
    last_watch_report.obj = obj;
    last_watch_report.mode = mode;
    last_watch_report.has_pos = has_pos;
    last_watch_report.pos = pos;
    if (!has_pos && key != NULL &&
        (PyUnicode_CheckExact(key) || PyLong_CheckExact(key))) {
        Py_INCREF(key);
        last_watch_report.key_owned = 1;
    }
    last_watch_report.key = has_pos ? NULL : key;
    return 0;
}

#if defined(__GNUC__) || defined(__clang__)
#define WATCH_STACK_POSITION(var) \
    uintptr_t var = (uintptr_t)__builtin_frame_address(0)
#else
#define WATCH_STACK_POSITION(var) \
    volatile char var##_marker = 0; \
    uintptr_t var = (uintptr_t)(void *)&var##_marker
#endif

/* --- helpers ---------------------------------------------------------- */

static inline AnotaWatchObject *
get_singleton_struct(void)
{
    return (AnotaWatchObject *)anota_singleton;
}

static inline int
anota_native_watch_reentrant(void)
{
    return anota_native_watch_depth > 0 || (w_when_running && w_when_suspended);
}

static void
anota_con_t_init(AnotaConTTest *ctx)
{
    ctx->mean[0] = ctx->mean[1] = 0.0;
    ctx->m2[0] = ctx->m2[1] = 0.0;
    ctx->n[0] = ctx->n[1] = 0.0;
}

static void
anota_con_t_push(AnotaConTTest *ctx, double x, int clazz)
{
    double delta;

    ctx->n[clazz] += 1.0;
    delta = x - ctx->mean[clazz];
    ctx->mean[clazz] += delta / ctx->n[clazz];
    ctx->m2[clazz] += delta * (x - ctx->mean[clazz]);
}

static double
anota_con_t_compute(AnotaConTTest *ctx)
{
    double var0;
    double var1;
    double den;

    if (ctx->n[0] < 2.0 || ctx->n[1] < 2.0) {
        return 0.0;
    }

    var0 = ctx->m2[0] / (ctx->n[0] - 1.0);
    var1 = ctx->m2[1] / (ctx->n[1] - 1.0);
    den = sqrt(var0 / ctx->n[0] + var1 / ctx->n[1]);
    if (den == 0.0) {
        return 0.0;
    }
    return (ctx->mean[0] - ctx->mean[1]) / den;
}

static long long
anota_con_now_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
        return -1;
    }
    return (long long)ts.tv_sec * 1000000000LL + (long long)ts.tv_nsec;
}

static PyObject *
normalize_call_args(PyObject *obj)
{
    if (PyTuple_Check(obj)) {
        Py_INCREF(obj);
        return obj;
    }
    return PyTuple_Pack(1, obj);
}

static PyObject *
con_call_args(PyObject *args)
{
    Py_ssize_t n = PyTuple_GET_SIZE(args);
    PyObject *fresh = PyTuple_New(n);
    if (fresh == NULL) {
        return NULL;
    }
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *item = PyTuple_GET_ITEM(args, i);
        PyObject *copy;
        if (PyUnicode_CheckExact(item) && PyUnicode_READY(item) == 0 &&
            PyUnicode_GET_LENGTH(item) > 1) {
            copy = _PyUnicode_Copy(item);
        }
        else if (PyBytes_CheckExact(item) && PyBytes_GET_SIZE(item) > 1) {
            copy = PyBytes_FromStringAndSize(PyBytes_AS_STRING(item),
                                             PyBytes_GET_SIZE(item));
        }
        else {
            Py_INCREF(item);
            copy = item;
        }
        if (copy == NULL) {
            Py_DECREF(fresh);
            return NULL;
        }
        if (copy != item) {
            _PyAnotaTaint_Propagate(item, copy);
        }
        PyTuple_SET_ITEM(fresh, i, copy);
    }
    return fresh;
}

/* Parse "R", "W", "X" combination into bitmask. */
static int
parse_modes(PyObject *modes, unsigned char *out_bits)
{
    const char *s;
    Py_ssize_t len, i;
    unsigned char bits = 0;

    if (!PyUnicode_Check(modes)) {
        PyErr_SetString(PyExc_TypeError, "modes must be a string like 'R', 'RW', or 'RWX'");
        return -1;
    }
    s = PyUnicode_AsUTF8AndSize(modes, &len);
    if (s == NULL) {
        return -1;
    }
    for (i = 0; i < len; i++) {
        switch (s[i]) {
        case 'R': case 'r':
            bits |= ANOTA_MODE_R;
            break;
        case 'W': case 'w':
            bits |= ANOTA_MODE_W;
            break;
        case 'X': case 'x':
            bits |= ANOTA_MODE_X;
            break;
        default:
            PyErr_Format(PyExc_ValueError,
                         "unknown mode character %c (expected 'R', 'W' or 'X')",
                         s[i]);
            return -1;
        }
    }
    if (bits == 0) {
        PyErr_SetString(PyExc_ValueError, "empty modes string");
        return -1;
    }
    *out_bits = bits;
    return 0;
}

static inline size_t
w_hash(const void *p)
{
    uint64_t x = (uint64_t)(uintptr_t)p;
    x ^= x >> 17;
    x *= 0x9E3779B97F4A7C15ULL;
    x ^= x >> 31;
    return (size_t)x;
}

static WEntry *
w_find(const WTable *t, const void *p)
{
    size_t i;
    if (t->n == 0) {
        return NULL;
    }
    i = w_hash(p) & t->mask;
    for (;;) {
        Py_ssize_t s = t->slots[i];
        if (s == 0) {
            return NULL;
        }
        if (t->entries[s - 1].owner == p) {
            return &t->entries[s - 1];
        }
        i = (i + 1) & t->mask;
    }
}

static void
w_table_free(WTable *t)
{
    for (Py_ssize_t i = 0; i < t->n; i++) {
        PyMem_Free(t->entries[i].members);
    }
    PyMem_Free(t->entries);
    PyMem_Free(t->slots);
    PyMem_Free(t->backed);
    memset(t, 0, sizeof(*t));
}

static inline int
w_denies(unsigned char allow, unsigned char block, unsigned char m)
{
    return (block & m) || (allow != 0 && !(allow & m));
}

static int
w_plain_key(PyObject *k, int depth)
{
    if (k == Py_None || PyUnicode_CheckExact(k) || PyBytes_CheckExact(k) ||
        PyLong_CheckExact(k) || PyBool_Check(k) || PyFloat_CheckExact(k)) {
        return 1;
    }
    if (PyTuple_CheckExact(k) && depth < 16) {
        for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(k); i++) {
            if (!w_plain_key(PyTuple_GET_ITEM(k, i), depth + 1)) {
                return 0;
            }
        }
        return 1;
    }
    return 0;
}

static int
w_plain_equal_ex(PyObject *a, PyObject *b, int depth, int on_error)
{
    if (a == b) {
        return 1;
    }
    if (PyUnicode_CheckExact(a)) {
        return PyUnicode_CheckExact(b) && w_str_eq(a, b, on_error);
    }
    if (PyBytes_CheckExact(a)) {
        return PyBytes_CheckExact(b) &&
               PyBytes_GET_SIZE(a) == PyBytes_GET_SIZE(b) &&
               memcmp(PyBytes_AS_STRING(a), PyBytes_AS_STRING(b),
                      (size_t)PyBytes_GET_SIZE(a)) == 0;
    }
    if (PyLong_Check(a) || PyFloat_Check(a)) {
        PyObject *res, *et, *ev, *etb;
        int eq;
        if (!PyLong_Check(b) && !PyFloat_Check(b)) {
            return 0;
        }
        PyErr_Fetch(&et, &ev, &etb);
        if (PyFloat_Check(a)) {
            res = PyFloat_Type.tp_richcompare(a, b, Py_EQ);
        }
        else if (PyFloat_Check(b)) {
            res = PyFloat_Type.tp_richcompare(b, a, Py_EQ);
        }
        else {
            res = PyLong_Type.tp_richcompare(a, b, Py_EQ);
        }
        eq = res == NULL || res == Py_NotImplemented ? on_error : (res == Py_True);
        Py_XDECREF(res);
        PyErr_Clear();
        PyErr_Restore(et, ev, etb);
        return eq;
    }
    if (PyTuple_CheckExact(a)) {
        Py_ssize_t n = PyTuple_GET_SIZE(a);
        if (!PyTuple_CheckExact(b) || PyTuple_GET_SIZE(b) != n || depth > 16) {
            return 0;
        }
        for (Py_ssize_t i = 0; i < n; i++) {
            if (!w_plain_equal_ex(PyTuple_GET_ITEM(a, i), PyTuple_GET_ITEM(b, i),
                                  depth + 1, on_error)) {
                return 0;
            }
        }
        return 1;
    }
    return 0;
}

static int
w_plain_equal(PyObject *a, PyObject *b, int depth)
{
    return w_plain_equal_ex(a, b, depth, 0);
}

static int
w_key_covers(PyObject *rule, PyObject *key, int stored)
{
    if (key == NULL) {
        return 0;
    }
    if (PySlice_Check(key) && !stored) {
        return PyLong_Check(rule);
    }
    if (!stored && Py_TYPE(key)->tp_hash == PyObject_HashNotImplemented) {
        return 0;
    }
    if (!w_plain_key(key, 0)) {
        return 1;
    }
    return w_plain_equal_ex(rule, key, 0, 1);
}

static inline int
w_member_x(const WMember *mb)
{
    return mb->impls != NULL && w_denies(mb->allow, mb->block, ANOTA_MODE_X);
}

static inline int
w_member_denies(const WMember *mb, unsigned char m)
{
    return w_denies(mb->allow, mb->block, m) ||
           (m == ANOTA_MODE_W && w_member_x(mb));
}

static int
w_member_same(const WMember *mb, int kind, PyObject *key, Py_ssize_t pos)
{
    if (mb->kind != kind) {
        return 0;
    }
    switch (kind) {
    case WK_ATTR:
        return w_str_eq(mb->key, key, 0);
    case WK_ITEM:
        return w_plain_equal(mb->key, key, 0);
    default:
        return mb->pos == pos;
    }
}

static WEntry *
w_table_insert(WTable *t, Py_ssize_t cap, PyObject *owner)
{
    size_t i = w_hash(owner) & t->mask;
    WEntry *e;
    for (;;) {
        Py_ssize_t s = t->slots[i];
        if (s == 0) {
            break;
        }
        if (t->entries[s - 1].owner == owner) {
            return &t->entries[s - 1];
        }
        i = (i + 1) & t->mask;
    }
    assert(t->n < cap);
    (void)cap;
    e = &t->entries[t->n];
    memset(e, 0, sizeof(*e));
    e->owner = owner;
    t->slots[i] = ++t->n;
    return e;
}

static int
w_entry_add(WEntry *e, int kind, PyObject *key, Py_ssize_t pos,
            unsigned char bits, int allow, PyObject *impls,
            PyObject *when, PyObject *token)
{
    WMember *mb = NULL;
    if (kind == WK_OBJECT && when == NULL) {
        e->has_obj = 1;
        if (allow) e->obj_allow |= bits; else e->obj_block |= bits;
        return 0;
    }
    for (Py_ssize_t i = 0; when == NULL && i < e->nmembers; i++) {
        if (e->members[i].when == NULL &&
            w_member_same(&e->members[i], kind, key, pos) &&
            e->members[i].impls == impls) {
            mb = &e->members[i];
            break;
        }
    }
    if (mb == NULL) {
        if (e->nmembers == e->cap) {
            Py_ssize_t cap = e->cap ? e->cap * 2 : 4;
            WMember *m = PyMem_Realloc(e->members, (size_t)cap * sizeof(WMember));
            if (m == NULL) {
                PyErr_NoMemory();
                return -1;
            }
            e->members = m;
            e->cap = cap;
        }
        mb = &e->members[e->nmembers++];
        memset(mb, 0, sizeof(*mb));
        mb->kind = (unsigned char)kind;
        mb->key = key;
        mb->pos = pos;
        mb->impls = impls;
        mb->when = when;
        mb->token = when != NULL ? token : NULL;
        if (when != NULL && kind == WK_OBJECT) {
            e->has_cobj = 1;
        }
    }
    if (allow) mb->allow |= bits; else mb->block |= bits;
    return 0;
}

static int
w_entry_obj_may_deny(const WEntry *e, unsigned char m)
{
    if (e->has_obj && w_denies(e->obj_allow, e->obj_block, m)) {
        return 1;
    }
    for (Py_ssize_t i = 0; e->has_cobj && i < e->nmembers; i++) {
        const WMember *mb = &e->members[i];
        if (mb->kind == WK_OBJECT && w_denies(mb->allow, mb->block, m)) {
            return 1;
        }
    }
    return 0;
}

static int
w_tmpl_needs_dict(const WEntry *e)
{
    (void)e;
    return 1;
}

static int
w_rebuild(PyObject *records, PyObject *skip)
{
    WTable fresh[WT_NKINDS];
    Py_ssize_t count[WT_NKINDS] = {0};
    Py_ssize_t n = PyList_GET_SIZE(records);
    int active = 0, x_active = 0, r_active = 0, cond_any = 0;
    PyObject **xdescr = NULL;
    Py_ssize_t nx = 0;

    memset(fresh, 0, sizeof(fresh));
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *r = PyList_GET_ITEM(records, i);
        if (r == skip || PyList_GET_ITEM(r, TOK_ACTIVE) != Py_True) continue;
        count[PyLong_AsLong(PyList_GET_ITEM(r, TOK_TKIND))]++;
        if (PyList_GET_ITEM(r, TOK_WHEN) != Py_None) {
            cond_any = 1;
        }
    }
    for (int k = 0; k < WT_NKINDS; k++) {
        size_t size = 8;
        if (count[k] == 0) continue;
        while (size < (size_t)count[k] * 2) size <<= 1;
        fresh[k].entries = PyMem_Calloc((size_t)count[k], sizeof(WEntry));
        fresh[k].slots = PyMem_Calloc(size, sizeof(Py_ssize_t));
        fresh[k].mask = size - 1;
        if (fresh[k].entries == NULL || fresh[k].slots == NULL) {
            PyErr_NoMemory();
            goto fail;
        }
    }
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *r = PyList_GET_ITEM(records, i);
        int tk;
        WEntry *e;
        if (r == skip || PyList_GET_ITEM(r, TOK_ACTIVE) != Py_True) continue;
        tk = (int)PyLong_AsLong(PyList_GET_ITEM(r, TOK_TKIND));
        e = w_table_insert(&fresh[tk], count[tk], PyList_GET_ITEM(r, TOK_TARGET));
        if (w_entry_add(e, (int)PyLong_AsLong(PyList_GET_ITEM(r, TOK_MKIND)),
                        PyList_GET_ITEM(r, TOK_KEY),
                        PyLong_AsSsize_t(PyList_GET_ITEM(r, TOK_POS)),
                        (unsigned char)PyLong_AsLong(PyList_GET_ITEM(r, TOK_BITS)),
                        PyList_GET_ITEM(r, TOK_ALLOW) == Py_True,
                        PyList_GET_ITEM(r, TOK_IMPLS) == Py_None
                            ? NULL : PyList_GET_ITEM(r, TOK_IMPLS),
                        PyList_GET_ITEM(r, TOK_WHEN) == Py_None
                            ? NULL : PyList_GET_ITEM(r, TOK_WHEN), r) < 0) {
            goto fail;
        }
    }
    if (fresh[WT_OWNER].n) {
        WTable *t = &fresh[WT_OWNER];
        t->backed = PyMem_Calloc((size_t)t->n, sizeof(Py_ssize_t));
        if (t->backed == NULL) {
            PyErr_NoMemory();
            goto fail;
        }
        for (Py_ssize_t i = 0; i < t->n; i++) {
            PyObject *o = t->entries[i].owner;
            if (Py_TYPE(o)->tp_dictoffset != 0) {
                t->backed[t->nbacked++] = i;
            }
        }
        active |= _PyAnota_WATCH_OWNERS;
    }
    if (fresh[WT_SLOT].n) {
        active |= _PyAnota_WATCH_SLOTS;
    }
    int tmpl_any = 0, tmpl_members = 0, tmpl_obj = 0;
    for (int k = WT_TYPE; k <= WT_TYPE_SUB; k++) {
        for (Py_ssize_t i = 0; i < fresh[k].n; i++) {
            const WEntry *e = &fresh[k].entries[i];
            tmpl_any = 1;
            if (w_tmpl_needs_dict(e)) {
                tmpl_members = 1;
            }
            if (e->has_obj || e->has_cobj) {
                tmpl_obj = 1;
            }
            if (w_entry_obj_may_deny(e, ANOTA_MODE_R)) {
                r_active = 1;
            }
            if (w_entry_obj_may_deny(e, ANOTA_MODE_X)) {
                x_active = 1;
            }
        }
    }
    if (tmpl_any) {
        active |= _PyAnota_WATCH_OWNERS;
    }
    if (tmpl_members) {
        active |= _PyAnota_WATCH_TDICT;
    }
    int mx_active = 0;
    for (Py_ssize_t i = 0; i < fresh[WT_OWNER].n; i++) {
        const WEntry *e = &fresh[WT_OWNER].entries[i];
        for (Py_ssize_t j = 0; j < e->nmembers; j++) {
            if (w_member_x(&e->members[j])) {
                mx_active = 1;
            }
        }
        if (w_entry_obj_may_deny(e, ANOTA_MODE_R)) {
            r_active = 1;
        }
        if (w_entry_obj_may_deny(e, ANOTA_MODE_X)) {
            x_active = 1;
            if (Py_IS_TYPE(e->owner, &PyMethodDescr_Type)) {
                nx++;
            }
        }
    }
    if (nx > 0) {
        xdescr = PyMem_Calloc((size_t)nx, sizeof(PyObject *));
        if (xdescr == NULL) {
            PyErr_NoMemory();
            goto fail;
        }
        nx = 0;
        for (Py_ssize_t i = 0; i < fresh[WT_OWNER].n; i++) {
            const WEntry *e = &fresh[WT_OWNER].entries[i];
            if (w_entry_obj_may_deny(e, ANOTA_MODE_X) &&
                Py_IS_TYPE(e->owner, &PyMethodDescr_Type)) {
                xdescr[nx++] = e->owner;
            }
        }
    }
    for (int k = 0; k < WT_NKINDS; k++) {
        w_table_free(&w_tables[k]);
        w_tables[k] = fresh[k];
    }
    PyMem_Free(w_xdescr);
    w_xdescr = xdescr;
    w_xdescr_n = nx;
    if (r_active) {
        active |= _PyAnota_WATCH_OBJR;
    }
    if (mx_active) {
        active |= _PyAnota_WATCH_MX;
    }
    _PyAnota_WatchActive = active;
    w_cond_any = cond_any;
    W_COND_STATE_UPDATE();
    w_when_memo.active = 0;
    w_x_active = x_active;
    w_r_active = r_active;
    w_mx_active = mx_active;
    w_tmpl_any = tmpl_any;
    w_tmpl_members = tmpl_members;
    w_tmpl_obj = tmpl_obj;
    w_tmpl_fast_n = -1;
    if (w_tables[WT_TYPE_SUB].n == 0) {
        int nf = 0;
        for (Py_ssize_t i = 0; nf >= 0 && i < w_tables[WT_TYPE].n; i++) {
            const WEntry *e = &w_tables[WT_TYPE].entries[i];
            if (e->has_obj || e->has_cobj) {
                if (nf == W_TMPL_FAST) {
                    nf = -1;
                }
                else {
                    w_tmpl_fast[nf++] = e->owner;
                }
            }
        }
        w_tmpl_fast_n = nf;
    }
    if (!tmpl_members) {
        w_td_clear();
    }
    w_generation++;
    _PyAnota_WatchGeneration = w_generation;
    _PyAnota_SetEffectiveCallHook(_PyAnota_CALLHOOK_WATCH, x_active || r_active);
    if (!(active & _PyAnota_WATCH_SLOTS) && w_slot_cells != NULL) {
        PyObject *old = w_slot_cells;
        w_slot_cells = NULL;
        w_slot_cells_pruned = 0;
        w_bury(old);
    }
    else if (w_slot_cells != NULL) {
        w_prune_pending = 1;
    }
    return 0;

fail:
    PyMem_Free(xdescr);
    for (int k = 0; k < WT_NKINDS; k++) {
        w_table_free(&fresh[k]);
    }
    return -1;
}

static PyObject **w_grave = NULL;
static Py_ssize_t w_grave_n = 0, w_grave_cap = 0;

static void
w_bury(PyObject *obj)
{
    if (obj == NULL) {
        return;
    }
    if (w_grave_n == w_grave_cap) {
        Py_ssize_t cap = w_grave_cap ? w_grave_cap * 2 : 16;
        PyObject **g = PyMem_Realloc(w_grave, (size_t)cap * sizeof(PyObject *));
        if (g == NULL) {
            return;
        }
        w_grave = g;
        w_grave_cap = cap;
    }
    w_grave[w_grave_n++] = obj;
}

static void
w_release_graveyard(void)
{
    while (w_grave_n > 0) {
        PyObject *obj = w_grave[--w_grave_n];
        Py_DECREF(obj);
    }
}

static void
w_prune_slot_cells(void)
{
    PyObject *old = w_slot_cells, *kept;
    uint64_t gen = w_generation;
    kept = PyList_New(0);
    if (kept == NULL) {
        PyErr_Clear();
        return;
    }
    if (gen != w_generation || old != w_slot_cells) {
        w_bury(kept);
        return;
    }
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(old); i++) {
        PyObject *it = PyList_GET_ITEM(old, i);
        const WEntry *e = w_find(&w_tables[WT_SLOT], PyTuple_GET_ITEM(it, 1));
        Py_ssize_t index = PyLong_AsSsize_t(PyTuple_GET_ITEM(it, 2));
        int live = 0;
        for (Py_ssize_t j = 0; e != NULL && !live && j < e->nmembers; j++) {
            live = e->members[j].kind == WK_DEREF && e->members[j].pos == index;
        }
        if (live && PyList_Append(kept, it) < 0) {
            PyErr_Clear();
            w_bury(kept);
            return;
        }
    }
    w_slot_cells = kept;
    w_slot_cells_pruned = PyList_GET_SIZE(kept);
    w_bury(old);
}

static void
w_clear_index(void)
{
    _PyAnota_WatchActive = 0;
    w_cond_any = 0;
    W_COND_STATE_UPDATE();
    w_when_memo.active = 0;
    w_x_active = w_r_active = w_mx_active = 0;
    w_generation++;
    _PyAnota_WatchGeneration = w_generation;
    PyMem_Free(w_xdescr);
    w_xdescr = NULL;
    w_xdescr_n = 0;
    if (w_slot_cells != NULL) {
        PyObject *old = w_slot_cells;
        w_slot_cells = NULL;
        w_slot_cells_pruned = 0;
        w_bury(old);
    }
    _PyAnota_SetEffectiveCallHook(_PyAnota_CALLHOOK_WATCH, 0);
    w_tmpl_any = w_tmpl_members = w_tmpl_obj = 0;
    w_tmpl_fast_n = -1;
    w_td_clear();
    for (int k = 0; k < WT_NKINDS; k++) {
        w_table_free(&w_tables[k]);
    }
}

typedef struct {
    PyObject *token;
    PyObject *arg;
    WMember mb;
    int has_hit;
    WQuery q;
} WCond;

typedef struct {
    Py_ssize_t n, cap;
    WCond *items;
    int nomem;
} WPend;

static inline void
w_pend_init(WPend *p)
{
    p->n = 0;
    p->items = NULL;
    p->nomem = 0;
}

static void
w_pend_add(WPend *p, const WMember *mb, const WQuery *q, PyObject *arg)
{
    WCond *c;
    if (p == NULL) {
        return;
    }
    if (p->items == NULL || p->n == p->cap) {
        Py_ssize_t cap = p->items == NULL ? 4 : p->cap * 2;
        WCond *items = PyMem_Realloc(p->items, (size_t)cap * sizeof(WCond));
        if (items == NULL) {
            p->nomem = 1;
            return;
        }
        p->items = items;
        p->cap = cap;
    }
    c = &p->items[p->n++];
    c->token = mb->token;
    c->arg = arg;
    c->mb = *mb;
    c->has_hit = mb->kind != WK_OBJECT;
    c->q = *q;
    Py_INCREF(c->token);
    Py_INCREF(c->arg);
    Py_XINCREF(c->mb.key);
    Py_XINCREF(c->q.key);
}

static void
w_pend_release(WPend *p)
{
    for (Py_ssize_t i = 0; i < p->n; i++) {
        WCond *c = &p->items[i];
        Py_DECREF(c->token);
        Py_DECREF(c->arg);
        Py_XDECREF(c->mb.key);
        Py_XDECREF(c->q.key);
    }
    PyMem_Free(p->items);
    p->n = 0;
    p->items = NULL;
}

static int
w_entry_denies(const WEntry *e, const WQuery *q, unsigned char m,
               const WMember **hit, PyObject *arg, WPend *pend)
{
    *hit = NULL;
    if (q->kind == WK_OBJECT && e->has_cobj) {
        for (Py_ssize_t i = 0; i < e->nmembers; i++) {
            const WMember *mb = &e->members[i];
            if (mb->kind == WK_OBJECT && w_denies(mb->allow, mb->block, m)) {
                w_pend_add(pend, mb, q, arg);
            }
        }
    }
    if (q->kind != WK_OBJECT) {
        for (Py_ssize_t i = 0; i < e->nmembers; i++) {
            const WMember *mb = &e->members[i];
            int match = 0;
            if (!w_member_denies(mb, m)) continue;
            if (mb->kind == WK_OBJECT) {
                w_pend_add(pend, mb, q, arg);
                continue;
            }
            switch (q->kind) {
            case WK_ATTR:
                match = mb->kind == WK_ATTR &&
                        (!PyUnicode_CheckExact(q->key) || w_str_eq(mb->key, q->key, 1));
                break;
            case WK_ITEM:
                match = mb->kind == WK_ITEM && w_key_covers(mb->key, q->key, q->stored);
                break;
            case WK_POS:
                match = mb->kind == WK_POS && mb->pos == q->lo;
                break;
            case WQ_RANGE:
                if (mb->kind == WK_POS && q->count > 0) {
                    Py_ssize_t d = mb->pos - q->lo;
                    if (q->step > 0) {
                        match = d >= 0 && d % q->step == 0 && d / q->step < q->count;
                    }
                    else {
                        match = d <= 0 && (-d) % (-q->step) == 0 &&
                                (-d) / (-q->step) < q->count;
                    }
                }
                break;
            case WQ_ALL:
                match = mb->kind == WK_ITEM ||
                        (mb->kind == WK_POS && mb->pos < q->count);
                break;
            case WQ_ATTRS:
                match = mb->kind == WK_ATTR;
                break;
            case WK_CELL:
                match = mb->kind == WK_CELL ||
                        (mb->kind == WK_ATTR && w_is_attr_name(mb->key, "cell_contents"));
                break;
            }
            if (match) {
                if (mb->when != NULL) {
                    w_pend_add(pend, mb, q, arg);
                    continue;
                }
                *hit = mb;
                return 1;
            }
        }
    }
    return e->has_obj && w_denies(e->obj_allow, e->obj_block, m);
}

static int
w_report(uintptr_t sp, unsigned char m, PyObject *obj, const WQuery *q,
         const WMember *hit)
{
    const char *mode_str = m == ANOTA_MODE_R ? "R" : m == ANOTA_MODE_W ? "W" : "X";
    int kind = hit ? hit->kind : q->kind;
    PyObject *key = hit ? hit->key : q->key;
    Py_ssize_t pos = hit ? hit->pos : q->lo;
    const char *kind_str;
    int has_pos = 0;
    char object_text[512], key_text[320], target[900], detail[64];
    char human[1024], policy[64];

    switch (kind) {
    case WK_ATTR: kind_str = "attribute"; break;
    case WK_ITEM: kind_str = "item"; break;
    case WK_POS: kind_str = "item"; has_pos = 1; break;
    case WK_FAST: case WK_DEREF: kind_str = "variable"; break;
    case WK_CELL: kind_str = "cell"; key = NULL; break;
    case WQ_RANGE: case WQ_ALL: case WQ_ATTRS: kind_str = "member"; key = NULL; break;
    default: kind_str = "object"; key = NULL; break;
    }
    if (_PyAnotaReport_Response(ANOTA_KIND_WATCH) == ANOTA_RESPONSE_LOG &&
        watch_dedupe_report(sp, obj, has_pos ? NULL : key, has_pos, pos, m)) {
        return 1;
    }
    _PyAnotaReport_DescribeObject(obj, object_text, sizeof(object_text));
    if (has_pos) {
        PyOS_snprintf(target, sizeof(target), "%s with %s %zd", object_text,
                      kind == WK_POS ? "position" : "slot", pos);
    }
    else if (key != NULL) {
        _PyAnotaReport_DescribeSelector(key, key_text, sizeof(key_text));
        PyOS_snprintf(target, sizeof(target), "%s with key %s", object_text, key_text);
    }
    else {
        PyOS_snprintf(target, sizeof(target), "%s", object_text);
    }
    PyOS_snprintf(detail, sizeof(detail), "blocked %s %s access", kind_str, mode_str);
    PyOS_snprintf(human, sizeof(human), "%s on object %s", detail, target);
    PyOS_snprintf(policy, sizeof(policy), "ANOTA_WATCH %s", mode_str);
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_WATCH,
        .op = mode_str,
        .target = target,
        .detail = detail,
        .policy = policy,
        .message = human,
        .exc_message = "ANOTA_WATCH policy violation",
    };
    return _PyAnotaReport_Violation(&report) < 0 ? -1 : 1;
}


static int
w_type_in_mro(PyTypeObject *tp, PyObject *type)
{
    PyObject *mro = tp->tp_mro;
    if ((PyObject *)tp == type) {
        return 1;
    }
    if (mro == NULL || !PyTuple_Check(mro)) {
        return 0;
    }
    for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(mro); i++) {
        if (PyTuple_GET_ITEM(mro, i) == type) {
            return 1;
        }
    }
    return 0;
}

static int
w_type_reaches(PyTypeObject *tp, PyObject *type)
{
    PyTypeObject **stack = NULL, **seen = NULL;
    Py_ssize_t nstack = 0, nseen = 0, cap = 0;
    int found = 0;

    if (w_type_in_mro(tp, type)) {
        return 1;
    }
    cap = 16;
    stack = PyMem_Malloc(cap * sizeof(*stack));
    seen = PyMem_Malloc(cap * sizeof(*seen));
    if (stack == NULL || seen == NULL) {
        found = 1;
        goto done;
    }
    stack[nstack++] = tp;
    seen[nseen++] = tp;
    while (nstack > 0 && !found) {
        PyObject *bases = stack[--nstack]->tp_bases;
        if (bases == NULL || !PyTuple_Check(bases)) {
            continue;
        }
        for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(bases); i++) {
            PyObject *b = PyTuple_GET_ITEM(bases, i);
            int known = 0;
            if (b == type) {
                found = 1;
                break;
            }
            if (!PyType_Check(b)) {
                continue;
            }
            for (Py_ssize_t j = 0; j < nseen && !known; j++) {
                known = (PyObject *)seen[j] == b;
            }
            if (known) {
                continue;
            }
            if (nseen == cap) {
                Py_ssize_t ncap = cap * 2;
                PyTypeObject **ns = PyMem_Realloc(stack, ncap * sizeof(*stack));
                if (ns == NULL) {
                    found = 1;
                    goto done;
                }
                stack = ns;
                ns = PyMem_Realloc(seen, ncap * sizeof(*seen));
                if (ns == NULL) {
                    found = 1;
                    goto done;
                }
                seen = ns;
                cap = ncap;
            }
            seen[nseen++] = (PyTypeObject *)b;
            stack[nstack++] = (PyTypeObject *)b;
        }
    }
done:
    PyMem_Free(stack);
    PyMem_Free(seen);
    return found;
}

static int
w_x_layout_change(PyObject *obj, PyObject *name)
{
    const WTable *t = &w_tables[WT_OWNER];
    int is_class = w_is_attr_name(name, "__class__");
    if (!is_class && !(PyType_Check(obj) &&
                       (w_is_attr_name(name, "__call__") ||
                        w_is_attr_name(name, "__bases__")))) {
        return 0;
    }
    if (w_tmpl_any && is_class && w_tmpl_covers(obj, 0)) {
        return 1;
    }
    if (w_tmpl_any && PyType_Check(obj) && w_is_attr_name(name, "__bases__") &&
        (w_find(&w_tables[WT_TYPE], obj) != NULL ||
         w_find(&w_tables[WT_TYPE_SUB], obj) != NULL)) {
        return 1;
    }
    if (w_tables[WT_TYPE_SUB].n && PyType_Check(obj) &&
        w_is_attr_name(name, "__bases__")) {
        PyObject *mro = ((PyTypeObject *)obj)->tp_mro;
        if (mro != NULL && PyTuple_Check(mro)) {
            for (Py_ssize_t j = 1; j < PyTuple_GET_SIZE(mro); j++) {
                if (w_find(&w_tables[WT_TYPE_SUB], PyTuple_GET_ITEM(mro, j)) != NULL) {
                    return 1;
                }
            }
        }
    }
    for (Py_ssize_t i = 0; w_mx_active && i < t->n; i++) {
        const WEntry *e = &t->entries[i];
        int mx = 0;
        for (Py_ssize_t j = 0; j < e->nmembers && !mx; j++) {
            mx = w_member_x(&e->members[j]);
        }
        if (!mx) {
            continue;
        }
        if (is_class ? e->owner == obj &&
                       (!(Py_TYPE(obj)->tp_flags & Py_TPFLAGS_IMMUTABLETYPE) ||
                        PyModule_Check(obj))
                     : w_is_attr_name(name, "__bases__") &&
                       !(((PyTypeObject *)obj)->tp_flags & Py_TPFLAGS_IMMUTABLETYPE) &&
                       w_type_reaches(Py_TYPE(e->owner), obj)) {
            return 1;
        }
    }
    for (Py_ssize_t i = 0; i < t->n; i++) {
        const WEntry *e = &t->entries[i];
        if (!w_entry_obj_may_deny(e, ANOTA_MODE_X)) {
            continue;
        }
        if (is_class) {
            if (e->owner == obj) {
                return 1;
            }
            continue;
        }
        if (w_is_attr_name(name, "__bases__")
                ? w_type_reaches(Py_TYPE(e->owner), obj)
                : w_type_in_mro(Py_TYPE(e->owner), obj)) {
            return 1;
        }
    }
    return 0;
}


static const WEntry *
w_tmpl_denies(PyObject *obj, const WQuery *q, unsigned char m, const WMember **hit,
              WPend *pend)
{
    PyTypeObject *tp = Py_TYPE(obj);
    const WEntry *e = w_find(&w_tables[WT_TYPE], tp);
    if (e != NULL && w_entry_denies(e, q, m, hit, obj, pend)) {
        return e;
    }
    if (w_tables[WT_TYPE_SUB].n) {
        PyObject *mro = tp->tp_mro;
        if (mro != NULL && PyTuple_Check(mro)) {
            for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(mro); i++) {
                e = w_find(&w_tables[WT_TYPE_SUB], PyTuple_GET_ITEM(mro, i));
                if (e != NULL && w_entry_denies(e, q, m, hit, obj, pend)) {
                    return e;
                }
            }
        }
        else if ((e = w_find(&w_tables[WT_TYPE_SUB], tp)) != NULL &&
                 w_entry_denies(e, q, m, hit, obj, pend)) {
            return e;
        }
    }
    return NULL;
}

static int
w_tmpl_covers(PyObject *obj, int members_only)
{
    PyTypeObject *tp = Py_TYPE(obj);
    const WEntry *e = w_find(&w_tables[WT_TYPE], tp);
    if (e != NULL && (!members_only || w_tmpl_needs_dict(e))) {
        return 1;
    }
    if (w_tables[WT_TYPE_SUB].n) {
        PyObject *mro = tp->tp_mro;
        Py_ssize_t n = mro != NULL && PyTuple_Check(mro) ? PyTuple_GET_SIZE(mro) : 0;
        for (Py_ssize_t i = 0; i < (n ? n : 1); i++) {
            e = w_find(&w_tables[WT_TYPE_SUB],
                       n ? PyTuple_GET_ITEM(mro, i) : (PyObject *)tp);
            if (e != NULL && (!members_only || w_tmpl_needs_dict(e))) {
                return 1;
            }
        }
    }
    return 0;
}

static void
w_td_clear(void)
{
    WTDict *old = w_td;
    size_t size = w_td_mask + 1;
    w_td = NULL;
    w_td_mask = 0;
    w_td_n = w_td_limit = 0;
    if (old == NULL) {
        return;
    }
    for (size_t i = 0; i < size; i++) {
        if (old[i].dict != NULL) {
            w_bury(old[i].dict);
            w_bury(old[i].owner);
        }
    }
    PyMem_Free(old);
}

static void
w_td_put(WTDict *t, size_t mask, PyObject *dict, PyObject *owner)
{
    size_t i = w_hash(dict) & mask;
    while (t[i].dict != NULL) {
        i = (i + 1) & mask;
    }
    t[i].dict = dict;
    t[i].owner = owner;
}

static int
w_dict_aliased(PyObject *dict, Py_ssize_t held)
{
    return Py_REFCNT(dict) > held || !PyDict_CheckExact(dict);
}

static int
w_td_keep(const WTDict *en)
{
    PyObject **dictptr = _PyObject_GetDictPtr(en->owner);
    if (dictptr == NULL || *dictptr != en->dict) {
        return 0;
    }
    return !(Py_REFCNT(en->owner) == 1 && !w_dict_aliased(en->dict, 2));
}

static int
w_td_add(PyObject *dict, PyObject *owner)
{
    if (w_td != NULL) {
        for (size_t i = w_hash(dict) & w_td_mask; w_td[i].dict != NULL;
             i = (i + 1) & w_td_mask) {
            if (w_td[i].dict == dict && w_td[i].owner == owner) {
                return 0;
            }
        }
    }
    if (w_td == NULL || (size_t)(w_td_n + 1) * 2 > w_td_mask + 1) {
        WTDict *old = w_td;
        size_t oldsize = old ? w_td_mask + 1 : 0, size = 16;
        Py_ssize_t keep = 0, ndrop = 0;
        PyObject **drop = NULL;
        for (size_t i = 0; i < oldsize; i++) {
            if (old[i].dict == NULL) continue;
            if (w_td_keep(&old[i])) keep++; else ndrop++;
        }
        while (size < (size_t)(keep + 1) * 4) size <<= 1;
        WTDict *t = PyMem_Calloc(size, sizeof(WTDict));
        if (ndrop > 0) {
            drop = PyMem_Malloc((size_t)ndrop * 2 * sizeof(PyObject *));
        }
        if (t == NULL || (ndrop > 0 && drop == NULL)) {
            PyMem_Free(t);
            PyMem_Free(drop);
            PyErr_NoMemory();
            return -1;
        }
        ndrop = 0;
        for (size_t i = 0; i < oldsize; i++) {
            if (old[i].dict == NULL) continue;
            if (w_td_keep(&old[i])) {
                w_td_put(t, size - 1, old[i].dict, old[i].owner);
            }
            else {
                drop[ndrop++] = old[i].dict;
                drop[ndrop++] = old[i].owner;
            }
        }
        Py_INCREF(dict);
        Py_INCREF(owner);
        w_td_put(t, size - 1, dict, owner);
        w_td = t;
        w_td_mask = size - 1;
        w_td_n = keep + 1;
        PyMem_Free(old);
        for (Py_ssize_t i = 0; i < ndrop; i++) {
            Py_DECREF(drop[i]);
        }
        PyMem_Free(drop);
        return 0;
    }
    Py_INCREF(dict);
    Py_INCREF(owner);
    w_td_put(w_td, w_td_mask, dict, owner);
    w_td_n++;
    return 0;
}

int
_PyAnota_WatchNoteDict(PyObject *obj)
{
    PyObject **dictptr;
    if (!w_tmpl_members || obj == NULL || !w_tmpl_covers(obj, 1)) {
        return 0;
    }
    dictptr = _PyObject_GetDictPtr(obj);
    if (dictptr == NULL || *dictptr == NULL) {
        return 0;
    }
    return w_td_add(*dictptr, obj);
}

static int
w_enroll_existing_dicts(PyObject *type, int subclasses)
{
    struct _gc_runtime_state *gcstate = &PyInterpreterState_Get()->gc;
    PyGC_Head *heads[NUM_GENERATIONS + 1];
    Py_ssize_t count = 0, n = 0;
    PyObject **items;
    int rc = 0;
    for (int g = 0; g < NUM_GENERATIONS; g++) {
        heads[g] = &gcstate->generations[g].head;
    }
    heads[NUM_GENERATIONS] = &gcstate->permanent_generation.head;
    for (int h = 0; h <= NUM_GENERATIONS; h++) {
        for (PyGC_Head *g = _PyGCHead_NEXT(heads[h]); g != heads[h]; g = _PyGCHead_NEXT(g)) {
            PyObject *o = (PyObject *)(g + 1);
            PyObject **dp;
            if (Py_TYPE(o) != (PyTypeObject *)type &&
                !(subclasses && PyType_IsSubtype(Py_TYPE(o), (PyTypeObject *)type))) {
                continue;
            }
            dp = _PyObject_GetDictPtr(o);
            if (dp != NULL && *dp != NULL && w_dict_aliased(*dp, 1)) {
                count++;
            }
        }
    }
    if (count == 0) {
        return 0;
    }
    items = PyMem_Calloc((size_t)count, sizeof(PyObject *));
    if (items == NULL) {
        PyErr_NoMemory();
        return -1;
    }
    for (int h = 0; h <= NUM_GENERATIONS; h++) {
        for (PyGC_Head *g = _PyGCHead_NEXT(heads[h]); g != heads[h] && n < count;
             g = _PyGCHead_NEXT(g)) {
            PyObject *o = (PyObject *)(g + 1);
            PyObject **dp;
            if (Py_TYPE(o) != (PyTypeObject *)type &&
                !(subclasses && PyType_IsSubtype(Py_TYPE(o), (PyTypeObject *)type))) {
                continue;
            }
            dp = _PyObject_GetDictPtr(o);
            if (dp != NULL && *dp != NULL && w_dict_aliased(*dp, 1)) {
                Py_INCREF(o);
                items[n++] = o;
            }
        }
    }
    for (Py_ssize_t i = 0; i < n; i++) {
        if (rc == 0) {
            rc = _PyAnota_WatchNoteDict(items[i]);
        }
        Py_DECREF(items[i]);
    }
    PyMem_Free(items);
    return rc;
}

static void
w_backing_query(const WQuery *q, WQuery *qa)
{
    qa->key = NULL;
    qa->stored = 0;
    if (q->kind == WQ_ALL) {
        qa->kind = WQ_ATTRS;
    }
    else if (PyUnicode_CheckExact(q->key)) {
        qa->kind = WK_ATTR;
        qa->key = q->key;
    }
    else if (w_plain_key(q->key, 0) ||
             (!q->stored &&
              Py_TYPE(q->key)->tp_hash == PyObject_HashNotImplemented)) {
        qa->kind = WK_OBJECT;
    }
    else {
        qa->kind = WQ_ATTRS;
    }
}

static inline int
w_tmpl_may_cover_object(PyObject *obj, const WQuery *q)
{
    if (q->kind != WK_OBJECT || w_tmpl_fast_n < 0) {
        return 1;
    }
    for (int i = 0; i < w_tmpl_fast_n; i++) {
        if ((PyObject *)Py_TYPE(obj) == w_tmpl_fast[i]) {
            return 1;
        }
    }
    return 0;
}

static int
w_check(uintptr_t sp, PyObject *obj, const WQuery *q, unsigned char m, WPend *pend)
{
    const WTable *t = &w_tables[WT_OWNER];
    const WEntry *e;
    const WMember *hit;

    WQuery qc = {0};

    if (t->n == 0 && !w_tmpl_any) {
        return 0;
    }
    if (q->kind == WK_ATTR && PyCell_Check(obj) &&
        w_is_attr_name(q->key, "cell_contents")) {
        qc.kind = WK_CELL;
        qc.key = NULL;
        q = &qc;
    }
    if (w_mx_active && m == ANOTA_MODE_W && PyDict_Check(obj) &&
        (q->kind == WK_ITEM || q->kind == WQ_ALL)) {
        int rc = w_mx_namespace_write(sp, obj, q);
        if (rc != 0) {
            return rc;
        }
    }
    e = w_find(t, obj);
    if (e != NULL && w_entry_denies(e, q, m, &hit, obj, pend)) {
        return w_report(sp, m, obj, q, hit);
    }
    if (w_tmpl_any && (q->kind != WK_OBJECT || w_tmpl_obj) &&
        w_tmpl_may_cover_object(obj, q) &&
        w_tmpl_denies(obj, q, m, &hit, pend) != NULL) {
        return w_report(sp, m, obj, q, hit);
    }
    if (q->kind == WK_ATTR && m == ANOTA_MODE_W &&
        w_is_attr_name(q->key, "__dict__")) {
        WQuery qa = {.kind = WQ_ATTRS};
        if (e != NULL && w_entry_denies(e, &qa, m, &hit, obj, pend)) {
            return w_report(sp, m, obj, &qa, hit);
        }
        if (w_tmpl_any && w_tmpl_denies(obj, &qa, m, &hit, pend) != NULL) {
            return w_report(sp, m, obj, &qa, hit);
        }
    }
    if (q->kind == WK_ATTR && m == ANOTA_MODE_W && w_x_layout_change(obj, q->key)) {
        return w_report(sp, m, obj, q, NULL);
    }
    if (PyDict_Check(obj) && t->nbacked &&
        (q->kind == WK_ITEM || q->kind == WQ_ALL)) {
        for (Py_ssize_t i = 0; i < t->nbacked; i++) {
            const WEntry *b = &t->entries[t->backed[i]];
            PyObject **dictptr = _PyObject_GetDictPtr(b->owner);
            WQuery qa;
            if (dictptr == NULL || *dictptr != obj) continue;
            w_backing_query(q, &qa);
            if (w_entry_denies(b, &qa, m, &hit, b->owner, pend)) {
                return w_report(sp, m, b->owner, &qa, hit);
            }
        }
    }
    if (PyDict_Check(obj) && w_td_n && (q->kind == WK_ITEM || q->kind == WQ_ALL)) {
        for (size_t i = w_hash(obj) & w_td_mask; w_td[i].dict != NULL;
             i = (i + 1) & w_td_mask) {
            PyObject *owner = w_td[i].owner, **dictptr;
            WQuery qa;
            if (w_td[i].dict != obj) continue;
            dictptr = _PyObject_GetDictPtr(owner);
            if (dictptr == NULL || *dictptr != obj) continue;
            w_backing_query(q, &qa);
            if (w_tmpl_denies(owner, &qa, m, &hit, pend) != NULL) {
                return w_report(sp, m, owner, &qa, hit);
            }
        }
    }
    if (q->kind == WK_ATTR) {
        PyObject **dictptr = _PyObject_GetDictPtr(obj);
        if (dictptr != NULL && *dictptr != NULL &&
            (e = w_find(t, *dictptr)) != NULL) {
            WQuery qi = {.kind = WK_ITEM, .key = q->key};
            if (w_entry_denies(e, &qi, m, &hit, *dictptr, pend)) {
                return w_report(sp, m, *dictptr, &qi, hit);
            }
        }
    }
    return 0;
}

static uint64_t w_check_seq = 0;
static PyObject *w_last_result = NULL;
static uint64_t w_last_result_seq = 0;

static void
w_when_memo_forget_at(uintptr_t sp)
{
    if (w_when_memo.active && w_when_memo.thread_id == PyThreadState_GET()->id &&
        sp >= w_when_memo.sp) {
        w_when_memo.active = 0;
    }
}

static int
w_when_memo_get(uintptr_t sp, const WCond *c, int *holds)
{
    PyThreadState *tstate = PyThreadState_GET();
    if (w_when_memo.active && w_when_memo.thread_id == tstate->id &&
        w_when_memo.frame == (void *)tstate->frame &&
        w_when_memo.lasti == (tstate->frame ? tstate->frame->f_lasti : -1) &&
        sp < w_when_memo.sp && w_when_memo.token == c->token &&
        w_when_memo.arg == c->arg) {
        *holds = w_when_memo.holds;
        return 1;
    }
    return 0;
}

static void
w_when_memo_put(uintptr_t sp, const WCond *c, int holds)
{
    PyThreadState *tstate = PyThreadState_GET();
    w_when_memo.active = 1;
    w_when_memo.thread_id = tstate->id;
    w_when_memo.frame = (void *)tstate->frame;
    w_when_memo.lasti = tstate->frame ? tstate->frame->f_lasti : -1;
    w_when_memo.sp = sp;
    w_when_memo.token = c->token;
    w_when_memo.arg = c->arg;
    w_when_memo.holds = holds;
}

static int
w_annotation_errors_raise(void)
{
    const char *mode = getenv("ANOTA_ANNOTATION_ERRORS");
    return mode != NULL && strcmp(mode, "raise") == 0;
}

static int
w_cond_failed(const WCond *c)
{
    if (w_annotation_errors_raise() || !PyErr_ExceptionMatches(PyExc_Exception)) {
        return -1;
    }
    if (PyList_GET_ITEM(c->token, TOK_WHEN_ERR) != Py_True) {
        PyObject *type, *value, *tb, *text;
        const char *where, *m;
        char tname[120], message[900];
        PyErr_Fetch(&type, &value, &tb);
        PyErr_NormalizeException(&type, &value, &tb);
        PyOS_snprintf(tname, sizeof(tname), "%.100s",
                      type != NULL && PyType_Check(type)
                          ? ((PyTypeObject *)type)->tp_name : "?");
        text = value != NULL ? PyObject_Str(value) : NULL;
        m = text != NULL ? PyUnicode_AsUTF8(text) : NULL;
        if (m == NULL) {
            PyErr_Clear();
            m = "?";
        }
        where = PyUnicode_Check(PyList_GET_ITEM(c->token, TOK_WHERE))
                ? PyUnicode_AsUTF8(PyList_GET_ITEM(c->token, TOK_WHERE)) : NULL;
        if (where == NULL) {
            PyErr_Clear();
            where = "?";
        }
        PyOS_snprintf(message, sizeof(message),
                      "ANOTA_WATCH.BLOCK when= condition raised %s: %.400s; the access "
                      "was not reported, nor will later failures of this rule be logged "
                      "(annotation at %.200s)", tname, m, where);
        _PyAnotaReport report = {
            .kind = ANOTA_KIND_WATCH,
            .op = "ANOTA_WATCH",
            .target = where,
            .detail = "annotation ignored",
            .message = message,
        };
        _PyAnotaReport_Incomplete(&report);
        Py_XDECREF(text);
        Py_XDECREF(type); Py_XDECREF(value); Py_XDECREF(tb);
        Py_INCREF(Py_True);
        PyList_SetItem(c->token, TOK_WHEN_ERR, Py_True);
    }
    PyErr_Clear();
    return 0;
}

static int
w_cond_call(const WCond *c)
{
    PyObject *when = PyList_GET_ITEM(c->token, TOK_WHEN);
    PyObject *res, *et, *ev, *etb;
    int holds, depth = access_check_depth, known = w_store_known;
    PyObject *store_value = w_store_value;
    Py_INCREF(when);
    PyErr_Fetch(&et, &ev, &etb);
    access_check_depth = 0;
    w_store_known = 0;
    w_store_value = NULL;
    w_when_running++;
    W_COND_STATE_UPDATE();
    w_when_suspended++;
    res = PyObject_CallOneArg(when, c->arg);
    holds = res != NULL ? PyObject_IsTrue(res) : -1;
    Py_XDECREF(res);
    if (holds < 0) {
        holds = w_cond_failed(c);
    }
    w_when_suspended--;
    w_when_running--;
    W_COND_STATE_UPDATE();
    access_check_depth = depth;
    w_store_known = known;
    w_store_value = store_value;
    Py_DECREF(when);
    if (holds < 0) {
        Py_XDECREF(et); Py_XDECREF(ev); Py_XDECREF(etb);
    }
    else {
        PyErr_Restore(et, ev, etb);
    }
    return holds;
}

static int
w_cond_eval(uintptr_t sp, unsigned char m, WPend *pend)
{
    if (pend->nomem) {
        PyErr_NoMemory();
        return -1;
    }
    for (Py_ssize_t i = 0; i < pend->n; i++) {
        const WCond *c = &pend->items[i];
        int holds;
        if (PyList_GET_ITEM(c->token, TOK_ACTIVE) != Py_True) {
            continue;
        }
        if (!w_when_memo_get(sp, c, &holds)) {
            holds = w_cond_call(c);
            if (holds < 0) {
                return -1;
            }
            w_when_memo_put(sp, c, holds);
        }
        if (holds && PyList_GET_ITEM(c->token, TOK_ACTIVE) == Py_True) {
            return w_report(sp, m, c->arg, &c->q, c->has_hit ? &c->mb : NULL);
        }
    }
    return 0;
}

static int
w_check_entry(PyObject *obj, const WQuery *q, unsigned char m)
{
    int rc;
    WPend pend, *pp = NULL;
    w_check_seq++;
    if (access_check_depth || obj == NULL) {
        return 0;
    }
    if (w_cond_state) {
        if (w_when_running && w_when_suspended) {
            return 0;
        }
        if (w_cond_any) {
            w_pend_init(&pend);
            pp = &pend;
        }
    }
    WATCH_STACK_POSITION(sp);
    watch_dedupe_enter(sp);
    access_check_depth++;
    rc = w_check(sp, obj, q, m, pp);
    if (pp != NULL && rc == 0 && (pend.n > 0 || pend.nomem)) {
        rc = w_cond_eval(sp, m, &pend);
    }
    access_check_depth--;
    if (pp != NULL && pend.items != NULL) {
        w_pend_release(&pend);
    }
    return rc < 0 ? -1 : 0;
}

static inline unsigned char
w_mode_bit(int mode)
{
    return (unsigned char)(mode & (ANOTA_MODE_R | ANOTA_MODE_W | ANOTA_MODE_X));
}

int
_PyAnota_WatchCheckObject(PyObject *obj, int mode)
{
    WQuery q = {.kind = WK_OBJECT};
    return w_check_entry(obj, &q, w_mode_bit(mode));
}

int
_PyAnota_WatchCheckAttr(PyObject *owner, PyObject *name, int mode)
{
    WQuery q = {.kind = WK_ATTR, .key = name};
    if (name == NULL || !PyUnicode_Check(name)) {
        q.kind = WK_OBJECT;
        q.key = NULL;
    }
    return w_check_entry(owner, &q, w_mode_bit(mode));
}

static int
w_slice_query(PyObject *seq, PyObject *slice, WQuery *q)
{
    PySliceObject *s = (PySliceObject *)slice;
    Py_ssize_t start, stop, step;
#define W_PLAIN(o) ((o) == Py_None || PyLong_CheckExact(o))
    if (!W_PLAIN(s->start) || !W_PLAIN(s->stop) || !W_PLAIN(s->step)) {
        q->kind = WQ_RANGE;
        q->lo = 0;
        q->step = 1;
        q->count = PY_SSIZE_T_MAX;
        return 0;
    }
#undef W_PLAIN
    if (PySlice_Unpack(slice, &start, &stop, &step) < 0) {
        PyErr_Clear();
        q->kind = WK_OBJECT;
        return 0;
    }
    q->kind = WQ_RANGE;
    q->count = PySlice_AdjustIndices(Py_SIZE(seq), &start, &stop, step);
    q->lo = start;
    q->step = step;
    return 0;
}

int
_PyAnota_WatchCheckItem(PyObject *owner, PyObject *key, int mode)
{
    WQuery q = {.kind = WK_ITEM, .key = key,
                .stored = (mode & _PyAnota_WATCH_STORED) != 0};
    if (owner == NULL) {
        return 0;
    }
    if (PyList_Check(owner) || PyTuple_Check(owner)) {
        q.key = NULL;
        if (PyLong_CheckExact(key) || PyBool_Check(key)) {
            Py_ssize_t i = PyLong_AsSsize_t(key);
            if (i == -1 && PyErr_Occurred()) {
                PyErr_Clear();
                q.kind = WK_OBJECT;
            }
            else {
                if (i < 0) i += Py_SIZE(owner);
                q.kind = WK_POS;
                q.lo = i;
            }
        }
        else if (PySlice_Check(key)) {
            w_slice_query(owner, key, &q);
        }
        else if (PyLong_Check(key) || PyIndex_Check(key)) {
            q.kind = WQ_RANGE;
            q.lo = 0;
            q.step = 1;
            q.count = PY_SSIZE_T_MAX;
        }
        else {
            q.kind = WK_OBJECT;
        }
    }
    else if (key == NULL) {
        q.kind = WK_OBJECT;
    }
    return w_check_entry(owner, &q, w_mode_bit(mode));
}

static int
w_check_elements(PyObject *seq, const WQuery *q)
{
    WQuery qo = {.kind = WK_OBJECT};
    Py_ssize_t n, step, count;
    if (!_PyAnota_WATCH_ON(_PyAnota_WATCH_OBJR) ||
        !(PyList_Check(seq) || PyTuple_Check(seq))) {
        return 0;
    }
    n = Py_SIZE(seq);
    if (q->kind == WK_POS) {
        step = 1;
        count = 1;
    }
    else if (q->kind == WQ_RANGE) {
        step = q->step;
        count = q->count;
    }
    else {
        return 0;
    }
    for (Py_ssize_t k = 0; k < count; k++) {
        Py_ssize_t i = q->lo + k * step;
        PyObject *item;
        if (i < 0 || i >= n) {
            break;
        }
        item = PyList_Check(seq) ? PyList_GET_ITEM(seq, i) : PyTuple_GET_ITEM(seq, i);
        if (w_check_entry(item, &qo, ANOTA_MODE_R) < 0) {
            return -1;
        }
    }
    return 0;
}

int
_PyAnota_WatchCheckPositions(PyObject *seq, Py_ssize_t lo, Py_ssize_t hi, int mode)
{
    WQuery q = {.kind = WQ_RANGE, .lo = lo, .step = 1};
    if (hi < 0) {
        q.kind = lo < 0 ? WK_OBJECT : WK_POS;
    }
    else {
        if (lo < 0) lo = q.lo = 0;
        q.count = hi > lo ? hi - lo : 0;
    }
    if (w_check_entry(seq, &q, w_mode_bit(mode)) < 0) {
        return -1;
    }
    return (mode & _PyAnota_WATCH_R) && q.kind == WQ_RANGE ? w_check_elements(seq, &q) : 0;
}

int
_PyAnota_WatchCheckDictReplace(PyObject *obj)
{
    _Py_IDENTIFIER(__dict__);
    PyObject *name = _PyUnicode_FromId(&PyId___dict__);     /* borrowed */
    WQuery q = {.kind = WK_ATTR, .key = name};
    if (name == NULL) {
        return -1;
    }
    return w_check_entry(obj, &q, ANOTA_MODE_W);
}

int
_PyAnota_WatchCheckSeqIndex(PyObject *seq, Py_ssize_t i, int mode)
{
    WQuery q = {.kind = WK_ITEM};
    PyObject *key;
    int rc;
    if (PyList_Check(seq) || PyTuple_Check(seq)) {
        return _PyAnota_WatchCheckPositions(seq, i, -1, mode);
    }
    if (w_find(&w_tables[WT_OWNER], seq) == NULL && !w_tmpl_any) {
        return 0;
    }
    key = PyLong_FromSsize_t(i);
    if (key == NULL) {
        return -1;
    }
    q.key = key;
    rc = w_check_entry(seq, &q, w_mode_bit(mode));
    Py_DECREF(key);
    return rc;
}

int
_PyAnota_IterChecksItems(PyObject *it)
{
    PyTypeObject *tp = Py_TYPE(it);
    return tp == &PyListIter_Type || tp == &PyListRevIter_Type ||
           tp == &PyTupleIter_Type || tp == &PySetIter_Type ||
           tp == &PyDictIterKey_Type || tp == &PyDictIterValue_Type ||
           tp == &PyDictIterItem_Type || tp == &PyDictRevIterKey_Type ||
           tp == &PyDictRevIterValue_Type || tp == &PyDictRevIterItem_Type;
}

int
_PyAnota_WatchCheckResult(PyObject *obj)
{
    WQuery q = {.kind = WK_OBJECT};
    if (obj == w_last_result && w_last_result_seq == w_check_seq) {
        return 0;
    }
    if (w_check_entry(obj, &q, ANOTA_MODE_R) < 0) {
        return -1;
    }
    w_last_result = obj;
    w_last_result_seq = w_check_seq;
    return 0;
}

static int
w_check_cell_slots(PyObject *cell, unsigned char m, PyObject *skip_code,
                   Py_ssize_t skip_index)
{
    const WTable *t = &w_tables[WT_SLOT];
    int rc = 0;
    if (w_slot_cells == NULL || t->n == 0 || W_CHECKS_SUSPENDED()) {
        return 0;
    }
    WATCH_STACK_POSITION(sp);
    watch_dedupe_enter(sp);
    access_check_depth++;
    for (Py_ssize_t i = 0; rc == 0 && i < PyList_GET_SIZE(w_slot_cells); i++) {
        PyObject *entry = PyList_GET_ITEM(w_slot_cells, i);
        PyObject *code = PyTuple_GET_ITEM(entry, 1);
        Py_ssize_t index = PyLong_AsSsize_t(PyTuple_GET_ITEM(entry, 2));
        const WEntry *e;
        if (PyTuple_GET_ITEM(entry, 0) != cell ||
            (code == skip_code && index == skip_index)) {
            continue;
        }
        e = w_find(t, code);
        for (Py_ssize_t j = 0; e != NULL && j < e->nmembers; j++) {
            const WMember *mb = &e->members[j];
            if (mb->kind == WK_DEREF && mb->pos == index &&
                w_denies(mb->allow, mb->block, m)) {
                WQuery q = {.kind = WK_DEREF, .lo = index};
                rc = w_report(sp, m, code, &q, mb);
                break;
            }
        }
    }
    access_check_depth--;
    return rc < 0 ? -1 : 0;
}

int
_PyAnota_WatchCheckCellSlot(PyObject *cell, int mode, PyObject *code,
                            Py_ssize_t index)
{
    WQuery q = {.kind = WK_CELL};
    if (_PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS) &&
        w_check_entry(cell, &q, w_mode_bit(mode)) < 0) {
        return -1;
    }
    if (_PyAnota_WATCH_ON(_PyAnota_WATCH_SLOTS)) {
        return w_check_cell_slots(cell, w_mode_bit(mode), code, index);
    }
    return 0;
}

int
_PyAnota_WatchCheckCell(PyObject *cell, int mode)
{
    return _PyAnota_WatchCheckCellSlot(cell, mode, NULL, -1);
}

int
_PyAnota_WatchCheckLocalsRead(PyFrameObject *f)
{
    PyCodeObject *co = f->f_code;
    Py_ssize_t ncells = PyTuple_GET_SIZE(co->co_cellvars) +
                        ((co->co_flags & CO_OPTIMIZED)
                         ? PyTuple_GET_SIZE(co->co_freevars) : 0);
    PyObject **fast = f->f_localsplus;
    for (Py_ssize_t i = 0; i < co->co_nlocals; i++) {
        if (fast[i] != NULL && _PyAnota_WATCH_ON(_PyAnota_WATCH_SLOTS) &&
            _PyAnota_WatchCheckSlot(f, 0, (int)i, _PyAnota_WATCH_R) < 0) {
            return -1;
        }
    }
    for (Py_ssize_t j = 0; j < ncells; j++) {
        PyObject *cell = fast[co->co_nlocals + j];
        if (cell == NULL || !PyCell_Check(cell) || PyCell_GET(cell) == NULL) {
            continue;
        }
        if ((_PyAnota_WATCH_ON(_PyAnota_WATCH_SLOTS) &&
             _PyAnota_WatchCheckSlot(f, 1, (int)j, _PyAnota_WATCH_R) < 0) ||
            _PyAnota_WatchCheckCellSlot(cell, _PyAnota_WATCH_R,
                                        (PyObject *)co, j) < 0) {
            return -1;
        }
    }
    return 0;
}

static int
w_note_cells_once(PyFrameObject *f, int *changed)
{
    PyCodeObject *co = f->f_code;
    const WEntry *e = w_find(&w_tables[WT_SLOT], (PyObject *)co);
    Py_ssize_t ncells = PyTuple_GET_SIZE(co->co_cellvars) +
                        PyTuple_GET_SIZE(co->co_freevars), npos = 0;
    Py_ssize_t *pos;
    uint64_t gen = w_generation;
    int rc = 0;
    if (e == NULL || ncells == 0) {
        return 0;
    }
    pos = PyMem_Malloc((size_t)(e->nmembers ? e->nmembers : 1) * sizeof(Py_ssize_t));
    if (pos == NULL) {
        PyErr_NoMemory();
        return -1;
    }
    for (Py_ssize_t j = 0; j < e->nmembers; j++) {
        if (e->members[j].kind == WK_DEREF && e->members[j].pos < ncells) {
            pos[npos++] = e->members[j].pos;
        }
    }
    e = NULL;
    for (Py_ssize_t j = 0; rc == 0 && j < npos; j++) {
        PyObject *cell = f->f_localsplus[co->co_nlocals + pos[j]];
        PyObject *entry;
        if (cell == NULL || !PyCell_Check(cell)) {
            continue;
        }
        if (w_slot_cells != NULL) {
            int known = 0;
            for (Py_ssize_t i = 0; !known && i < PyList_GET_SIZE(w_slot_cells); i++) {
                PyObject *it = PyList_GET_ITEM(w_slot_cells, i);
                known = PyTuple_GET_ITEM(it, 0) == cell &&
                        PyTuple_GET_ITEM(it, 1) == (PyObject *)co &&
                        PyLong_AsSsize_t(PyTuple_GET_ITEM(it, 2)) == pos[j];
            }
            if (known) {
                continue;
            }
        }
        Py_INCREF(cell);
        entry = Py_BuildValue("(OOn)", cell, (PyObject *)co, pos[j]);
        w_bury(cell);
        if (entry == NULL) {
            rc = -1;
            break;
        }
        if (gen != w_generation) {
            w_bury(entry);
            *changed = 1;
            break;
        }
        if (w_slot_cells == NULL || (PyList_GET_SIZE(w_slot_cells) >= 64 &&
                PyList_GET_SIZE(w_slot_cells) >= 2 * w_slot_cells_pruned)) {
            PyObject *kept = PyList_New(0), *old = w_slot_cells;
            if (kept == NULL) {
                w_bury(entry);
                rc = -1;
                break;
            }
            for (Py_ssize_t i = 0; old != NULL && i < PyList_GET_SIZE(old); i++) {
                PyObject *it = PyList_GET_ITEM(old, i);
                if (Py_REFCNT(PyTuple_GET_ITEM(it, 0)) > 1 &&
                    PyList_Append(kept, it) < 0) {
                    rc = -1;
                    break;
                }
            }
            if (rc < 0 || gen != w_generation || old != w_slot_cells) {
                if (rc == 0) {
                    *changed = 1;
                }
                w_bury(kept);
                w_bury(entry);
                break;
            }
            w_slot_cells = kept;
            w_slot_cells_pruned = PyList_GET_SIZE(kept);
            if (old != NULL) {
                w_bury(old);
            }
        }
        if (PyList_Append(w_slot_cells, entry) < 0) {
            rc = -1;
        }
        w_bury(entry);
    }
    PyMem_Free(pos);
    w_release_graveyard();
    if (rc == 0 && gen != w_generation) {
        *changed = 1;
    }
    return rc;
}

int
_PyAnota_WatchNoteFrameCells(PyFrameObject *f)
{
    for (int attempt = 0; attempt < 16; attempt++) {
        int changed = 0;
        if (w_note_cells_once(f, &changed) < 0) {
            return -1;
        }
        if (!changed) {
            return 0;
        }
    }
    PyErr_SetString(PyExc_RuntimeError,
                    "ANOTA_WATCH: rules kept changing while a frame's watched "
                    "cells were registered");
    return -1;
}

int
_PyAnota_WatchCheckSlice(PyObject *seq, Py_ssize_t start, Py_ssize_t step,
                         Py_ssize_t count, int mode)
{
    WQuery q = {.kind = WQ_RANGE, .lo = start, .step = step ? step : 1,
                .count = count > 0 ? count : 0};
    if (w_check_entry(seq, &q, w_mode_bit(mode)) < 0) {
        return -1;
    }
    return (mode & _PyAnota_WATCH_R) ? w_check_elements(seq, &q) : 0;
}

int
_PyAnota_WatchCheckAll(PyObject *obj, int mode)
{
    WQuery q = {.kind = WQ_ALL};
    WQuery qo = {.kind = WK_OBJECT};
    if (obj == NULL) {
        return 0;
    }
    q.count = PyList_Check(obj) || PyTuple_Check(obj) ? Py_SIZE(obj) : PY_SSIZE_T_MAX;
    if (w_check_entry(obj, &q, w_mode_bit(mode)) < 0) {
        return -1;
    }
    if ((mode & _PyAnota_WATCH_R) && !(mode & _PyAnota_WATCH_LOCATIONS) &&
        _PyAnota_WATCH_ON(_PyAnota_WATCH_OBJR)) {
        if (PyList_Check(obj) || PyTuple_Check(obj)) {
            for (Py_ssize_t i = 0; i < Py_SIZE(obj); i++) {
                PyObject *item = PyList_Check(obj) ? PyList_GET_ITEM(obj, i)
                                                   : PyTuple_GET_ITEM(obj, i);
                if (w_check_entry(item, &qo, ANOTA_MODE_R) < 0) {
                    return -1;
                }
            }
        }
        else if (PyDict_Check(obj)) {
            PyObject *k, *v;
            Py_ssize_t pos = 0;
            while (PyDict_Next(obj, &pos, &k, &v)) {
                int rc;
                Py_INCREF(k);
                Py_INCREF(v);
                rc = w_check_entry(k, &qo, ANOTA_MODE_R) < 0 ||
                     w_check_entry(v, &qo, ANOTA_MODE_R) < 0;
                Py_DECREF(k);
                Py_DECREF(v);
                if (rc) {
                    return -1;
                }
            }
        }
    }
    return 0;
}

static PyObject *
w_raw_get(PyObject *d, PyObject *key, int *unknown)
{
    Py_hash_t h;
    PyObject *v, *k, *found = NULL;
    Py_ssize_t pos = 0;
    *unknown = 0;
    if (d == NULL || !PyDict_Check(d)) {
        return NULL;
    }
    if (_PyAnota_DictExactStrKeys(d)) {
        if ((h = PyObject_Hash(key)) == -1) {
            PyErr_Clear();
            *unknown = 1;
            return NULL;
        }
        v = _PyDict_GetItem_KnownHash(d, key, h);
        if (v == NULL && PyErr_Occurred()) {
            PyErr_Clear();
            *unknown = 1;
        }
        return v;
    }
    while (PyDict_Next(d, &pos, &k, &v)) {
        if (PyUnicode_CheckExact(k)) {
            if (found == NULL && w_str_eq(k, key, 1)) {
                found = v;
            }
        }
        else if (!w_plain_key(k, 0)) {
            *unknown = 1;
        }
    }
    return found;
}

static int
w_mx_same_impl(PyObject *impl, const void *con, PyObject *code)
{
    if (PyFunction_Check(impl)) {
        return con == (const void *)PyFunction_AS_FRAME_CONSTRUCTOR(impl) ||
               PyFunction_GET_CODE(impl) == code;
    }
    return impl == code;
}

static int
w_mx_matches(const WMember *mb, PyObject *receiver, const void *con, PyObject *code)
{
    PyObject *impls = mb->impls, *mro;
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(impls); i++) {
        if (w_mx_same_impl(PyList_GET_ITEM(impls, i), con, code)) {
            return 1;
        }
    }
    mro = Py_TYPE(receiver)->tp_mro;
    for (Py_ssize_t i = 0; mro != NULL && PyTuple_Check(mro) && i < PyTuple_GET_SIZE(mro); i++) {
        int unknown;
        PyObject *v = w_raw_get(((PyTypeObject *)PyTuple_GET_ITEM(mro, i))->tp_dict,
                                mb->key, &unknown);
        if (unknown || (v != NULL && PyFunction_Check(v) && w_mx_same_impl(v, con, code))) {
            return 1;
        }
    }
    return 0;
}

static int
w_mx_report(PyObject *receiver, const WMember *mb, unsigned char m)
{
    WQuery q = {.kind = WK_ATTR, .key = mb->key};
    int rc;
    w_check_seq++;
    if (W_CHECKS_SUSPENDED()) {
        return 0;
    }
    WATCH_STACK_POSITION(sp);
    watch_dedupe_enter(sp);
    access_check_depth++;
    rc = w_report(sp, m, receiver, &q, mb);
    access_check_depth--;
    return rc < 0 ? -1 : 0;
}

static int
w_mx_check(PyObject *receiver, const void *con, PyObject *code)
{
    const WEntry *e;
    if (receiver == NULL || (e = w_find(&w_tables[WT_OWNER], receiver)) == NULL) {
        return 0;
    }
    for (Py_ssize_t i = 0; i < e->nmembers; i++) {
        const WMember *mb = &e->members[i];
        if (w_member_x(mb) && w_mx_matches(mb, receiver, con, code)) {
            return w_mx_report(receiver, mb, ANOTA_MODE_X);
        }
    }
    return 0;
}

static PyObject *
w_frame_arg(PyFrameObject *f, Py_ssize_t i)
{
    PyCodeObject *co = f->f_code;
    PyObject *v = f->f_localsplus[i];
    if (v == NULL && co->co_cell2arg != NULL) {
        for (Py_ssize_t j = 0; j < PyTuple_GET_SIZE(co->co_cellvars); j++) {
            if (co->co_cell2arg[j] == i) {
                PyObject *cell = f->f_localsplus[co->co_nlocals + j];
                return cell != NULL ? PyCell_GET(cell) : NULL;
            }
        }
    }
    return v;
}

int
_PyAnota_WatchCheckFrameReceiver(PyFrameObject *f, const void *con)
{
    PyCodeObject *co = f->f_code;
    if (!w_mx_active) {
        return 0;
    }
    if (co->co_argcount > 0) {
        return w_mx_check(w_frame_arg(f, 0), con, (PyObject *)co);
    }
    if (co->co_kwonlyargcount > 0 &&
        w_mx_check(w_frame_arg(f, 0), con, (PyObject *)co) < 0) {
        return -1;
    }
    if (co->co_flags & CO_VARARGS) {
        PyObject *t = w_frame_arg(f, co->co_kwonlyargcount);
        if (t != NULL && PyTuple_Check(t) && PyTuple_GET_SIZE(t) > 0) {
            return w_mx_check(PyTuple_GET_ITEM(t, 0), con, (PyObject *)co);
        }
    }
    return 0;
}

int
_PyAnota_WatchCheckFuncCode(PyObject *func)
{
    const WTable *t = &w_tables[WT_OWNER];
    if (!w_mx_active) {
        return 0;
    }
    for (Py_ssize_t i = 0; i < t->n; i++) {
        const WEntry *e = &t->entries[i];
        for (Py_ssize_t j = 0; j < e->nmembers; j++) {
            const WMember *mb = &e->members[j];
            if (!w_member_x(mb)) {
                continue;
            }
            for (Py_ssize_t k = 0; k < PyList_GET_SIZE(mb->impls); k++) {
                if (PyList_GET_ITEM(mb->impls, k) == func) {
                    return w_mx_report(e->owner, mb, ANOTA_MODE_W);
                }
            }
        }
    }
    return 0;
}

static int
w_mx_namespace_of(PyTypeObject *tp, PyObject *dict)
{
    PyObject *mro = tp->tp_mro;
    if (tp->tp_dict == dict) {
        return 1;
    }
    for (Py_ssize_t i = 0; mro != NULL && PyTuple_Check(mro) && i < PyTuple_GET_SIZE(mro); i++) {
        if (((PyTypeObject *)PyTuple_GET_ITEM(mro, i))->tp_dict == dict) {
            return 1;
        }
    }
    return 0;
}

static int
w_mx_pinned_name(PyObject *key)
{
    return w_is_attr_name(key, "__getattr__") || w_is_attr_name(key, "__getattribute__");
}

static int
w_mx_namespace_write(uintptr_t sp, PyObject *dict, const WQuery *q)
{
    const WTable *t = &w_tables[WT_OWNER];
    int result = 0;
    for (Py_ssize_t i = 0; i < t->n; i++) {
        const WEntry *e = &t->entries[i];
        int in_mro = -1;
        for (Py_ssize_t j = 0; j < e->nmembers; j++) {
            const WMember *mb = &e->members[j];
            PyObject *v = w_store_value;
            int match, member;
            if (!w_member_x(mb)) {
                continue;
            }
            if (in_mro < 0) {
                in_mro = w_mx_namespace_of(Py_TYPE(e->owner), dict);
            }
            if (!in_mro) {
                break;
            }
            if (q->kind == WQ_ALL || !PyUnicode_CheckExact(q->key)) {
                match = member = q->kind == WQ_ALL || !w_plain_key(q->key, 0);
            }
            else {
                member = w_str_eq(mb->key, q->key, 1);
                match = member || w_mx_pinned_name(q->key);
            }
            if (!match) {
                continue;
            }
            if (result == 0) {
                WQuery qa = {.kind = WK_ATTR, .key = mb->key};
                result = w_report(sp, ANOTA_MODE_W, e->owner, &qa, mb);
                if (result < 0) {
                    return -1;
                }
            }
            if (member && w_store_known && q->kind == WK_ITEM &&
                v != NULL && PyFunction_Check(v)) {
                if (PyList_Append(mb->impls, v) < 0 ||
                    PyList_Append(mb->impls, PyFunction_GET_CODE(v)) < 0) {
                    return -1;
                }
            }
        }
    }
    return result;
}

int
_PyAnota_WatchCheckDictStore(PyObject *dict, PyObject *key, PyObject *value, int stored)
{
    int rc, known = w_store_known;
    PyObject *old = w_store_value;
    w_store_known = 1;
    w_store_value = value;
    rc = _PyAnota_WatchCheckItem(dict, key,
                                 _PyAnota_WATCH_W | (stored ? _PyAnota_WATCH_STORED : 0));
    w_store_known = known;
    w_store_value = old;
    return rc;
}

int
_PyAnotaWatch_OnEffectiveCall(const _PyAnotaEffectiveCall *call)
{
    WQuery q = {.kind = WK_OBJECT};
    PyObject *callable = call->callable;
    if (!_PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)) {
        return 0;
    }
    if (w_x_active && w_check_entry(callable, &q, ANOTA_MODE_X) < 0) {
        return -1;
    }
    if (w_r_active) {
        if (PyCFunction_Check(callable)) {
            PyObject *self = PyCFunction_GET_SELF(callable);
            if (self != NULL && !PyModule_Check(self) &&
                w_check_entry(self, &q, ANOTA_MODE_R) < 0) {
                return -1;
            }
        }
        if (call->argstuple != NULL) {
            for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(call->argstuple); i++) {
                if (w_check_entry(PyTuple_GET_ITEM(call->argstuple, i), &q,
                                  ANOTA_MODE_R) < 0) {
                    return -1;
                }
            }
            if (call->kwdict != NULL) {
                PyObject *k, *v;
                Py_ssize_t pos = 0;
                while (PyDict_Next(call->kwdict, &pos, &k, &v)) {
                    if (w_check_entry(v, &q, ANOTA_MODE_R) < 0) {
                        return -1;
                    }
                }
            }
        }
        else if (call->args != NULL) {
            Py_ssize_t n = call->nargs +
                           (call->kwnames ? PyTuple_GET_SIZE(call->kwnames) : 0);
            for (Py_ssize_t i = 0; i < n; i++) {
                if (w_check_entry(call->args[i], &q, ANOTA_MODE_R) < 0) {
                    return -1;
                }
            }
        }
    }
    if (w_xdescr_n > 0 && PyCFunction_Check(callable)) {
        PyMethodDef *ml = ((PyCFunctionObject *)callable)->m_ml;
        for (Py_ssize_t i = 0; i < w_xdescr_n; i++) {
            if (((PyMethodDescrObject *)w_xdescr[i])->d_method == ml &&
                w_check_entry(w_xdescr[i], &q, ANOTA_MODE_X) < 0) {
                return -1;
            }
        }
    }
    return 0;
}

int
_PyAnota_WatchCheckSlot(PyFrameObject *f, int deref, int index, int mode)
{
    const WTable *t = &w_tables[WT_SLOT];
    unsigned char m = w_mode_bit(mode);
    int kind = deref ? WK_DEREF : WK_FAST;
    PyObject *targets[2];
    int rc = 0;

    if (t->n == 0 || f == NULL || W_CHECKS_SUSPENDED()) {
        return 0;
    }
    targets[0] = (PyObject *)f->f_code;
    targets[1] = (PyObject *)f;
    WATCH_STACK_POSITION(sp);
    watch_dedupe_enter(sp);
    access_check_depth++;
    for (int i = 0; i < 2 && rc == 0; i++) {
        const WEntry *e = w_find(t, targets[i]);
        if (e == NULL) continue;
        for (Py_ssize_t j = 0; j < e->nmembers; j++) {
            const WMember *mb = &e->members[j];
            if (mb->kind == kind && mb->pos == index &&
                w_denies(mb->allow, mb->block, m)) {
                WQuery q = {.kind = kind, .lo = index};
                rc = w_report(sp, m, targets[i], &q, mb);
                break;
            }
        }
    }
    access_check_depth--;
    return rc < 0 ? -1 : 0;
}

static int
anota_object_blocks_mode(PyObject *obj, unsigned char mode_bit)
{
    const WEntry *e = w_find(&w_tables[WT_OWNER], obj);
    return e != NULL && e->has_obj && w_denies(e->obj_allow, e->obj_block, mode_bit);
}

static int
anota_watch_size(Py_ssize_t size)
{
    if (size >= 8) {
        return 8;
    }
    if (size >= 4) {
        return 4;
    }
    if (size >= 2) {
        return 2;
    }
    if (size >= 1) {
        return 1;
    }
    return 0;
}

static int
anota_native_region_for_object(PyObject *obj, void **address, Py_ssize_t *size)
{
    if (PyByteArray_Check(obj)) {
        Py_ssize_t n = PyByteArray_GET_SIZE(obj);
        if (n <= 0) {
            return 0;
        }
        *address = (void *)PyByteArray_AS_STRING(obj);
        *size = anota_watch_size(n);
        return *size > 0;
    }

    if (PyBytes_Check(obj)) {
        Py_ssize_t n = PyBytes_GET_SIZE(obj);
        if (n <= 0) {
            return 0;
        }
        *address = (void *)PyBytes_AS_STRING(obj);
        *size = anota_watch_size(n);
        return *size > 0;
    }

    return 0;
}

static void
anota_native_watch_guard_clear(_PyAnotaNativeWatchGuard *guard)
{
    int i;

    if (guard == NULL) {
        return;
    }

    if (guard->read_fd >= 0) {
        close(guard->read_fd);
        guard->read_fd = -1;
    }

    for (i = 0; i < guard->spec_count; i++) {
        Py_CLEAR(guard->objects[i]);
        guard->addresses[i] = NULL;
        guard->sizes[i] = 0;
    }

    guard->spec_count = 0;
    guard->tracer_pid = 0;
    guard->active = 0;
}

static int
anota_native_watch_guard_add(_PyAnotaNativeWatchGuard *guard, PyObject *obj)
{
    int blocked;
    void *address = NULL;
    Py_ssize_t size = 0;
    int i;

    if (guard->spec_count >= Py_ANOTA_NATIVE_WATCH_MAX_SPECS) {
        return 0;
    }
    if (obj == NULL || PyModule_Check(obj)) {
        return 0;
    }

    blocked = anota_object_blocks_mode(obj, ANOTA_MODE_W);
    if (blocked < 0) {
        return -1;
    }
    if (!blocked) {
        return 0;
    }

    if (!anota_native_region_for_object(obj, &address, &size)) {
        return 0;
    }

    for (i = 0; i < guard->spec_count; i++) {
        if (guard->objects[i] == obj || guard->addresses[i] == address) {
            return 0;
        }
    }

    Py_INCREF(obj);
    guard->objects[guard->spec_count] = obj;
    guard->addresses[guard->spec_count] = address;
    guard->sizes[guard->spec_count] = size;
    guard->spec_count++;
    return 0;
}

#if defined(__linux__) && defined(__x86_64__)
static int
anota_native_write_message(int fd, const AnotaNativeWatchMessage *msg)
{
    const char *buf = (const char *)msg;
    size_t remaining = sizeof(*msg);

    while (remaining > 0) {
        ssize_t written = write(fd, buf, remaining);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        buf += written;
        remaining -= (size_t)written;
    }
    return 0;
}

static int
anota_native_read_message(int fd, AnotaNativeWatchMessage *msg)
{
    char *buf = (char *)msg;
    size_t remaining = sizeof(*msg);

    while (remaining > 0) {
        ssize_t nread = read(fd, buf, remaining);
        if (nread == 0) {
            return 0;
        }
        if (nread < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        buf += nread;
        remaining -= (size_t)nread;
    }
    return 1;
}

static long
anota_native_ptrace(int request, pid_t pid, void *addr, void *data)
{
    errno = 0;
    long result = ptrace(request, pid, addr, data);
    if (result == -1 && errno != 0) {
        return -1;
    }
    return result;
}

static unsigned long long
anota_native_encode_dr7(int slot, Py_ssize_t size)
{
    unsigned long long dr7 = 0;
    unsigned long long len_bits;

    switch (size) {
    case 1:
        len_bits = 0x0;
        break;
    case 2:
        len_bits = 0x1;
        break;
    case 4:
        len_bits = 0x3;
        break;
    case 8:
        len_bits = 0x2;
        break;
    default:
        return 0;
    }

    dr7 |= 1ULL << (slot * 2);
    dr7 |= 0x1ULL << (16 + slot * 4);
    dr7 |= len_bits << (18 + slot * 4);
    return dr7;
}

static int
anota_native_wait_for_stop(pid_t pid, int *status)
{
    int rc;

    do {
        rc = waitpid(pid, status, 0);
    } while (rc < 0 && errno == EINTR);
    return rc == pid ? 0 : -1;
}

static void
anota_native_trace_parent(pid_t parent_pid,
                          int write_fd,
                          const AnotaNativeWatchSpec *specs,
                          int spec_count)
{
    AnotaNativeWatchMessage msg;
    unsigned long long dr7 = 0;
    int status;
    int i;

    memset(&msg, 0, sizeof(msg));

    if (anota_native_ptrace(PTRACE_ATTACH, parent_pid, NULL, NULL) < 0) {
        msg.kind = ANOTA_NATIVE_MSG_ERROR;
        msg.error_no = errno;
        (void)anota_native_write_message(write_fd, &msg);
        _exit(1);
    }

    if (anota_native_wait_for_stop(parent_pid, &status) < 0 || !WIFSTOPPED(status)) {
        msg.kind = ANOTA_NATIVE_MSG_ERROR;
        msg.error_no = errno ? errno : ECHILD;
        (void)anota_native_write_message(write_fd, &msg);
        _exit(1);
    }

    for (i = 0; i < spec_count; i++) {
        if (anota_native_ptrace(PTRACE_POKEUSER, parent_pid,
                                (void *)offsetof(struct user, u_debugreg[i]),
                                (void *)specs[i].address) < 0) {
            msg.kind = ANOTA_NATIVE_MSG_ERROR;
            msg.error_no = errno;
            (void)anota_native_write_message(write_fd, &msg);
            _exit(1);
        }
        dr7 |= specs[i].dr7;
    }
    if (anota_native_ptrace(PTRACE_POKEUSER, parent_pid,
                            (void *)offsetof(struct user, u_debugreg[6]),
                            (void *)0) < 0 ||
        anota_native_ptrace(PTRACE_POKEUSER, parent_pid,
                            (void *)offsetof(struct user, u_debugreg[7]),
                            (void *)dr7) < 0) {
        msg.kind = ANOTA_NATIVE_MSG_ERROR;
        msg.error_no = errno;
        (void)anota_native_write_message(write_fd, &msg);
        _exit(1);
    }

    msg.kind = ANOTA_NATIVE_MSG_READY;
    if (anota_native_write_message(write_fd, &msg) < 0) {
        _exit(1);
    }

    if (anota_native_ptrace(PTRACE_CONT, parent_pid, NULL, NULL) < 0) {
        _exit(1);
    }

    for (;;) {
        unsigned long long dr6 = 0;
        int stop_signal;

        if (anota_native_wait_for_stop(parent_pid, &status) < 0) {
            msg.kind = ANOTA_NATIVE_MSG_ERROR;
            msg.error_no = errno ? errno : ECHILD;
            (void)anota_native_write_message(write_fd, &msg);
            _exit(1);
        }

        if (!WIFSTOPPED(status)) {
            msg.kind = ANOTA_NATIVE_MSG_DONE;
            (void)anota_native_write_message(write_fd, &msg);
            _exit(0);
        }

        stop_signal = WSTOPSIG(status);
        if (stop_signal == SIGTRAP) {
            errno = 0;
            dr6 = (unsigned long long)ptrace(
                PTRACE_PEEKUSER,
                parent_pid,
                (void *)offsetof(struct user, u_debugreg[6]),
                NULL);
            if (!(dr6 == (unsigned long long)-1 && errno != 0) &&
                (dr6 & ((1ULL << spec_count) - 1ULL)) != 0) {
                int slot = 0;
                while (slot < spec_count && !(dr6 & (1ULL << slot))) {
                    slot++;
                }
                msg.kind = ANOTA_NATIVE_MSG_EVENT;
                msg.signal_no = stop_signal;
                msg.slot = slot;
                msg.dr6 = dr6;
                if (slot < spec_count) {
                    msg.address = specs[slot].address;
                }
                (void)anota_native_ptrace(PTRACE_POKEUSER, parent_pid,
                                          (void *)offsetof(struct user, u_debugreg[7]),
                                          (void *)0);
                (void)anota_native_ptrace(PTRACE_POKEUSER, parent_pid,
                                          (void *)offsetof(struct user, u_debugreg[6]),
                                          (void *)0);
                (void)anota_native_write_message(write_fd, &msg);
                (void)anota_native_ptrace(PTRACE_DETACH, parent_pid, NULL, NULL);
                _exit(0);
            }
        }

        if (stop_signal == SIGWINCH) {
            msg.kind = ANOTA_NATIVE_MSG_DONE;
            (void)anota_native_ptrace(PTRACE_POKEUSER, parent_pid,
                                      (void *)offsetof(struct user, u_debugreg[7]),
                                      (void *)0);
            (void)anota_native_ptrace(PTRACE_POKEUSER, parent_pid,
                                      (void *)offsetof(struct user, u_debugreg[6]),
                                      (void *)0);
            (void)anota_native_write_message(write_fd, &msg);
            (void)anota_native_ptrace(PTRACE_DETACH, parent_pid, NULL, NULL);
            _exit(0);
        }

        if (anota_native_ptrace(PTRACE_CONT, parent_pid, NULL,
                                (void *)(intptr_t)stop_signal) < 0) {
            msg.kind = ANOTA_NATIVE_MSG_ERROR;
            msg.error_no = errno;
            (void)anota_native_write_message(write_fd, &msg);
            _exit(1);
        }
    }
}

static int
anota_native_watch_start(PyThreadState *tstate, _PyAnotaNativeWatchGuard *guard)
{
    AnotaNativeWatchSpec specs[Py_ANOTA_NATIVE_WATCH_MAX_SPECS];
    AnotaNativeWatchMessage msg;
    int fds[2];
    pid_t pid;
    int i;
    int status;

    (void)tstate;

    if (guard->spec_count == 0) {
        return 0;
    }

    if (pipe(fds) < 0) {
        PyErr_SetFromErrno(PyExc_OSError);
        return -1;
    }

    pid = fork();
    if (pid < 0) {
        int saved_errno = errno;
        close(fds[0]);
        close(fds[1]);
        errno = saved_errno;
        PyErr_SetFromErrno(PyExc_OSError);
        return -1;
    }

    if (pid == 0) {
        close(fds[0]);
        for (i = 0; i < guard->spec_count; i++) {
            specs[i].address = (uintptr_t)guard->addresses[i];
            specs[i].dr7 = anota_native_encode_dr7(i, guard->sizes[i]);
        }
        anota_native_trace_parent(getppid(), fds[1], specs, guard->spec_count);
        _exit(1);
    }

    close(fds[1]);
    guard->tracer_pid = (int)pid;
    guard->read_fd = fds[0];

#ifdef PR_SET_PTRACER
    (void)prctl(PR_SET_PTRACER, (unsigned long)pid, 0, 0, 0);
#endif

    status = anota_native_read_message(guard->read_fd, &msg);
    if (status <= 0 || msg.kind != ANOTA_NATIVE_MSG_READY) {
        if (status > 0 && msg.kind == ANOTA_NATIVE_MSG_ERROR && msg.error_no != 0) {
            errno = msg.error_no;
            PyErr_SetFromErrno(PyExc_OSError);
        }
        else {
            PyErr_SetString(PyExc_RuntimeError,
                            "ANOTA_WATCH native monitor failed to initialize");
        }
        anota_native_watch_guard_clear(guard);
        waitpid(pid, NULL, 0);
        return -1;
    }

    guard->active = 1;
    return 0;
}
#else
static int
anota_native_watch_start(PyThreadState *tstate, _PyAnotaNativeWatchGuard *guard)
{
    (void)tstate;
    (void)guard;
    return 0;
}
#endif

static int
anota_native_watch_begin_common(PyThreadState *tstate,
                                PyObject *func,
                                _PyAnotaNativeWatchGuard *guard)
{
    if (guard->spec_count == 0 || anota_native_watch_reentrant()) {
        anota_native_watch_guard_clear(guard);
        guard->read_fd = -1;
        return 0;
    }

    anota_native_watch_depth++;
    if (anota_native_watch_start(tstate, guard) < 0) {
        anota_native_watch_depth--;
        return -1;
    }

    if (!guard->active) {
        anota_native_watch_depth--;
        anota_native_watch_guard_clear(guard);
    }

    (void)func;
    return 0;
}

static int
anota_native_collect_func_self(PyObject *func, _PyAnotaNativeWatchGuard *guard)
{
    if (PyCFunction_Check(func)) {
        if (anota_native_watch_guard_add(guard, PyCFunction_GET_SELF(func)) < 0) {
            return -1;
        }
    }
    return 0;
}

int
_PyAnota_NativeWatchBeginVectorcall(PyThreadState *tstate,
                                    PyObject *func,
                                    PyObject *const *args,
                                    Py_ssize_t nargs,
                                    Py_ssize_t nkwargs,
                                    PyObject *kwnames,
                                    _PyAnotaNativeWatchGuard *guard)
{
    Py_ssize_t total_args = nargs + nkwargs;
    Py_ssize_t i;

    (void)kwnames;
    memset(guard, 0, sizeof(*guard));
    guard->read_fd = -1;

    if (anota_native_collect_func_self(func, guard) < 0) {
        anota_native_watch_guard_clear(guard);
        return -1;
    }

    for (i = 0; i < total_args; i++) {
        if (anota_native_watch_guard_add(guard, args[i]) < 0) {
            anota_native_watch_guard_clear(guard);
            return -1;
        }
    }

    return anota_native_watch_begin_common(tstate, func, guard);
}

int
_PyAnota_NativeWatchBeginTupleDictCall(PyThreadState *tstate,
                                       PyObject *func,
                                       PyObject *args_tuple,
                                       PyObject *kwargs_dict,
                                       _PyAnotaNativeWatchGuard *guard)
{
    Py_ssize_t i;

    memset(guard, 0, sizeof(*guard));
    guard->read_fd = -1;

    if (anota_native_collect_func_self(func, guard) < 0) {
        anota_native_watch_guard_clear(guard);
        return -1;
    }

    if (args_tuple != NULL) {
        Py_ssize_t nargs = PyTuple_GET_SIZE(args_tuple);
        for (i = 0; i < nargs; i++) {
            if (anota_native_watch_guard_add(guard, PyTuple_GET_ITEM(args_tuple, i)) < 0) {
                anota_native_watch_guard_clear(guard);
                return -1;
            }
        }
    }

    if (kwargs_dict != NULL) {
        PyObject *key;
        PyObject *value;
        Py_ssize_t pos = 0;
        while (PyDict_Next(kwargs_dict, &pos, &key, &value)) {
            if (anota_native_watch_guard_add(guard, value) < 0) {
                anota_native_watch_guard_clear(guard);
                return -1;
            }
        }
    }

    return anota_native_watch_begin_common(tstate, func, guard);
}

int
_PyAnota_NativeWatchEnd(PyThreadState *tstate,
                        PyObject *func,
                        _PyAnotaNativeWatchGuard *guard)
{
    int violation = 0;
    int active;
    int native_event = 0;
    char object_text[512], func_text[512], human[1024];

    if (guard == NULL) {
        return 0;
    }

    active = guard->active;

#if defined(__linux__) && defined(__x86_64__)
    if (active) {
        AnotaNativeWatchMessage msg;
        int wait_rc;

        memset(&msg, 0, sizeof(msg));
        wait_rc = waitpid((pid_t)guard->tracer_pid, NULL, WNOHANG);
        if (wait_rc == 0) {
            raise(SIGWINCH);
        }

        wait_rc = anota_native_read_message(guard->read_fd, &msg);
        if (wait_rc < 0) {
            PyErr_SetFromErrno(PyExc_OSError);
            anota_native_watch_guard_clear(guard);
            anota_native_watch_depth--;
            return -1;
        }

        if (msg.kind == ANOTA_NATIVE_MSG_EVENT) {
            int slot = msg.slot;
            PyObject *target = NULL;

            if (slot >= 0 && slot < guard->spec_count) {
                target = guard->objects[slot];
            }
            _PyAnotaReport_DescribeObject(target != NULL ? target : Py_None,
                                          object_text, sizeof(object_text));
            _PyAnotaReport_DescribeCallable(func, func_text, sizeof(func_text));
            PyOS_snprintf(human, sizeof(human),
                          "blocked native W access on object %s while calling %s",
                          object_text, func_text);
            native_event = 1;
        }
        else if (msg.kind == ANOTA_NATIVE_MSG_ERROR) {
            if (!_PyErr_Occurred(tstate)) {
                errno = msg.error_no ? msg.error_no : EIO;
                PyErr_SetFromErrno(PyExc_OSError);
            }
            violation = -1;
        }

        waitpid((pid_t)guard->tracer_pid, NULL, 0);
    }
#else
    (void)tstate;
    (void)func;
#endif

    anota_native_watch_guard_clear(guard);
    if (active) {
        anota_native_watch_depth--;
    }
    if (native_event) {
        _PyAnotaReport report = {
            .kind = ANOTA_KIND_WATCH,
            .op = "W",
            .target = object_text,
            .detail = "blocked native W access",
            .policy = "ANOTA_WATCH W (native watchpoint)",
            .message = human,
            .exc_message = "ANOTA_WATCH native policy violation",
        };
        if (_PyAnotaReport_Violation(&report) < 0) {
            violation = -1;
        }
    }
    return violation;
}

enum {
    SEL_MEMBER = 0,
    SEL_OBJECT,
    SEL_ATTR,
    SEL_ITEM,
    SEL_CELL,
    SEL_CODE_SLOT,
    SEL_FRAME_SLOT,
    SEL_INSTANCES,
};

typedef struct {
    PyObject_HEAD
    int sel;
    int mkind;
    PyObject *target;
    PyObject *key;
    Py_ssize_t pos;
} AnotaWatchSelector;

static const char *const sel_names[] = {
    "member", "OBJECT", "ATTR", "ITEM", "CELL", "CODE_SLOT", "FRAME_SLOT",
    "INSTANCES",
};

static PyObject *
selector_new(int sel, int mkind, PyObject *target, PyObject *key, Py_ssize_t pos)
{
    AnotaWatchSelector *s;
    if (PyType_Ready(&AnotaWatchSelector_Type) < 0) {
        return NULL;
    }
    Py_XINCREF(target);
    Py_XINCREF(key);
    s = PyObject_GC_New(AnotaWatchSelector, &AnotaWatchSelector_Type);
    if (s == NULL) {
        Py_XDECREF(target);
        Py_XDECREF(key);
        return NULL;
    }
    s->sel = sel;
    s->mkind = mkind;
    s->target = target;
    s->key = key;
    s->pos = pos;
    PyObject_GC_Track(s);
    return (PyObject *)s;
}

static int
selector_traverse(AnotaWatchSelector *s, visitproc visit, void *arg)
{
    Py_VISIT(s->target);
    Py_VISIT(s->key);
    return 0;
}

static int
selector_clear(AnotaWatchSelector *s)
{
    Py_CLEAR(s->target);
    Py_CLEAR(s->key);
    return 0;
}

static void
selector_dealloc(AnotaWatchSelector *s)
{
    PyObject_GC_UnTrack(s);
    selector_clear(s);
    PyObject_GC_Del(s);
}

static PyObject *
selector_repr(AnotaWatchSelector *s)
{
    char target[512] = "", key[320] = "";
    if (s->target != NULL) {
        _PyAnotaReport_DescribeObject(s->target, target, sizeof(target));
    }
    if (s->key != NULL) {
        _PyAnotaReport_DescribeSelector(s->key, key, sizeof(key));
    }
    if (s->sel == SEL_MEMBER) {
        return PyUnicode_FromFormat("ANOTA_WATCH.%s(%s)",
                                    s->mkind == WK_ATTR ? "ATTR" : "ITEM", key);
    }
    if (s->sel == SEL_INSTANCES) {
        const char *member = s->mkind == WK_ATTR ? "ATTR" : s->mkind == WK_ITEM ? "ITEM" : NULL;
        if (member == NULL) {
            return PyUnicode_FromFormat("ANOTA_WATCH.INSTANCES(%s%s)", target,
                                        s->pos ? ", subclasses=True" : "");
        }
        return PyUnicode_FromFormat("ANOTA_WATCH.INSTANCES(%s, member=%s(%s)%s)", target,
                                    member, key, s->pos ? ", subclasses=True" : "");
    }
    if (s->key == NULL) {
        return PyUnicode_FromFormat("ANOTA_WATCH.%s(%s)", sel_names[s->sel], target);
    }
    return PyUnicode_FromFormat("ANOTA_WATCH.%s(%s, %s)", sel_names[s->sel], target, key);
}

static PyTypeObject AnotaWatchSelector_Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "ANOTA_WATCH.selector",
    .tp_basicsize = sizeof(AnotaWatchSelector),
    .tp_dealloc = (destructor)selector_dealloc,
    .tp_repr = (reprfunc)selector_repr,
    .tp_flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_HAVE_GC,
    .tp_doc = "ANOTA_WATCH typed selector (immutable)",
    .tp_traverse = (traverseproc)selector_traverse,
    .tp_clear = (inquiry)selector_clear,
};

static inline AnotaWatchSelector *
as_selector(PyObject *o)
{
    return Py_IS_TYPE(o, &AnotaWatchSelector_Type) ? (AnotaWatchSelector *)o : NULL;
}

typedef struct {
    int tkind;
    PyObject *target;   /* borrowed */
    int mkind;
    PyObject *key;
    Py_ssize_t pos;
} WSel;

static int
w_resolve_member(PyObject *owner, int kind, PyObject *key, WSel *out)
{
    out->tkind = WT_OWNER;
    out->target = owner;
    out->key = NULL;
    out->pos = 0;
    if (kind == WK_ATTR) {
        if (!PyUnicode_CheckExact(key)) {
            PyErr_SetString(PyExc_TypeError,
                            "ANOTA_WATCH: an attribute name must be an exact str");
            return -1;
        }
        out->mkind = WK_ATTR;
        out->key = key;
        return 0;
    }
    if (PyList_Check(owner) || PyTuple_Check(owner)) {
        Py_ssize_t i;
        if (!PyLong_CheckExact(key) && !PyBool_Check(key)) {
            PyErr_SetString(PyExc_TypeError,
                            "ANOTA_WATCH: an item of a list/tuple is an int position");
            return -1;
        }
        i = PyLong_AsSsize_t(key);
        if (i == -1 && PyErr_Occurred()) {
            return -1;
        }
        if (i < 0) {
            i += Py_SIZE(owner);
            if (i < 0) {
                PyErr_SetString(PyExc_IndexError,
                                "ANOTA_WATCH: negative position out of range");
                return -1;
            }
        }
        out->mkind = WK_POS;
        out->pos = i;
        return 0;
    }
    if (!w_plain_key(key, 0)) {
        PyErr_Format(PyExc_TypeError,
                     "ANOTA_WATCH: unsupported item key type '%.100s' (supported: "
                     "exact str, bytes, int, float, bool, None and tuples of these)",
                     Py_TYPE(key)->tp_name);
        return -1;
    }
    out->mkind = WK_ITEM;
    out->key = key;
    return 0;
}

static int
w_resolve(PyObject *target, PyObject *key, PyObject *member, WSel *out)
{
    AnotaWatchSelector *s = as_selector(target);
    AnotaWatchSelector *ms;

    if (key == Py_None) key = NULL;
    if (member == Py_None) member = NULL;
    if (key != NULL && member != NULL) {
        PyErr_SetString(PyExc_TypeError,
                        "ANOTA_WATCH: give either key= (legacy) or member=, not both");
        return -1;
    }
    if (key != NULL && as_selector(key) != NULL) {
        member = key;
        key = NULL;
    }
    if (s != NULL) {
        switch (s->sel) {
        case SEL_MEMBER:
            PyErr_SetString(PyExc_TypeError,
                            "ANOTA_WATCH: ATTR(name)/ITEM(key) need an owner: "
                            "BLOCK(owner, modes, member=ATTR(name)) or ATTR(owner, name)");
            return -1;
        case SEL_OBJECT:
            target = s->target;
            s = NULL;
            break;
        default:
            if (key != NULL || member != NULL) {
                PyErr_Format(PyExc_TypeError,
                             "ANOTA_WATCH: %s(...) takes no key=/member=",
                             sel_names[s->sel]);
                return -1;
            }
            break;
        }
    }
    if (s != NULL) {
        switch (s->sel) {
        case SEL_ATTR:
        case SEL_ITEM:
            return w_resolve_member(s->target, s->sel == SEL_ATTR ? WK_ATTR : WK_ITEM,
                                    s->key, out);
        case SEL_CELL:
            out->tkind = WT_OWNER;
            out->target = s->target;
            out->mkind = WK_CELL;
            out->key = NULL;
            out->pos = 0;
            return 0;
        case SEL_INSTANCES:
            out->tkind = s->pos ? WT_TYPE_SUB : WT_TYPE;
            out->target = s->target;
            out->mkind = s->mkind;
            out->key = s->key;
            out->pos = 0;
            return 0;
        default:
            out->tkind = WT_SLOT;
            out->target = s->target;
            out->mkind = s->mkind;
            out->key = s->key;
            out->pos = s->pos;
            return 0;
        }
    }
    if (member != NULL) {
        ms = as_selector(member);
        if (ms == NULL || ms->sel != SEL_MEMBER) {
            PyErr_SetString(PyExc_TypeError,
                            "ANOTA_WATCH: member= must be ANOTA_WATCH.ATTR(name) or "
                            "ANOTA_WATCH.ITEM(key)");
            return -1;
        }
        return w_resolve_member(target, ms->mkind, ms->key, out);
    }
    if (key == NULL) {
        out->tkind = WT_OWNER;
        out->target = target;
        out->mkind = WK_OBJECT;
        out->key = NULL;
        out->pos = 0;
        return 0;
    }
    if (PyDict_Check(target) || PyList_Check(target) || PyTuple_Check(target)) {
        return w_resolve_member(target, WK_ITEM, key, out);
    }
    if (!PyUnicode_CheckExact(key)) {
        PyErr_Format(PyExc_TypeError,
                     "ANOTA_WATCH: legacy key= on a '%.100s' object means an attribute "
                     "and must be an exact str; use member=ANOTA_WATCH.ITEM(key) for an item",
                     Py_TYPE(target)->tp_name);
        return -1;
    }
    return w_resolve_member(target, WK_ATTR, key, out);
}

static int
w_is_shared_value(PyObject *o)
{
    if (o == Py_None || o == Py_True || o == Py_False || o == Py_Ellipsis ||
        o == Py_NotImplemented) {
        return 1;
    }
    if (PyLong_CheckExact(o)) {
#ifdef ANOTA_NO_INT_CACHE
        return o == _PyLong_GetZero() || o == _PyLong_GetOne();
#else
        int overflow;
        long v = PyLong_AsLongAndOverflow(o, &overflow);
        return !overflow && v >= -_PY_NSMALLNEGINTS && v < _PY_NSMALLPOSINTS;
#endif
    }
#ifdef ANOTA_NO_CHAR_CACHE
    if (PyUnicode_CheckExact(o)) {
        return PyUnicode_CHECK_INTERNED(o) || PyUnicode_GET_LENGTH(o) == 0;
    }
    if (PyBytes_CheckExact(o)) {
        return PyBytes_GET_SIZE(o) == 0;
    }
#endif
    if (PyUnicode_CheckExact(o)) {
        return PyUnicode_CHECK_INTERNED(o) || PyUnicode_GET_LENGTH(o) == 0 ||
               (PyUnicode_GET_LENGTH(o) == 1 && PyUnicode_READ_CHAR(o, 0) < 256);
    }
    if (PyBytes_CheckExact(o)) {
        return PyBytes_GET_SIZE(o) <= 1;
    }
    if (PyTuple_CheckExact(o)) {
        return PyTuple_GET_SIZE(o) == 0;
    }
    return 0;
}

static int
w_is_immutable_value(PyObject *o)
{
    return PyLong_CheckExact(o) || PyFloat_CheckExact(o) || PyComplex_CheckExact(o) ||
           PyUnicode_CheckExact(o) || PyTuple_CheckExact(o) ||
           PyFrozenSet_CheckExact(o) || PyBool_Check(o) || o == Py_None ||
           o == Py_Ellipsis || o == Py_NotImplemented;
}

static int
w_x_mediated(PyObject *o)
{
    if (!PyCallable_Check(o) ||
        PyFunction_Check(o) || PyCFunction_Check(o) || PyMethod_Check(o) ||
        Py_IS_TYPE(o, &PyMethodDescr_Type)) {
        return 1;
    }
    if (PyType_Check(o)) {
        PyTypeObject *meta = Py_TYPE(o);
        return ((PyTypeObject *)o)->tp_vectorcall == NULL &&
               (meta->tp_call == PyType_Type.tp_call ||
                _PyAnota_TypeHasSlotCall(meta));
    }
    return _PyAnota_TypeHasSlotCall(Py_TYPE(o));
}

static int
w_validate(const WSel *w, unsigned char bits, int allow)
{
    if (w->tkind == WT_OWNER && w->mkind == WK_OBJECT) {
        if (PyUnicode_Check(w->target) && PyUnicode_READY(w->target) < 0) {
            return -1;
        }
        if (w_is_shared_value(w->target)) {
            PyErr_Format(PyExc_ValueError,
                         "ANOTA_WATCH: '%.100s' value is shared by unrelated code "
                         "(None/bool/small int/interned or 1-char str/empty constant); "
                         "watch its location instead: ATTR(owner, name), "
                         "ITEM(container, key), CELL(...) or CODE_SLOT(...)",
                         Py_TYPE(w->target)->tp_name);
            return -1;
        }
        if ((bits & ANOTA_MODE_W) && w_is_immutable_value(w->target)) {
            PyErr_Format(PyExc_ValueError,
                         "ANOTA_WATCH: a '%.100s' object is immutable, so W of the "
                         "object can never happen; W of the location holding it "
                         "is ATTR(owner, name), ITEM(container, key), CELL(...) or "
                         "CODE_SLOT(...)",
                         Py_TYPE(w->target)->tp_name);
            return -1;
        }
    }
    int restricts_x = allow ? !(bits & ANOTA_MODE_X) : (bits & ANOTA_MODE_X);
    if (restricts_x && (w->tkind == WT_TYPE || w->tkind == WT_TYPE_SUB) &&
        w->mkind == WK_OBJECT) {
        PyTypeObject *tp = (PyTypeObject *)w->target, *native = NULL;
        PyObject *mro = tp->tp_mro;
        for (Py_ssize_t i = 0; mro != NULL && native == NULL && i < PyTuple_GET_SIZE(mro); i++) {
            PyTypeObject *b = (PyTypeObject *)PyTuple_GET_ITEM(mro, i);
            if (b->tp_call != NULL && !_PyAnota_TypeHasSlotCall(b)) {
                native = b;
            }
        }
        for (PyTypeObject *b = tp; native == NULL && b != NULL; b = b->tp_base) {
            if (b->tp_call != NULL && !_PyAnota_TypeHasSlotCall(b)) {
                native = b;
            }
        }
        if (native != NULL) {
            PyErr_Format(PyExc_ValueError,
                         "ANOTA_WATCH: calls of '%.100s' instances are not mediated "
                         "on every route ('%.100s' has a native call); watch the "
                         "function it calls", tp->tp_name, native->tp_name);
            return -1;
        }
    }
    if (restricts_x && w->tkind == WT_OWNER && w->mkind == WK_OBJECT &&
        !w_x_mediated(w->target)) {
        PyErr_Format(PyExc_ValueError,
                     "ANOTA_WATCH: calls of a '%.100s' object are not mediated "
                     "on every route (e.g. from C); watch the function it calls",
                     Py_TYPE(w->target)->tp_name);
        return -1;
    }
    if ((bits & ANOTA_MODE_X) && w->mkind != WK_OBJECT &&
        !(w->tkind == WT_OWNER && w->mkind == WK_ATTR && !allow)) {
        PyErr_SetString(PyExc_ValueError,
                        "ANOTA_WATCH: X applies to a callable object, or to an "
                        "ordinary method of one object as BLOCK(obj, 'X', "
                        "member=ATTR(name)); otherwise watch the callable itself: "
                        "BLOCK(callable, 'X')");
        return -1;
    }
    return 0;
}

static int
w_token_matches(PyObject *r, const WSel *w)
{
    PyObject *key = PyList_GET_ITEM(r, TOK_KEY);
    int mkind = (int)PyLong_AsLong(PyList_GET_ITEM(r, TOK_MKIND));
    WMember mb = {.kind = (unsigned char)mkind, .key = key,
                  .pos = PyLong_AsSsize_t(PyList_GET_ITEM(r, TOK_POS))};
    if (PyLong_AsLong(PyList_GET_ITEM(r, TOK_TKIND)) != w->tkind ||
        PyList_GET_ITEM(r, TOK_TARGET) != w->target) {
        return 0;
    }
    if (mkind == WK_OBJECT || w->mkind == WK_OBJECT) {
        return mkind == w->mkind;
    }
    return w_member_same(&mb, w->mkind, w->key, w->pos);
}

static int
w_code_same(PyCodeObject *a, PyCodeObject *b, int depth)
{
    PyObject *pairs[6][2] = {
        {a->co_code, b->co_code}, {a->co_name, b->co_name},
        {a->co_names, b->co_names}, {a->co_varnames, b->co_varnames},
        {a->co_freevars, b->co_freevars}, {a->co_cellvars, b->co_cellvars},
    };
    if (a == b) {
        return 1;
    }
    if (depth > 8 || a->co_argcount != b->co_argcount ||
        a->co_posonlyargcount != b->co_posonlyargcount ||
        a->co_kwonlyargcount != b->co_kwonlyargcount ||
        a->co_nlocals != b->co_nlocals || a->co_flags != b->co_flags ||
        !PyTuple_Check(a->co_consts) || !PyTuple_Check(b->co_consts) ||
        PyTuple_GET_SIZE(a->co_consts) != PyTuple_GET_SIZE(b->co_consts)) {
        return 0;
    }
    for (int i = 0; i < 6; i++) {
        int eq = PyObject_RichCompareBool(pairs[i][0], pairs[i][1], Py_EQ);
        if (eq <= 0) {
            PyErr_Clear();
            return 0;
        }
    }
    for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(a->co_consts); i++) {
        PyObject *x = PyTuple_GET_ITEM(a->co_consts, i);
        PyObject *y = PyTuple_GET_ITEM(b->co_consts, i);
        int eq;
        if (PyCode_Check(x) && PyCode_Check(y)) {
            eq = w_code_same((PyCodeObject *)x, (PyCodeObject *)y, depth + 1);
        }
        else if (Py_TYPE(x) != Py_TYPE(y)) {
            eq = 0;
        }
        else {
            eq = PyObject_RichCompareBool(x, y, Py_EQ);
            if (eq < 0) {
                PyErr_Clear();
                eq = 0;
            }
        }
        if (!eq) {
            return 0;
        }
    }
    return 1;
}

static int
w_same_value(PyObject *x, PyObject *y)
{
    return x == y || (x != NULL && y != NULL && w_plain_key(x, 0) &&
                      w_plain_key(y, 0) && Py_TYPE(x) == Py_TYPE(y) &&
                      w_plain_equal(x, y, 0));
}

static int
w_when_same(PyObject *a, PyObject *b)
{
    PyFunctionObject *fa, *fb;
    if (a == b) {
        return 1;
    }
    if (a == Py_None || b == Py_None || !PyFunction_Check(a) || !PyFunction_Check(b)) {
        return 0;
    }
    fa = (PyFunctionObject *)a;
    fb = (PyFunctionObject *)b;
    if (fa->func_globals != fb->func_globals ||
        fa->func_kwdefaults != NULL || fb->func_kwdefaults != NULL ||
        (fa->func_defaults == NULL) != (fb->func_defaults == NULL) ||
        (fa->func_closure == NULL) != (fb->func_closure == NULL) ||
        !PyCode_Check(fa->func_code) || !PyCode_Check(fb->func_code) ||
        !w_code_same((PyCodeObject *)fa->func_code, (PyCodeObject *)fb->func_code, 0)) {
        return 0;
    }
    if (fa->func_defaults != NULL) {
        Py_ssize_t n = PyTuple_GET_SIZE(fa->func_defaults);
        if (n != PyTuple_GET_SIZE(fb->func_defaults)) {
            return 0;
        }
        for (Py_ssize_t i = 0; i < n; i++) {
            if (!w_same_value(PyTuple_GET_ITEM(fa->func_defaults, i),
                              PyTuple_GET_ITEM(fb->func_defaults, i))) {
                return 0;
            }
        }
    }
    if (fa->func_closure != NULL) {
        Py_ssize_t n = PyTuple_GET_SIZE(fa->func_closure);
        if (n != PyTuple_GET_SIZE(fb->func_closure)) {
            return 0;
        }
        for (Py_ssize_t i = 0; i < n; i++) {
            PyObject *ca = PyTuple_GET_ITEM(fa->func_closure, i);
            PyObject *cb = PyTuple_GET_ITEM(fb->func_closure, i);
            if (ca != cb && (!PyCell_Check(ca) || !PyCell_Check(cb) ||
                             !w_same_value(PyCell_GET(ca), PyCell_GET(cb)))) {
                return 0;
            }
        }
    }
    return 1;
}

static int
watch_twin(PyObject *token, PyObject **twin)
{
    AnotaWatchObject *self = get_singleton_struct();
    PyObject *key = PyList_GET_ITEM(token, TOK_KEY);
    WSel w;
    w.tkind = (int)PyLong_AsLong(PyList_GET_ITEM(token, TOK_TKIND));
    w.target = PyList_GET_ITEM(token, TOK_TARGET);
    w.mkind = (int)PyLong_AsLong(PyList_GET_ITEM(token, TOK_MKIND));
    w.key = key;
    w.pos = PyLong_AsSsize_t(PyList_GET_ITEM(token, TOK_POS));
    for (Py_ssize_t i = PyList_GET_SIZE(self->records); i-- > 0;) {
        PyObject *r = PyList_GET_ITEM(self->records, i);
        if (r == token || PyList_GET_ITEM(r, TOK_ACTIVE) != Py_True ||
            PyList_GET_ITEM(r, TOK_ALLOW) != PyList_GET_ITEM(token, TOK_ALLOW) ||
            PyLong_AsLong(PyList_GET_ITEM(r, TOK_BITS)) !=
                PyLong_AsLong(PyList_GET_ITEM(token, TOK_BITS)) ||
            !w_token_matches(r, &w) ||
            !w_when_same(PyList_GET_ITEM(r, TOK_WHEN),
                         PyList_GET_ITEM(token, TOK_WHEN))) continue;
        Py_INCREF(r);
        *twin = r;
        return 0;
    }
    return 0;
}

/* --- ANOTA_WATCH Python object ---------------------------------------- */

static int
watch_remove(PyObject *token)
{
    AnotaWatchObject *self = get_singleton_struct();
    int rc = 0;
    if (w_rebuild(self->records, token) < 0) return -1;
    _PyAnotaPolicy_Invalidate(token);
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(self->records); i++) {
        if (PyList_GET_ITEM(self->records, i) == token) {
            Py_INCREF(token);
            rc = PyList_SetSlice(self->records, i, i + 1, NULL);
            w_bury(token);
            break;
        }
    }
    w_finish();
    return rc;
}

static int
w_enroll_existing_frames(PyObject *code)
{
    int rc = 0;
    Py_INCREF(code);
    {
        struct _gc_runtime_state *gcstate = &PyInterpreterState_Get()->gc;
        PyGC_Head *heads[NUM_GENERATIONS + 1];
        for (int g = 0; g < NUM_GENERATIONS; g++) {
            heads[g] = &gcstate->generations[g].head;
        }
        heads[NUM_GENERATIONS] = &gcstate->permanent_generation.head;
        Py_ssize_t count = 0, n = 0;
        for (int h = 0; h <= NUM_GENERATIONS; h++) {
            for (PyGC_Head *g = _PyGCHead_NEXT(heads[h]); g != heads[h];
                 g = _PyGCHead_NEXT(g)) {
                count++;
            }
        }
        PyObject **items = PyMem_Calloc((size_t)(count ? count : 1), sizeof(PyObject *));
        if (items == NULL) {
            Py_DECREF(code);
            PyErr_NoMemory();
            return -1;
        }
        for (int h = 0; h <= NUM_GENERATIONS; h++) {
            for (PyGC_Head *g = _PyGCHead_NEXT(heads[h]); g != heads[h] && n < count;
                 g = _PyGCHead_NEXT(g)) {
                PyObject *o = (PyObject *)(g + 1);
                if (PyFrame_Check(o) || PyGen_Check(o) || PyCoro_CheckExact(o) ||
                    PyAsyncGen_CheckExact(o)) {
                    Py_INCREF(o);
                    items[n++] = o;
                }
            }
        }
        for (Py_ssize_t i = 0; i < n; i++) {
            PyObject *o = items[i];
            PyFrameObject *f = PyFrame_Check(o) ? (PyFrameObject *)o
                                                : ((PyGenObject *)o)->gi_frame;
            if (rc == 0 && f != NULL && (PyObject *)f->f_code == code) {
                Py_INCREF(f);
                rc = _PyAnota_WatchNoteFrameCells(f);
                Py_DECREF(f);
            }
            Py_DECREF(o);
        }
        PyMem_Free(items);
    }
    if (rc == 0) {
        Py_ssize_t count = 0, n = 0;
        PyFrameObject **frames;
        PyInterpreterState *interp = PyInterpreterState_Get();
        for (PyThreadState *ts = PyInterpreterState_ThreadHead(interp); ts != NULL;
             ts = PyThreadState_Next(ts)) {
            for (PyFrameObject *f = ts->frame; f != NULL; f = f->f_back) {
                count += (PyObject *)f->f_code == code;
            }
        }
        frames = PyMem_Calloc((size_t)(count ? count : 1), sizeof(PyFrameObject *));
        if (frames == NULL) {
            Py_DECREF(code);
            PyErr_NoMemory();
            return -1;
        }
        for (PyThreadState *ts = PyInterpreterState_ThreadHead(interp); ts != NULL;
             ts = PyThreadState_Next(ts)) {
            for (PyFrameObject *f = ts->frame; f != NULL && n < count; f = f->f_back) {
                if ((PyObject *)f->f_code == code) {
                    Py_INCREF(f);
                    frames[n++] = f;
                }
            }
        }
        for (Py_ssize_t i = 0; i < n; i++) {
            if (rc == 0) {
                rc = _PyAnota_WatchNoteFrameCells(frames[i]);
            }
            Py_DECREF(frames[i]);
        }
        PyMem_Free(frames);
    }
    Py_DECREF(code);
    return rc;
}

static int w_member_validate(PyObject *owner, PyObject *name, PyObject *impls);

static PyObject *
w_member_impls(PyObject *owner, PyObject *name)
{
    PyObject *impls;
    if (PyType_Check(owner) || w_is_shared_value(owner)) {
        PyErr_SetString(PyExc_ValueError,
                        "ANOTA_WATCH: member X needs a receiver object that is not a "
                        "class or a shared value; watch the callable itself: "
                        "BLOCK(callable, 'X')");
        return NULL;
    }
    impls = PyList_New(0);
    if (impls == NULL) {
        return NULL;
    }
    if (w_member_validate(owner, name, impls) < 0) {
        Py_DECREF(impls);
        return NULL;
    }
    return impls;
}

static int
w_member_validate(PyObject *owner, PyObject *name, PyObject *impls)
{
    PyObject *mro, **dictptr;
    if (Py_TYPE(owner)->tp_getattro != PyObject_GenericGetAttr) {
        PyErr_Format(PyExc_ValueError,
                     "ANOTA_WATCH: member X needs generic attribute lookup: '%.100s' "
                     "defines __getattr__/__getattribute__ (o.%U may resolve to any "
                     "callable); watch the callable itself: BLOCK(callable, 'X')",
                     Py_TYPE(owner)->tp_name, name);
        return -1;
    }
    mro = Py_TYPE(owner)->tp_mro;
    for (Py_ssize_t i = 0; mro != NULL && i < PyTuple_GET_SIZE(mro); i++) {
        PyTypeObject *b = (PyTypeObject *)PyTuple_GET_ITEM(mro, i);
        PyObject *v, *d = b->tp_dict;
        if (d == NULL) {
            continue;
        }
        int unknown;
        v = w_raw_get(d, name, &unknown);
        if (unknown) {
            PyErr_Format(PyExc_ValueError,
                         "ANOTA_WATCH: member X: the namespace of '%.100s' has keys "
                         "that may equal the name under their own __eq__", b->tp_name);
            goto fail;
        }
        if (v == NULL) {
            continue;
        }
        if (PyFunction_Check(v)) {
            int have = 0;
            for (Py_ssize_t k = 0; k < PyList_GET_SIZE(impls) && !have; k++) {
                have = PyList_GET_ITEM(impls, k) == v;
            }
            if (!have && (PyList_Append(impls, v) < 0 ||
                          PyList_Append(impls, PyFunction_GET_CODE(v)) < 0)) {
                goto fail;
            }
        }
        else if (Py_IS_TYPE(v, &PyMethodDescr_Type)) {
            PyErr_Format(PyExc_ValueError,
                         "ANOTA_WATCH: member X needs a method implemented in Python: "
                         "'%.100s.%U' is builtin (its C function is also reached by "
                         "operators, slots and other C code, e.g. 'xs += y' runs "
                         "list.extend); restrict the effect instead, e.g. "
                         "BLOCK(obj, 'W')", b->tp_name, name);
            goto fail;
        }
        else {
            PyErr_Format(PyExc_ValueError,
                         "ANOTA_WATCH: member X needs an ordinary method: '%.100s.%U' "
                         "is a '%.100s' (its calls do not carry the receiver, or are "
                         "not mediated); watch the callable itself: BLOCK(callable, 'X')",
                         b->tp_name, name, Py_TYPE(v)->tp_name);
            goto fail;
        }
    }
    if (PyList_GET_SIZE(impls) == 0) {
        PyErr_Format(PyExc_ValueError,
                     "ANOTA_WATCH: member X: '%U' is not a method of '%.100s'; watch "
                     "the callable itself: BLOCK(callable, 'X')",
                     name, Py_TYPE(owner)->tp_name);
        goto fail;
    }
    dictptr = _PyObject_GetDictPtr(owner);
    if (dictptr != NULL && *dictptr != NULL) {
        int unknown;
        PyObject *shadow = w_raw_get(*dictptr, name, &unknown);
        if (unknown) {
            PyErr_SetString(PyExc_ValueError,
                            "ANOTA_WATCH: member X: the object's __dict__ has keys that "
                            "may equal the name under their own __eq__");
            goto fail;
        }
        if (shadow != NULL) {
            PyErr_SetString(PyExc_ValueError,
                            "ANOTA_WATCH: member X: the method is shadowed in the "
                            "object's __dict__; watch that callable: "
                            "BLOCK(callable, 'X')");
            goto fail;
        }
    }
    return 0;

fail:
    return -1;
}

static PyObject *
w_annotation_where(void)
{
    PyFrameObject *frame = PyEval_GetFrame();           /* borrowed */
    if (frame != NULL) {
        PyObject *r = PyUnicode_FromFormat("%U:%d", frame->f_code->co_filename,
                                           PyFrame_GetLineNumber(frame));
        if (r != NULL) {
            return r;
        }
        PyErr_Clear();
    }
    return PyUnicode_FromString("?");
}

static int
ignored_watch_remove(PyObject *token)
{
    (void)token;
    return 0;
}

static PyObject *
w_when_ignored(int allow, PyObject *exc_type, const char *reason)
{
    PyObject *where, *token, *handle;
    const char *w;
    char message[700];
    if (w_annotation_errors_raise()) {
        PyErr_Format(exc_type, "ANOTA_WATCH: %s", reason);
        return NULL;
    }
    where = w_annotation_where();
    if (where == NULL) {
        return NULL;
    }
    w = PyUnicode_AsUTF8(where);
    if (w == NULL) {
        PyErr_Clear();
        w = "?";
    }
    PyOS_snprintf(message, sizeof(message), "ANOTA_WATCH.%s ignored: %.400s (annotation at %.200s)",
                  allow ? "ALLOW" : "BLOCK", reason, w);
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_WATCH,
        .op = "ANOTA_WATCH",
        .target = w,
        .detail = "annotation ignored",
        .message = message,
    };
    _PyAnotaReport_Incomplete(&report);
    Py_DECREF(where);
    token = Py_BuildValue("[O]", Py_False);
    if (token == NULL) {
        return NULL;
    }
    handle = _PyAnotaPolicy_New(token, ignored_watch_remove, NULL);
    Py_DECREF(token);
    return handle;
}

static PyObject *
watch_add(AnotaWatchObject *self, PyObject *args, PyObject *kwargs, int allow)
{
    static char *kwlist[] = {"obj", "modes", "key", "member", "when", NULL};
    PyObject *obj, *modes, *key = Py_None, *member = Py_None, *when = Py_None;
    PyObject *where = Py_None;
    unsigned char bits;
    WSel w;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "OO|O$OO", kwlist,
                                     &obj, &modes, &key, &member, &when) ||
        parse_modes(modes, &bits) < 0 ||
        w_resolve(obj, key, member, &w) < 0 ||
        w_validate(&w, bits, allow) < 0) {
        return NULL;
    }
    if (when != Py_None) {
        if (allow) {
            return w_when_ignored(allow, PyExc_ValueError,
                                  "when= is supported on BLOCK only (the ALLOW masks of a "
                                  "selector are united, a condition would make that ambiguous)");
        }
        if (!PyCallable_Check(when)) {
            return w_when_ignored(allow, PyExc_TypeError,
                                  "when= must be a callable taking the object accessed");
        }
        if (w.tkind == WT_SLOT) {
            return w_when_ignored(allow, PyExc_ValueError,
                                  "when= is not supported for CODE_SLOT/FRAME_SLOT rules "
                                  "(a variable slot has no object to pass)");
        }
        if ((bits & ANOTA_MODE_X) && w.tkind == WT_OWNER && w.mkind == WK_ATTR) {
            return w_when_ignored(allow, PyExc_ValueError,
                                  "when= is not supported for member X "
                                  "(BLOCK(o, 'X', member=ATTR(name)))");
        }
    }
    if (PyInterpreterState_Get()->gc.collecting &&
        ((w.tkind == WT_SLOT && w.mkind == WK_DEREF && PyCode_Check(w.target)) ||
         w.tkind == WT_TYPE || w.tkind == WT_TYPE_SUB)) {
        PyErr_SetString(PyExc_RuntimeError,
                        "ANOTA_WATCH: this rule cannot be installed during a garbage "
                        "collection (e.g. from a finalizer); install it outside");
        return NULL;
    }
    PyObject *impls = Py_None;
    if (!allow && (bits & ANOTA_MODE_X) && w.tkind == WT_OWNER && w.mkind == WK_ATTR) {
        if (_PyAnota_TypeHierarchyChanging > 0) {
            PyErr_SetString(PyExc_RuntimeError,
                            "ANOTA_WATCH: member X cannot be installed while a "
                            "__bases__ assignment recomputes MROs; install it outside");
            return NULL;
        }
        impls = w_member_impls(w.target, w.key);
        if (impls == NULL) {
            return NULL;
        }
    }
    else {
        Py_INCREF(impls);
    }
    if (when != Py_None) {
        where = w_annotation_where();
        if (where == NULL) {
            Py_DECREF(impls);
            return NULL;
        }
    }
    else {
        Py_INCREF(where);
    }
    PyObject *token = Py_BuildValue("[OiOiOniOOOOO]", Py_True, w.tkind, w.target,
                                    w.mkind, w.key ? w.key : Py_None, w.pos,
                                    (int)bits, allow ? Py_True : Py_False, impls,
                                    when, where, Py_False);
    Py_DECREF(impls);
    Py_DECREF(where);
    if (!token) return NULL;
    PyObject *handle = _PyAnotaPolicy_New(token, watch_remove, watch_twin);
    if (!handle || PyList_Append(self->records, token) < 0) {
        Py_XDECREF(handle); Py_DECREF(token); return NULL;
    }
    if (w_rebuild(self->records, NULL) < 0) {
        _PyAnotaPolicy_Invalidate(token);
        PySequence_DelItem(self->records, PyList_GET_SIZE(self->records) - 1);
        Py_DECREF(handle); handle = NULL;
    }
    else if (impls != Py_None &&
             w_member_validate(w.target, w.key, PyList_GET_ITEM(token, TOK_IMPLS)) < 0) {
        PyObject *et, *ev, *etb;
        PyErr_Fetch(&et, &ev, &etb);
        if (watch_remove(token) < 0) {
            PyErr_Clear();
        }
        PyErr_Restore(et, ev, etb);
        Py_CLEAR(handle);
    }
    else if (w.tkind == WT_SLOT && w.mkind == WK_DEREF && PyCode_Check(w.target) &&
             w_enroll_existing_frames(w.target) < 0) {
        Py_CLEAR(handle);
    }
    else if ((w.tkind == WT_TYPE || w.tkind == WT_TYPE_SUB) && w_tmpl_members &&
             w_enroll_existing_dicts(w.target, w.tkind == WT_TYPE_SUB) < 0) {
        Py_CLEAR(handle);
    }
    Py_DECREF(token);
    w_finish();
    return handle;
}

static PyObject *anota_allow(AnotaWatchObject *self, PyObject *args, PyObject *kwargs)
{ return watch_add(self, args, kwargs, 1); }
static PyObject *anota_block(AnotaWatchObject *self, PyObject *args, PyObject *kwargs)
{ return watch_add(self, args, kwargs, 0); }

static PyObject *
anota_clear(AnotaWatchObject *self, PyObject *args, PyObject *kwargs)
{
    static char *kwlist[] = {"obj", "key", "member", NULL};
    PyObject *obj, *key = Py_None, *member = Py_None, *removed;
    WSel w;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O|O$O:CLEAR", kwlist,
                                     &obj, &key, &member) ||
        w_resolve(obj, key, member, &w) < 0) {
        return NULL;
    }
    removed = PyList_New(0);
    if (removed == NULL) return NULL;
    for (Py_ssize_t i = PyList_GET_SIZE(self->records); i-- > 0;) {
        PyObject *r = PyList_GET_ITEM(self->records, i);
        if (w_token_matches(r, &w) && PyList_Append(removed, r) < 0) goto fail;
    }
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(removed); i++) {
        _PyAnotaPolicy_Invalidate(PyList_GET_ITEM(removed, i));
    }
    if (w_rebuild(self->records, NULL) < 0) {
        for (Py_ssize_t i = 0; i < PyList_GET_SIZE(removed); i++) {
            Py_INCREF(Py_True);
            PyList_SetItem(PyList_GET_ITEM(removed, i), TOK_ACTIVE, Py_True);
        }
        goto fail;
    }
    for (Py_ssize_t i = PyList_GET_SIZE(self->records); i-- > 0;) {
        if (PyList_GET_ITEM(PyList_GET_ITEM(self->records, i), TOK_ACTIVE) != Py_True &&
            PySequence_DelItem(self->records, i) < 0) {
            goto fail;
        }
    }
    w_bury(removed);
    w_finish();
    Py_RETURN_NONE;
fail:
    w_bury(removed);
    w_finish();
    return NULL;
}

void
_PyAnotaWatch_ClearAll(void)
{
    if (!anota_singleton) return;
    AnotaWatchObject *self = get_singleton_struct();
    PyObject *fresh = PyList_New(0);
    PyObject *records = self->records;
    w_clear_index();
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(records); i++)
        _PyAnotaPolicy_Invalidate(PyList_GET_ITEM(records, i));
    if (fresh != NULL) {
        self->records = fresh;
        w_bury(records);
    }
    else {
        PyErr_Clear();
        PyList_SetSlice(records, 0, PyList_GET_SIZE(records), NULL);
    }
    w_finish();
}
static PyObject *anota_clear_all(AnotaWatchObject *self, PyObject *unused)
{
    _PyAnotaWatch_ClearAll();
    Py_RETURN_NONE;
}

static PyObject *
anota_sel_object(AnotaWatchObject *self, PyObject *obj)
{
    return selector_new(SEL_OBJECT, WK_OBJECT, obj, NULL, 0);
}

static PyObject *
sel_member(PyObject *args, int kind, const char *fname)
{
    Py_ssize_t n = PyTuple_GET_SIZE(args);
    PyObject *owner, *key;
    if (n == 1) {
        key = PyTuple_GET_ITEM(args, 0);
        if (kind == WK_ATTR && !PyUnicode_CheckExact(key)) {
            PyErr_SetString(PyExc_TypeError,
                            "ANOTA_WATCH.ATTR: name must be an exact str");
            return NULL;
        }
        if (kind == WK_ITEM && !w_plain_key(key, 0)) {
            PyErr_Format(PyExc_TypeError,
                         "ANOTA_WATCH.ITEM: unsupported key type '%.100s'",
                         Py_TYPE(key)->tp_name);
            return NULL;
        }
        return selector_new(SEL_MEMBER, kind, NULL, key, 0);
    }
    if (n == 2) {
        WSel w;
        owner = PyTuple_GET_ITEM(args, 0);
        key = PyTuple_GET_ITEM(args, 1);
        if (w_resolve_member(owner, kind, key, &w) < 0) {
            return NULL;
        }
        if (w.mkind == WK_POS) {
            PyObject *pos = PyLong_FromSsize_t(w.pos), *sel;
            if (pos == NULL) {
                return NULL;
            }
            sel = selector_new(SEL_ITEM, kind, owner, pos, 0);
            Py_DECREF(pos);
            return sel;
        }
        return selector_new(kind == WK_ATTR ? SEL_ATTR : SEL_ITEM, kind, owner, key, 0);
    }
    PyErr_Format(PyExc_TypeError, "ANOTA_WATCH.%s() takes 1 or 2 arguments", fname);
    return NULL;
}

static PyObject *
anota_sel_attr(AnotaWatchObject *self, PyObject *args)
{ return sel_member(args, WK_ATTR, "ATTR"); }
static PyObject *
anota_sel_item(AnotaWatchObject *self, PyObject *args)
{ return sel_member(args, WK_ITEM, "ITEM"); }

static int
w_code_slot(PyCodeObject *co, PyObject *name, int *deref, Py_ssize_t *index)
{
    Py_ssize_t ncells = PyTuple_GET_SIZE(co->co_cellvars);
    if (!PyUnicode_Check(name)) {
        PyErr_SetString(PyExc_TypeError, "ANOTA_WATCH: a variable name must be a str");
        return -1;
    }
    for (Py_ssize_t i = 0; i < ncells; i++) {
        if (w_str_eq(PyTuple_GET_ITEM(co->co_cellvars, i), name, 0)) {
            *deref = 1; *index = i; return 0;
        }
    }
    for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(co->co_freevars); i++) {
        if (w_str_eq(PyTuple_GET_ITEM(co->co_freevars, i), name, 0)) {
            *deref = 1; *index = ncells + i; return 0;
        }
    }
    for (Py_ssize_t i = 0; i < PyTuple_GET_SIZE(co->co_varnames); i++) {
        if (w_str_eq(PyTuple_GET_ITEM(co->co_varnames, i), name, 0)) {
            *deref = 0; *index = i; return 0;
        }
    }
    PyErr_Format(PyExc_ValueError,
                 "ANOTA_WATCH: '%U' is not a local, cell or free variable of %U",
                 name, co->co_name);
    return -1;
}

static PyObject *
anota_sel_cell(AnotaWatchObject *self, PyObject *args)
{
    PyObject *fn, *name = NULL;
    if (!PyArg_ParseTuple(args, "O|O:CELL", &fn, &name)) return NULL;
    if (name == NULL) {
        if (!PyCell_Check(fn)) {
            PyErr_SetString(PyExc_TypeError,
                            "ANOTA_WATCH.CELL(cell) or CELL(function, name)");
            return NULL;
        }
        return selector_new(SEL_CELL, WK_OBJECT, fn, NULL, 0);
    }
    if (!PyFunction_Check(fn)) {
        PyErr_SetString(PyExc_TypeError, "ANOTA_WATCH.CELL(function, name): not a function");
        return NULL;
    }
    PyCodeObject *co = (PyCodeObject *)PyFunction_GET_CODE(fn);
    PyObject *closure = PyFunction_GET_CLOSURE(fn);
    for (Py_ssize_t i = 0; PyUnicode_Check(name) && i < PyTuple_GET_SIZE(co->co_freevars); i++) {
        if (w_str_eq(PyTuple_GET_ITEM(co->co_freevars, i), name, 0) &&
            closure != NULL && i < PyTuple_GET_SIZE(closure)) {
            return selector_new(SEL_CELL, WK_OBJECT, PyTuple_GET_ITEM(closure, i), name, 0);
        }
    }
    PyErr_SetString(PyExc_ValueError,
                    "ANOTA_WATCH.CELL(function, name): name is not a free variable "
                    "of the function");
    return NULL;
}

static PyObject *
anota_sel_code_slot(AnotaWatchObject *self, PyObject *args)
{
    PyObject *fn, *name;
    PyCodeObject *co;
    int deref;
    Py_ssize_t index;
    if (!PyArg_ParseTuple(args, "OO:CODE_SLOT", &fn, &name)) return NULL;
    PyObject *sel;
    if (PyFunction_Check(fn)) {
        co = (PyCodeObject *)PyFunction_GET_CODE(fn);
    }
    else if (PyCode_Check(fn)) {
        co = (PyCodeObject *)fn;
    }
    else {
        PyErr_SetString(PyExc_TypeError, "ANOTA_WATCH.CODE_SLOT: expected a function or code");
        return NULL;
    }
    Py_INCREF(co);
    if (w_code_slot(co, name, &deref, &index) < 0) {
        Py_DECREF(co);
        return NULL;
    }
    sel = selector_new(SEL_CODE_SLOT, deref ? WK_DEREF : WK_FAST,
                       (PyObject *)co, name, index);
    Py_DECREF(co);
    return sel;
}

static PyObject *
anota_sel_frame_slot(AnotaWatchObject *self, PyObject *args)
{
    PyObject *frame, *name;
    int deref;
    Py_ssize_t index;
    if (!PyArg_ParseTuple(args, "O!O:FRAME_SLOT", &PyFrame_Type, &frame, &name)) return NULL;
    PyCodeObject *co = ((PyFrameObject *)frame)->f_code;
    if (w_code_slot(co, name, &deref, &index) < 0) return NULL;
    if (deref) {
        PyObject *cell = ((PyFrameObject *)frame)->f_localsplus[co->co_nlocals + index];
        if (cell == NULL || !PyCell_Check(cell)) {
            PyErr_SetString(PyExc_ValueError,
                            "ANOTA_WATCH.FRAME_SLOT: the frame has no cell for this variable");
            return NULL;
        }
        return selector_new(SEL_CELL, WK_CELL, cell, name, 0);
    }
    return selector_new(SEL_FRAME_SLOT, WK_FAST, frame, name, index);
}


static PyObject *
anota_sel_instances(AnotaWatchObject *self, PyObject *args, PyObject *kwargs)
{
    static char *kwlist[] = {"type", "member", "subclasses", NULL};
    PyObject *type, *member = Py_None;
    int subclasses = 0, mkind = WK_OBJECT;
    PyObject *key = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O|O$p:INSTANCES", kwlist,
                                     &type, &member, &subclasses)) {
        return NULL;
    }
    if (!PyType_Check(type)) {
        PyErr_SetString(PyExc_TypeError, "ANOTA_WATCH.INSTANCES: T must be a class");
        return NULL;
    }
    if (subclasses) {
        PyErr_SetString(PyExc_ValueError,
                        "ANOTA_WATCH.INSTANCES: subclasses=True is not supported: the "
                        "covered classes are those whose MRO contains T, which a "
                        "metaclass mro() can arrange for classes absent from T's "
                        "subclass registry, and __bases__ assignments (of the class or an ancestor) "
                        "publish new MROs to mro() callbacks before existing __dict__ "
                        "aliases could be registered; subclasses mixing in a builtin "
                        "base with its own instance state stay reachable even when "
                        "their creation is refused. Install one INSTANCES(C) template "
                        "per class");
        return NULL;
    }
    if (!_PyAnota_TypeIsPythonClass((PyTypeObject *)type)) {
        PyErr_Format(PyExc_ValueError,
                     "ANOTA_WATCH.INSTANCES: '%.100s' instances keep state in a builtin "
                     "or extension type; templates apply to classes defined in Python "
                     "on object", ((PyTypeObject *)type)->tp_name);
        return NULL;
    }
    if (PyType_IsSubtype((PyTypeObject *)type, &PyType_Type)) {
        PyErr_SetString(PyExc_ValueError,
                        "ANOTA_WATCH.INSTANCES: metaclasses are not supported; watch "
                        "the classes themselves");
        return NULL;
    }
    for (PyTypeObject *b = ((PyTypeObject *)type)->tp_base; b != NULL; b = b->tp_base) {
        if (!_PyAnota_TypeIsPythonClass(b) && b->tp_dictoffset != 0) {
            PyErr_Format(PyExc_ValueError,
                         "ANOTA_WATCH.INSTANCES: instances of '%.100s' keep their "
                         "__dict__ in builtin base '%.100s', which is not mediated "
                         "for templates; watch the instances (OBJECT/ATTR)",
                         ((PyTypeObject *)type)->tp_name, b->tp_name);
            return NULL;
        }
    }
    if (member != Py_None) {
        AnotaWatchSelector *ms = as_selector(member);
        if (ms == NULL || ms->sel != SEL_MEMBER) {
            PyErr_SetString(PyExc_TypeError,
                            "ANOTA_WATCH.INSTANCES: member= must be ANOTA_WATCH.ATTR(name) "
                            "or ANOTA_WATCH.ITEM(key)");
            return NULL;
        }
        if (ms->mkind == WK_ITEM &&
            (PyType_IsSubtype((PyTypeObject *)type, &PyList_Type) ||
             PyType_IsSubtype((PyTypeObject *)type, &PyTuple_Type))) {
            PyErr_SetString(PyExc_TypeError,
                            "ANOTA_WATCH.INSTANCES: positions of list/tuple instances "
                            "are not supported; watch the instance (OBJECT) or ITEM(seq, i)");
            return NULL;
        }
        mkind = ms->mkind;
        key = ms->key;
    }
    return selector_new(SEL_INSTANCES, mkind, type, key, subclasses);
}

static PyObject *
anota_con(AnotaWatchObject *self, PyObject *args, PyObject *kwargs)
{
    static char *kwlist[] = {
        "callable", "fixed_args", "random_args",
        "number_measurements", "threshold", "kwargs", NULL
    };
    PyObject *callable;
    PyObject *fixed_args_obj;
    PyObject *random_args_obj;
    PyObject *call_kwargs = Py_None;
    PyObject *fixed_args = NULL;
    PyObject *random_args = NULL;
    PyObject *result = NULL;
    PyObject *summary = NULL;
    PyObject *t_value_obj = NULL;
    PyObject *threshold_obj = NULL;
    PyObject *measurements_obj = NULL;
    PyObject *leakage_obj = NULL;
    Py_ssize_t number_measurements = 5000;
    double threshold = 4.5;
    AnotaConTTest tctx;
    PyThreadState *tstate = _PyThreadState_GET();

    (void)self;

    if (!PyArg_ParseTupleAndKeywords(
            args, kwargs, "OOO|ndO:CON", kwlist,
            &callable, &fixed_args_obj, &random_args_obj,
            &number_measurements, &threshold, &call_kwargs)) {
        return NULL;
    }

    if (!PyCallable_Check(callable)) {
        PyErr_SetString(PyExc_TypeError, "ANOTA_WATCH.CON expects a callable");
        return NULL;
    }
    if (number_measurements < 20) {
        PyErr_SetString(PyExc_ValueError,
                        "ANOTA_WATCH.CON requires at least 20 measurements");
        return NULL;
    }
    if (call_kwargs != Py_None && !PyDict_Check(call_kwargs)) {
        PyErr_SetString(PyExc_TypeError, "kwargs must be a dict or None");
        return NULL;
    }
    if (_PyAnota_CheckExecObject(tstate, callable) < 0) {
        return NULL;
    }

    fixed_args = normalize_call_args(fixed_args_obj);
    if (fixed_args == NULL) {
        return NULL;
    }
    random_args = normalize_call_args(random_args_obj);
    if (random_args == NULL) {
        Py_DECREF(fixed_args);
        return NULL;
    }

    Py_ssize_t warmup = number_measurements / 10;
    if (warmup < 16) {
        warmup = 16;
    }
    else if (warmup > 256) {
        warmup = 256;
    }
    warmup += warmup & 1;
    for (Py_ssize_t i = 0; i < warmup; i++) {
        PyObject *call_args = con_call_args((i & 1) ? random_args : fixed_args);
        if (call_args == NULL) {
            goto done;
        }
        result = PyObject_Call(callable, call_args,
                               call_kwargs == Py_None ? NULL : call_kwargs);
        Py_DECREF(call_args);
        if (result == NULL) {
            goto done;
        }
        Py_CLEAR(result);
        if ((i & 63) == 63 && PyErr_CheckSignals() < 0) {
            goto done;
        }
    }

    anota_con_t_init(&tctx);
    for (Py_ssize_t i = 0; i < number_measurements; i++) {
        PyObject *call_args = con_call_args((i & 1) ? random_args : fixed_args);
        long long start_ns;
        long long end_ns;
        int clazz = (i & 1) ? 1 : 0;

        if (call_args == NULL) {
            goto done;
        }
        start_ns = anota_con_now_ns();
        if (start_ns < 0) {
            Py_DECREF(call_args);
            PyErr_SetFromErrno(PyExc_OSError);
            goto done;
        }
        result = PyObject_Call(callable, call_args,
                               call_kwargs == Py_None ? NULL : call_kwargs);
        end_ns = anota_con_now_ns();
        Py_DECREF(call_args);
        if (end_ns < 0) {
            Py_XDECREF(result);
            PyErr_SetFromErrno(PyExc_OSError);
            goto done;
        }
        if (result == NULL) {
            goto done;
        }
        Py_DECREF(result);
        result = NULL;

        anota_con_t_push(&tctx, (double)(end_ns - start_ns), clazz);

        if ((i & 63) == 63 && PyErr_CheckSignals() < 0) {
            goto done;
        }
    }

    {
        double t_value = fabs(anota_con_t_compute(&tctx));
        int leakage_found = t_value >= threshold;

        summary = PyDict_New();
        if (summary == NULL) {
            goto done;
        }
        t_value_obj = PyFloat_FromDouble(t_value);
        threshold_obj = PyFloat_FromDouble(threshold);
        measurements_obj = PyLong_FromSsize_t(number_measurements);
        leakage_obj = PyBool_FromLong(leakage_found);
        if (t_value_obj == NULL || threshold_obj == NULL ||
            measurements_obj == NULL || leakage_obj == NULL) {
            goto done;
        }
        if (PyDict_SetItemString(summary, "t_stat", t_value_obj) < 0 ||
            PyDict_SetItemString(summary, "threshold", threshold_obj) < 0 ||
            PyDict_SetItemString(summary, "measurements", measurements_obj) < 0 ||
            PyDict_SetItemString(summary, "leakage_found", leakage_obj) < 0) {
            goto done;
        }

        if (leakage_found) {
            char func_text[512], detail[160], human[1024];
            _PyAnotaReport_DescribeCallable(callable, func_text, sizeof(func_text));
            PyOS_snprintf(detail, sizeof(detail),
                          "timing leakage (|t|=%.3f, threshold=%.3f, measurements=%zd)",
                          t_value, threshold, number_measurements);
            PyOS_snprintf(human, sizeof(human), "CON detected %s for %s",
                          detail, func_text);
            _PyAnotaReport report = {
                .kind = ANOTA_KIND_WATCH,
                .op = "CON",
                .target = func_text,
                .detail = detail,
                .policy = "ANOTA_WATCH.CON",
                .message = human,
                .exc_message = "ANOTA_WATCH.CON detected timing side-channel leakage",
            };
            if (_PyAnotaReport_Violation(&report) < 0) {
                goto done;
            }
        }
    }

done:
    Py_XDECREF(result);
    Py_XDECREF(t_value_obj);
    Py_XDECREF(threshold_obj);
    Py_XDECREF(measurements_obj);
    Py_XDECREF(leakage_obj);
    Py_DECREF(fixed_args);
    Py_DECREF(random_args);
    if (summary != NULL && PyErr_Occurred()) {
        Py_DECREF(summary);
        summary = NULL;
    }
    return summary;
}

static void
anota_dealloc(AnotaWatchObject *self)
{
    Py_XDECREF(self->records);
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static PyMethodDef anota_methods[] = {
    {"ALLOW", (PyCFunction)(void(*)(void))anota_allow, METH_VARARGS | METH_KEYWORDS,
     PyDoc_STR("ALLOW(target, modes, key=None, *, member=None)\n"
               "Restrict a selector to the given modes ('R', 'W', 'X').\n"
               "target: an object (OBJECT), or ATTR(o, name), ITEM(o, key),\n"
               "CELL(...), CODE_SLOT(...), FRAME_SLOT(...); member=ATTR(name)\n"
               "or ITEM(key) selects a member of the target object. Legacy\n"
               "key=k: an item of a dict/list/tuple, else an attribute.")},
    {"BLOCK", (PyCFunction)(void(*)(void))anota_block, METH_VARARGS | METH_KEYWORDS,
     PyDoc_STR("BLOCK(target, modes, key=None, *, member=None, when=None)\n"
               "Block the given modes of a selector (see ALLOW). when: a callable\n"
               "taking the object an access is on (the owner of an ATTR/ITEM member,\n"
               "the instance of an INSTANCES template, the object of an OBJECT rule);\n"
               "an access is reported only when when(obj) is true.")},
    {"CLEAR", (PyCFunction)(void(*)(void))anota_clear, METH_VARARGS | METH_KEYWORDS,
     PyDoc_STR("CLEAR(target, key=None, *, member=None)\n"
               "Remove every rule of exactly this selector.")},
    {"CLEAR_ALL", (PyCFunction)anota_clear_all, METH_NOARGS,
     PyDoc_STR("CLEAR_ALL()\n"
               "Remove all ANOTA_WATCH policies.")},
    {"OBJECT", (PyCFunction)anota_sel_object, METH_O,
     PyDoc_STR("OBJECT(o): the object itself (the default target).")},
    {"ATTR", (PyCFunction)anota_sel_attr, METH_VARARGS,
     PyDoc_STR("ATTR(name) / ATTR(o, name): the attribute location o.name\n"
               "(also reached through o.__dict__[name]).")},
    {"ITEM", (PyCFunction)anota_sel_item, METH_VARARGS,
     PyDoc_STR("ITEM(key) / ITEM(o, key): a mapping key, or a list/tuple\n"
               "position. ITEM(o, None) is the key None, not the object.")},
    {"CELL", (PyCFunction)anota_sel_cell, METH_VARARGS,
     PyDoc_STR("CELL(cell) / CELL(function, name): the content of a closure cell.")},
    {"CODE_SLOT", (PyCFunction)anota_sel_code_slot, METH_VARARGS,
     PyDoc_STR("CODE_SLOT(function_or_code, name): that local/cell variable in\n"
               "every activation of the code.")},
    {"INSTANCES", (PyCFunction)(void(*)(void))anota_sel_instances,
     METH_VARARGS | METH_KEYWORDS,
     PyDoc_STR("INSTANCES(T, member=None, subclasses=False): every instance of class T\n"
               "(existing and future), or that member (ATTR(name)/ITEM(key)) of every\n"
               "such instance. subclasses=True is not supported yet.")},
    {"FRAME_SLOT", (PyCFunction)anota_sel_frame_slot, METH_VARARGS,
     PyDoc_STR("FRAME_SLOT(frame, name): that local/cell variable of one frame.")},
    {"CON", (PyCFunction)(void(*)(void))anota_con, METH_VARARGS | METH_KEYWORDS,
     PyDoc_STR("CON(callable, fixed_args, random_args, number_measurements=5000,\n"
               "    threshold=4.5, kwargs=None)\n"
               "Run a Dudect-style timing test inside the interpreter.\n"
               "fixed_args and random_args are argument tuples (or single\n"
               "objects, which are promoted to one-argument tuples).")},
    {NULL, NULL}
};

static PyTypeObject AnotaWatch_Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    "ANOTA_WATCH",                      /* tp_name */
    sizeof(AnotaWatchObject),           /* tp_basicsize */
    0,                                  /* tp_itemsize */
    (destructor)anota_dealloc,          /* tp_dealloc */
    0,                                  /* tp_vectorcall_offset */
    0,                                  /* tp_getattr */
    0,                                  /* tp_setattr */
    0,                                  /* tp_as_async */
    0,                                  /* tp_repr */
    0,                                  /* tp_as_number */
    0,                                  /* tp_as_sequence */
    0,                                  /* tp_as_mapping */
    0,                                  /* tp_hash  */
    0,                                  /* tp_call  */
    0,                                  /* tp_str   */
    PyObject_GenericGetAttr,            /* tp_getattro */
    0,                                  /* tp_setattro */
    0,                                  /* tp_as_buffer */
    Py_TPFLAGS_DEFAULT,                 /* tp_flags */
    "ANOTA_WATCH policy controller",    /* tp_doc   */
    0,                                  /* tp_traverse */
    0,                                  /* tp_clear */
    0,                                  /* tp_richcompare */
    0,                                  /* tp_weaklistoffset */
    0,                                  /* tp_iter  */
    0,                                  /* tp_iternext */
    anota_methods,                      /* tp_methods */
    0,                                  /* tp_members */
    0,                                  /* tp_getset */
    0,                                  /* tp_base  */
    0,                                  /* tp_dict  */
    0,                                  /* tp_descr_get */
    0,                                  /* tp_descr_set */
    0,                                  /* tp_dictoffset */
    0,                                  /* tp_init  */
    PyType_GenericAlloc,                /* tp_alloc */
    NULL,
};


/* Public entry: get or create the singleton object. */

PyObject *
_PyAnotaWatch_GetSingleton(void)
{
    if (anota_singleton != NULL) {
        Py_INCREF(anota_singleton);
        return anota_singleton;
    }

    if (PyType_Ready(&AnotaWatch_Type) < 0) {
        return NULL;
    }

    AnotaWatchObject *self = PyObject_New(AnotaWatchObject, &AnotaWatch_Type);
    if (self == NULL) {
        return NULL;
    }
    self->records = PyList_New(0);
    if (self->records == NULL || PyType_Ready(&AnotaWatchSelector_Type) < 0) {
        Py_DECREF(self);
        return NULL;
    }

    anota_singleton = (PyObject *)self;
    Py_INCREF(anota_singleton);
    return anota_singleton;
}

int
_PyAnotaWatch_IsController(PyObject *obj)
{ return Py_TYPE(obj) == &AnotaWatch_Type; }
