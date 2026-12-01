#ifndef Py_ANOTA_WATCH_H
#define Py_ANOTA_WATCH_H
#ifdef __cplusplus
extern "C" {
#endif

#include "Python.h"
PyAPI_FUNC(int) _PyAnotaWatch_IsController(PyObject *obj);

struct _frame;

PyAPI_FUNC(PyObject *) _PyAnotaWatch_GetSingleton(void);
PyAPI_FUNC(int) _PyAnota_DictExactStrKeys(PyObject *dict);
PyAPI_FUNC(int) _PyAnota_TypeHasSlotCall(PyTypeObject *tp);
PyAPI_FUNC(int) _PyAnota_TypeIsPythonClass(PyTypeObject *tp);
PyAPI_DATA(int) _PyAnota_TypeHierarchyChanging;
PyAPI_FUNC(void) _PyAnotaWatch_ClearAll(void);
PyAPI_FUNC(PyObject *) _PyAnota_DictCopyNative(PyObject *dict);

PyAPI_DATA(int) _PyAnota_WatchActive;
#define _PyAnota_WATCH_OWNERS 0x1
#define _PyAnota_WATCH_SLOTS  0x2
#define _PyAnota_WATCH_TDICT  0x4
#define _PyAnota_WATCH_OBJR   0x8
#define _PyAnota_WATCH_MX     0x10

#define _PyAnota_WATCH_R 0x1
#define _PyAnota_WATCH_W 0x2
#define _PyAnota_WATCH_X 0x4
#define _PyAnota_WATCH_LOCATIONS 0x10
#define _PyAnota_WATCH_STORED 0x20

PyAPI_FUNC(int) _PyAnota_WatchCheckObject(PyObject *obj, int mode);
PyAPI_FUNC(int) _PyAnota_WatchCheckAttr(PyObject *owner, PyObject *name, int mode);
PyAPI_FUNC(int) _PyAnota_WatchCheckItem(PyObject *owner, PyObject *key, int mode);
PyAPI_FUNC(int) _PyAnota_WatchCheckPositions(PyObject *seq, Py_ssize_t lo,
                                             Py_ssize_t hi, int mode);
PyAPI_FUNC(int) _PyAnota_WatchCheckSlice(PyObject *seq, Py_ssize_t start,
                                         Py_ssize_t step, Py_ssize_t count, int mode);
PyAPI_FUNC(int) _PyAnota_WatchCheckAll(PyObject *obj, int mode);
PyAPI_FUNC(int) _PyAnota_WatchCheckCell(PyObject *cell, int mode);
PyAPI_FUNC(int) _PyAnota_WatchCheckResult(PyObject *obj);
PyAPI_FUNC(int) _PyAnota_IterChecksItems(PyObject *it);
PyAPI_FUNC(int) _PyAnota_WatchCheckCellSlot(PyObject *cell, int mode,
                                            PyObject *code, Py_ssize_t index);
PyAPI_FUNC(int) _PyAnota_WatchCheckLocalsRead(struct _frame *f);
PyAPI_FUNC(int) _PyAnota_WatchNoteFrameCells(struct _frame *f);
PyAPI_FUNC(int) _PyAnota_WatchCheckSeqIndex(PyObject *seq, Py_ssize_t i, int mode);
PyAPI_FUNC(int) _PyAnota_WatchNoteDict(PyObject *obj);
static inline int
_PyAnota_NoteDict(PyObject *obj)
{
    return (_PyAnota_WatchActive & _PyAnota_WATCH_TDICT) ? _PyAnota_WatchNoteDict(obj) : 0;
}
PyAPI_FUNC(int) _PyAnota_WatchCheckDictStore(PyObject *dict, PyObject *key,
                                             PyObject *value, int stored);
PyAPI_DATA(uint64_t) _PyAnota_WatchGeneration;
PyAPI_FUNC(int) _PyAnota_WatchCheckFuncCode(PyObject *func);
PyAPI_FUNC(int) _PyAnota_WatchCheckFrameReceiver(struct _frame *f, const void *con);
PyAPI_FUNC(int) _PyAnota_WatchCheckDictReplace(PyObject *obj);
PyAPI_FUNC(int) _PyAnota_WatchCheckSlot(struct _frame *f, int deref, int index,
                                        int mode);

#define _PyAnota_WATCH_ON(bits) (_PyAnota_WatchActive & (bits))

static inline int
_PyAnota_CheckReadObject(PyThreadState *tstate, PyObject *obj)
{
    (void)tstate;
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckObject(obj, _PyAnota_WATCH_R) : 0;
}
static inline int
_PyAnota_CheckWriteObject(PyThreadState *tstate, PyObject *obj)
{
    (void)tstate;
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckObject(obj, _PyAnota_WATCH_W) : 0;
}
static inline int
_PyAnota_CheckExecObject(PyThreadState *tstate, PyObject *obj)
{
    (void)tstate;
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckObject(obj, _PyAnota_WATCH_X) : 0;
}

static inline int
_PyAnota_CheckCell(PyObject *cell, int write)
{
    return _PyAnota_WatchActive
           ? _PyAnota_WatchCheckCell(cell, write ? _PyAnota_WATCH_W : _PyAnota_WATCH_R) : 0;
}

static inline int
_PyAnota_CheckReadAttr(PyThreadState *tstate, PyObject *owner, PyObject *name)
{
    (void)tstate;
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckAttr(owner, name, _PyAnota_WATCH_R) : 0;
}
static inline int
_PyAnota_CheckWriteAttr(PyThreadState *tstate, PyObject *owner, PyObject *name)
{
    (void)tstate;
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckAttr(owner, name, _PyAnota_WATCH_W) : 0;
}

static inline int
_PyAnota_CheckReadItem(PyThreadState *tstate, PyObject *owner, PyObject *key)
{
    (void)tstate;
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckItem(owner, key, _PyAnota_WATCH_R) : 0;
}
static inline int
_PyAnota_CheckWriteItem(PyThreadState *tstate, PyObject *owner, PyObject *key)
{
    (void)tstate;
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckItem(owner, key, _PyAnota_WATCH_W) : 0;
}
static inline int
_PyAnota_CheckDictStore(PyObject *dict, PyObject *key, PyObject *value)
{
    if (!_PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)) {
        return 0;
    }
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_MX)
           ? _PyAnota_WatchCheckDictStore(dict, key, value, 0)
           : _PyAnota_WatchCheckItem(dict, key, _PyAnota_WATCH_W);
}
static inline int
_PyAnota_CheckMergeEntry(PyObject *dict, PyObject *key, PyObject *value)
{
    if (!_PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)) {
        return 0;
    }
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_MX)
           ? _PyAnota_WatchCheckDictStore(dict, key, value, 1)
           : _PyAnota_WatchCheckItem(dict, key, _PyAnota_WATCH_W | _PyAnota_WATCH_STORED);
}

static inline int
_PyAnota_CheckReadEntry(PyObject *dict, PyObject *key)
{
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckItem(dict, key, _PyAnota_WATCH_R | _PyAnota_WATCH_STORED) : 0;
}
static inline int
_PyAnota_CheckWriteEntry(PyObject *dict, PyObject *key)
{
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckItem(dict, key, _PyAnota_WATCH_W | _PyAnota_WATCH_STORED) : 0;
}

static inline int
_PyAnota_CheckIndex(PyObject *seq, Py_ssize_t i, int write)
{
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckPositions(seq, i, -1,
                 write ? _PyAnota_WATCH_W : _PyAnota_WATCH_R) : 0;
}
static inline int
_PyAnota_CheckPositions(PyObject *seq, Py_ssize_t lo, Py_ssize_t hi, int write)
{
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckPositions(seq, lo, hi,
                 write ? _PyAnota_WATCH_W : _PyAnota_WATCH_R) : 0;
}

static inline int
_PyAnota_CheckSlice(PyObject *seq, Py_ssize_t start, Py_ssize_t step,
                    Py_ssize_t count, int write)
{
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckSlice(seq, start, step, count,
                 write ? _PyAnota_WATCH_W : _PyAnota_WATCH_R) : 0;
}

static inline int
_PyAnota_CheckIterItem(PyObject *seq, Py_ssize_t i, PyObject *item)
{
    if (!_PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)) {
        return 0;
    }
    if (seq != NULL && i >= 0 &&
        _PyAnota_WatchCheckPositions(seq, i, -1, _PyAnota_WATCH_R) < 0) {
        return -1;
    }
    return _PyAnota_WatchCheckObject(item, _PyAnota_WATCH_R);
}

static inline PyObject *
_PyAnota_ReadResult(PyObject *v)
{
    if (v != NULL && _PyAnota_WATCH_ON(_PyAnota_WATCH_OBJR) &&
        _PyAnota_WatchCheckResult(v) < 0) {
        Py_DECREF(v);
        return NULL;
    }
    return v;
}

static inline int
_PyAnota_CheckAllMembers(PyObject *obj, int write)
{
    return _PyAnota_WATCH_ON(_PyAnota_WATCH_OWNERS)
           ? _PyAnota_WatchCheckAll(obj, write ? _PyAnota_WATCH_W : _PyAnota_WATCH_R) : 0;
}

#define Py_ANOTA_NATIVE_WATCH_MAX_SPECS 4

typedef struct {
    int active;
    int read_fd;
    int tracer_pid;
    int spec_count;
    PyObject *objects[Py_ANOTA_NATIVE_WATCH_MAX_SPECS];
    void *addresses[Py_ANOTA_NATIVE_WATCH_MAX_SPECS];
    Py_ssize_t sizes[Py_ANOTA_NATIVE_WATCH_MAX_SPECS];
} _PyAnotaNativeWatchGuard;

PyAPI_FUNC(int) _PyAnota_NativeWatchBeginVectorcall(
    PyThreadState *tstate,
    PyObject *func,
    PyObject *const *args,
    Py_ssize_t nargs,
    Py_ssize_t nkwargs,
    PyObject *kwnames,
    _PyAnotaNativeWatchGuard *guard);

PyAPI_FUNC(int) _PyAnota_NativeWatchBeginTupleDictCall(
    PyThreadState *tstate,
    PyObject *func,
    PyObject *args_tuple,
    PyObject *kwargs_dict,
    _PyAnotaNativeWatchGuard *guard);

PyAPI_FUNC(int) _PyAnota_NativeWatchEnd(
    PyThreadState *tstate,
    PyObject *func,
    _PyAnotaNativeWatchGuard *guard);

#ifdef __cplusplus
}
#endif

#endif /* !Py_ANOTA_WATCH_H */
