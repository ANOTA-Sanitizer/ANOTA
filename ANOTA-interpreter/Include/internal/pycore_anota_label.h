#ifndef Py_INTERNAL_ANOTA_LABEL_H
#define Py_INTERNAL_ANOTA_LABEL_H
#ifdef __cplusplus
extern "C" {
#endif

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif

PyAPI_FUNC(int) _PyAnotaLabel_FaultInjected(int site);

PyAPI_FUNC(void) _PyAnotaLabel_Fini(void);
PyAPI_FUNC(void) _PyAnotaLabel_ClearAll(void);
PyAPI_FUNC(void) _PyAnotaLabel_Sweep(int (*keep)(Py_ssize_t label));

typedef struct {
    Py_ssize_t label;
    uint64_t generation;
} _PyAnotaLabelToken;

#ifdef ANOTA_LABEL_SIDE_TABLE

typedef struct {
    uintptr_t key;
    Py_ssize_t label;
    uint64_t generation;
} _PyAnotaLabelEntry;

typedef struct {
    Py_ssize_t live;
    _PyAnotaLabelEntry *entries;
    unsigned int bits;
} _PyAnotaLabelTableState;
PyAPI_DATA(_PyAnotaLabelTableState) _PyAnotaLabel_State;

#define _PyAnotaLabel_HASH_MULTIPLIER UINT64_C(0x9E3779B97F4A7C15)

static inline size_t
_PyAnotaLabel_HomeSlot(uintptr_t key, unsigned int bits)
{
    return (size_t)(((uint64_t)key * _PyAnotaLabel_HASH_MULTIPLIER) >> (64 - bits));
}

static inline int
_PyAnotaLabel_MayHave(const void *addr)
{
    if (_PyAnotaLabel_State.live == 0) {
        return 0;
    }
    return _PyAnotaLabel_State.entries[
        _PyAnotaLabel_HomeSlot((uintptr_t)addr, _PyAnotaLabel_State.bits)].key != 0;
}

PyAPI_FUNC(Py_ssize_t) _PyAnotaLabelTable_Get(const void *addr);
PyAPI_FUNC(int) _PyAnotaLabelTable_Set(const void *addr, Py_ssize_t label);
PyAPI_FUNC(void) _PyAnotaLabelTable_Erase(const void *addr);
PyAPI_FUNC(int) _PyAnotaLabelTable_PrepareMove(const void *addr,
                                               _PyAnotaLabelToken *token);
PyAPI_FUNC(void) _PyAnotaLabelTable_CommitMove(const void *old_addr,
                                               const void *new_addr,
                                               const _PyAnotaLabelToken *token);

static inline Py_ssize_t
_PyAnotaLabel_Get(PyObject *op)
{
    return _PyAnotaLabel_MayHave(op) ? _PyAnotaLabelTable_Get(op) : 0;
}

static inline void
_PyAnotaLabel_Clear(PyObject *op)
{
    if (_PyAnotaLabel_MayHave(op)) {
        _PyAnotaLabelTable_Erase(op);
    }
}

static inline int
_PyAnotaLabel_Set(PyObject *op, Py_ssize_t label)
{
    if (label == 0) {
        _PyAnotaLabel_Clear(op);
        return 0;
    }
    return _PyAnotaLabelTable_Set(op, label);
}

static inline void
_PyAnotaLabel_NewLifetime(PyObject *op)
{
    if (_PyAnotaLabel_MayHave(op)) {
        _PyAnotaLabelTable_Erase(op);
    }
}

static inline void
_PyAnotaLabel_Retire(void *addr)
{
    if (_PyAnotaLabel_MayHave(addr)) {
        _PyAnotaLabelTable_Erase(addr);
    }
}

static inline int
_PyAnotaLabel_PrepareMove(PyObject *op, _PyAnotaLabelToken *token)
{
    token->label = 0;
    token->generation = 0;
    if (!_PyAnotaLabel_MayHave(op)) {
        return 0;
    }
    return _PyAnotaLabelTable_PrepareMove(op, token);
}

static inline void
_PyAnotaLabel_CommitMove(void *old_addr, PyObject *new_op,
                         const _PyAnotaLabelToken *token)
{
    if (token->label != 0 || _PyAnotaLabel_State.live) {
        _PyAnotaLabelTable_CommitMove(old_addr, new_op, token);
    }
}

#else

static inline Py_ssize_t
_PyAnotaLabel_Get(PyObject *op)
{
    return op->ob_anota_taint_id;
}

static inline int
_PyAnotaLabel_Set(PyObject *op, Py_ssize_t label)
{
    op->ob_anota_taint_id = label;
    return 0;
}

static inline void
_PyAnotaLabel_Clear(PyObject *op)
{
    op->ob_anota_taint_id = 0;
}

static inline void
_PyAnotaLabel_NewLifetime(PyObject *op)
{
    op->ob_anota_taint_id = 0;
}

static inline void
_PyAnotaLabel_Retire(void *addr)
{
    (void)addr;
}

static inline int
_PyAnotaLabel_PrepareMove(PyObject *op, _PyAnotaLabelToken *token)
{
    (void)op;
    token->label = 0;
    token->generation = 0;
    return 0;
}

static inline void
_PyAnotaLabel_CommitMove(void *old_addr, PyObject *new_op,
                         const _PyAnotaLabelToken *token)
{
    (void)old_addr;
    (void)new_op;
    (void)token;
}

#endif

static inline int
_PyAnotaLabel_Move(PyObject *dst, PyObject *src)
{
    Py_ssize_t label;
    if (dst == src) {
        return 0;
    }
    label = _PyAnotaLabel_Get(src);
    if (_PyAnotaLabel_Set(dst, label) < 0) {
        return -1;
    }
    _PyAnotaLabel_Clear(src);
    return 0;
}

#ifdef __cplusplus
}
#endif
#endif
