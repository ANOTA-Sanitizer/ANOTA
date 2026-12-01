#ifndef Py_INTERNAL_ANOTA_CALL_H
#define Py_INTERNAL_ANOTA_CALL_H
#ifdef __cplusplus
extern "C" {
#endif

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif

#define _PyAnota_CALLHOOK_TAINT 0x1
#define _PyAnota_CALLHOOK_WATCH 0x2
#define _PyAnota_CALLHOOK_TEST  0x80

typedef struct {
    PyObject *callable;
    PyObject *const *args;
    Py_ssize_t nargs;
    PyObject *kwnames;
    PyObject *argstuple;
    PyObject *kwdict;
} _PyAnotaEffectiveCall;

PyAPI_DATA(int) _PyAnota_EffectiveCallHooks;
PyAPI_FUNC(void) _PyAnota_SetEffectiveCallHook(int bit, int enabled);
PyAPI_FUNC(int) _PyAnota_EffectiveCallSlow(PyObject *callable, PyObject *const *args,
                                           size_t nargsf, PyObject *kwnames);
PyAPI_FUNC(int) _PyAnota_EffectiveCallDictSlow(PyObject *callable, PyObject *argstuple,
                                               PyObject *kwdict);

static inline int
_PyAnota_OnEffectiveCall(PyObject *callable, PyObject *const *args,
                         size_t nargsf, PyObject *kwnames)
{
    if (_PyAnota_EffectiveCallHooks == 0) {
        return 0;
    }
    return _PyAnota_EffectiveCallSlow(callable, args, nargsf, kwnames);
}

static inline int
_PyAnota_OnEffectiveCallDict(PyObject *callable, PyObject *argstuple,
                             PyObject *kwdict)
{
    if (_PyAnota_EffectiveCallHooks == 0) {
        return 0;
    }
    return _PyAnota_EffectiveCallDictSlow(callable, argstuple, kwdict);
}

PyAPI_FUNC(int) _PyAnota_TestCallHook(PyObject *watched, int reject);
PyAPI_FUNC(void) _PyAnota_TestCallHookStats(Py_ssize_t *count, Py_ssize_t *nargs,
                                            Py_ssize_t *nkw, int *form);

PyAPI_FUNC(int) _PyAnota_MethodWrapperParts(PyObject *obj, PyObject **descr,
                                            PyObject **self);

PyAPI_FUNC(int) _PyAnotaTaint_OnEffectiveCall(const _PyAnotaEffectiveCall *call);
PyAPI_FUNC(int) _PyAnotaWatch_OnEffectiveCall(const _PyAnotaEffectiveCall *call);

#ifdef __cplusplus
}
#endif
#endif
