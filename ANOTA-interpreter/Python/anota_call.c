#include "Python.h"
#include "pycore_anota_call.h"

int _PyAnota_EffectiveCallHooks = 0;

void
_PyAnota_SetEffectiveCallHook(int bit, int enabled)
{
    if (enabled) {
        _PyAnota_EffectiveCallHooks |= bit;
    }
    else {
        _PyAnota_EffectiveCallHooks &= ~bit;
    }
}

static PyObject *test_watched = NULL;
static int test_reject = 0;
static Py_ssize_t test_count = 0, test_last_nargs = -1, test_last_nkw = -1;
static int test_last_form = -1;

static int
test_consumer(const _PyAnotaEffectiveCall *call)
{
    if (call->callable != test_watched) {
        return 0;
    }
    test_count++;
    if (call->argstuple != NULL) {
        test_last_form = 1;
        test_last_nargs = PyTuple_GET_SIZE(call->argstuple);
        test_last_nkw = call->kwdict ? PyDict_GET_SIZE(call->kwdict) : 0;
    }
    else {
        test_last_form = 0;
        test_last_nargs = call->nargs;
        test_last_nkw = call->kwnames ? PyTuple_GET_SIZE(call->kwnames) : 0;
    }
    if (test_reject) {
        PyErr_SetString(PyExc_RuntimeError, "ANOTA effective-call test rejection");
        return -1;
    }
    return 0;
}

int
_PyAnota_TestCallHook(PyObject *watched, int reject)
{
    Py_XINCREF(watched);
    Py_XSETREF(test_watched, watched);
    test_reject = reject;
    test_count = 0;
    test_last_nargs = test_last_nkw = -1;
    test_last_form = -1;
    _PyAnota_SetEffectiveCallHook(_PyAnota_CALLHOOK_TEST, watched != NULL);
    return 0;
}

void
_PyAnota_TestCallHookStats(Py_ssize_t *count, Py_ssize_t *nargs, Py_ssize_t *nkw,
                           int *form)
{
    *count = test_count;
    *nargs = test_last_nargs;
    *nkw = test_last_nkw;
    *form = test_last_form;
}

static int
dispatch(const _PyAnotaEffectiveCall *call)
{
    int hooks = _PyAnota_EffectiveCallHooks;
    if ((hooks & _PyAnota_CALLHOOK_TAINT) &&
        _PyAnotaTaint_OnEffectiveCall(call) < 0) {
        return -1;
    }
    if ((hooks & _PyAnota_CALLHOOK_WATCH) &&
        _PyAnotaWatch_OnEffectiveCall(call) < 0) {
        return -1;
    }
    if ((hooks & _PyAnota_CALLHOOK_TEST) && test_consumer(call) < 0) {
        return -1;
    }
    return 0;
}

int
_PyAnota_EffectiveCallSlow(PyObject *callable, PyObject *const *args,
                           size_t nargsf, PyObject *kwnames)
{
    _PyAnotaEffectiveCall call = {callable, args, PyVectorcall_NARGS(nargsf),
                                  kwnames, NULL, NULL};
    return dispatch(&call);
}

int
_PyAnota_EffectiveCallDictSlow(PyObject *callable, PyObject *argstuple,
                               PyObject *kwdict)
{
    _PyAnotaEffectiveCall call = {callable, NULL, 0, NULL, argstuple, kwdict};
    return dispatch(&call);
}
