#ifndef Py_ANOTA_POLICY_H
#define Py_ANOTA_POLICY_H
#include "Python.h"
#ifdef __cplusplus
extern "C" {
#endif

typedef int (*AnotaPolicyRemove)(PyObject *token);
typedef int (*AnotaPolicyTwin)(PyObject *token, PyObject **twin);
PyAPI_FUNC(PyObject *) _PyAnotaPolicy_New(PyObject *token, AnotaPolicyRemove remove,
                                          AnotaPolicyTwin twin);
PyAPI_FUNC(void) _PyAnotaPolicy_Invalidate(PyObject *token);
PyAPI_FUNC(int) _PyAnotaPolicy_IsControl(PyObject *callable);
PyAPI_FUNC(PyObject *) _PyAnota_Clear(PyObject *self, PyObject *const *args, Py_ssize_t nargs);
#ifdef __cplusplus
}
#endif
#endif
