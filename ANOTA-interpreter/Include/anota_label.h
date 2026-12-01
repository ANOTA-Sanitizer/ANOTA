#ifndef Py_ANOTA_LABEL_H
#define Py_ANOTA_LABEL_H
#ifdef __cplusplus
extern "C" {
#endif

#include "Python.h"

PyAPI_FUNC(void) _PyAnota_NewLifetime(PyObject *op);
PyAPI_FUNC(void) _PyAnota_RetireLifetime(void *op);

PyAPI_FUNC(Py_ssize_t) _PyAnotaLabel_DebugLookup(const void *addr);
PyAPI_FUNC(Py_ssize_t) _PyAnotaLabel_DebugCount(void);
PyAPI_FUNC(int) _PyAnotaLabel_DebugStats(Py_ssize_t *live, Py_ssize_t *slots,
                                         Py_ssize_t *peak, Py_ssize_t *failures);
PyAPI_FUNC(void) _PyAnotaTaint_DebugRegistry(Py_ssize_t *records, Py_ssize_t *installed,
                                             Py_ssize_t *slots);

#define _PyAnotaLabel_FAULT_TABLE    0x1
#define _PyAnotaLabel_FAULT_REGISTRY 0x2
PyAPI_FUNC(Py_ssize_t) _PyAnotaLabel_TestFailAllocations(int sites, Py_ssize_t skip,
                                                         Py_ssize_t count);

#ifdef __cplusplus
}
#endif
#endif
