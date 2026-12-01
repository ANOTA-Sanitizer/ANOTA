#ifndef Py_ANOTA_REPORT_H
#define Py_ANOTA_REPORT_H
#ifdef __cplusplus
extern "C" {
#endif

#include "Python.h"

typedef enum {
    ANOTA_KIND_TAINT = 0,
    ANOTA_KIND_WATCH,
    ANOTA_KIND_EXECUTION,
    ANOTA_KIND_SYSCALL,
    ANOTA_KIND_URL,
    ANOTA_KIND_COUNT
} _PyAnotaKind;

typedef enum {
    ANOTA_RESPONSE_LOG = 0,
    ANOTA_RESPONSE_RAISE = 1,
    ANOTA_RESPONSE_ABORT = 2
} _PyAnotaResponse;

typedef struct {
    _PyAnotaKind kind;
    const char *op;
    const char *target;
    const char *detail;
    const char *policy;
    const char *message;
    const char *exc_message;
    PyObject *exc_value;
    const char *target_as_passed;
} _PyAnotaReport;

PyAPI_FUNC(int) _PyAnotaReport_Violation(const _PyAnotaReport *report);

PyAPI_FUNC(_PyAnotaResponse) _PyAnotaReport_Response(_PyAnotaKind kind);

PyAPI_FUNC(int) _PyAnotaReport_TraceEnabled(void);
PyAPI_FUNC(void) _PyAnotaReport_Trace(const char *text);

PyAPI_FUNC(void) _PyAnotaReport_Diagnostic(const char *text);

PyAPI_FUNC(void) _PyAnotaReport_Incomplete(const _PyAnotaReport *report);

PyAPI_FUNC(int) _PyAnotaReport_Compat(void);

PyAPI_FUNC(void) _PyAnotaReport_DescribeObject(PyObject *obj, char *buf, size_t size);
PyAPI_FUNC(void) _PyAnotaReport_DescribeCallable(PyObject *obj, char *buf, size_t size);
PyAPI_FUNC(void) _PyAnotaReport_DescribeSelector(PyObject *obj, char *buf, size_t size);
PyAPI_FUNC(void) _PyAnotaReport_DescribeText(PyObject *obj, char *buf, size_t size);

PyAPI_DATA(PyObject *) _PyExc_AnotaViolation;

PyAPI_FUNC(int) _PyAnotaReport_Init(PyObject *builtins_dict);

PyAPI_FUNC(PyObject *) _PyAnota_Config(PyObject *self, PyObject *args, PyObject *kwargs);

#ifdef __cplusplus
}
#endif
#endif
