#ifndef Py_ANOTA_TAINT_H
#define Py_ANOTA_TAINT_H
#ifdef __cplusplus
extern "C" {
#endif

#include "Python.h"

#if !defined(ANOTA_KEEP_INT_CACHE) && !defined(ANOTA_NO_INT_CACHE)
#  define ANOTA_NO_INT_CACHE
#endif
#if !defined(ANOTA_KEEP_CHAR_CACHE) && !defined(ANOTA_NO_CHAR_CACHE)
#  define ANOTA_NO_CHAR_CACHE
#endif
#if !defined(ANOTA_KEEP_EMPTY_SINGLETON) && !defined(ANOTA_NO_EMPTY_SINGLETON)
#  define ANOTA_NO_EMPTY_SINGLETON
#endif
#if defined(ANOTA_COPY_CONSTS) && defined(ANOTA_KEEP_CONST_SHARING)
#  error "ANOTA_COPY_CONSTS and ANOTA_KEEP_CONST_SHARING contradict each other"
#endif
#if defined(ANOTA_COPY_CONSTS) && !defined(ANOTA_KEEP_CONST_CONTAINERS) && \
    !defined(ANOTA_COPY_CONST_CONTAINERS)
#  define ANOTA_COPY_CONST_CONTAINERS
#endif
#if !defined(ANOTA_LABEL_ALIASED) && !defined(ANOTA_COPY_ALIASED)
#  define ANOTA_COPY_ALIASED
#endif

PyAPI_FUNC(int) _PyAnotaTaint_IsController(PyObject *obj);

PyAPI_FUNC(PyObject *) _PyUnicode_AnotaNewEmpty(void);
PyAPI_FUNC(PyObject *) _PyBytes_AnotaNewEmpty(void);
PyAPI_FUNC(int) _PyUnicode_AnotaIsEmptySingleton(PyObject *op);
PyAPI_FUNC(int) _PyBytes_AnotaIsEmptySingleton(PyObject *op);

PyAPI_FUNC(PyObject *) _PyAnotaTaint_ConstCopy(PyObject *value, int next_opcode);
PyAPI_FUNC(PyObject *) _PyAnotaTaint_DefaultCopy(PyObject *value);

PyAPI_FUNC(PyObject *) _PyAnota_Taint(PyObject *self, PyObject *args, PyObject *kwds);
PyAPI_FUNC(PyObject *) _PyAnotaTaint_GetSingleton(void);
PyAPI_FUNC(void) _PyAnotaTaint_ClearAll(void);
PyAPI_FUNC(void) _PyAnotaTaint_InterpDrain(PyInterpreterState *interp);
PyAPI_FUNC(void) _PyAnotaTaint_InterpClear(PyInterpreterState *interp);
PyAPI_FUNC(void) _PyAnotaTaint_Fini(void);

PyAPI_FUNC(PyObject *) _PyAnota_InheritedEnvironValues(void);

/* Register taint/sanitizers/sinks from C (used by _PyAnota_Taint). */
PyAPI_FUNC(int) _PyAnotaTaint_Register(PyObject *obj,
                                       PyObject *sanitizers,
                                       PyObject *sinks);

PyAPI_FUNC(PyObject *) _PyAnotaTaint_CheckVectorcall(
    PyThreadState *tstate,
    PyObject *func,
    PyObject *const *stack,
    Py_ssize_t nargs,
    Py_ssize_t nkwargs,
    PyObject *kwnames);


/* Helper for CALL_FUNCTION_EX-style calls (args tuple + kwargs dict). */
PyAPI_FUNC(PyObject *) _PyAnotaTaint_CheckTupleDictCall(
    PyThreadState *tstate,
    PyObject *func,
    PyObject *args_tuple,   /* tuple of positional args, may be empty */
    PyObject *kwargs_dict   /* dict or NULL */
);

/* Propagate taint from source to target.
 * If source is tainted, target becomes tainted.
 */
PyAPI_FUNC(void) _PyAnotaTaint_Propagate(PyObject *source, PyObject *target);

/* Propagate taint from binary operands to result.
 * If left or right is tainted, result becomes tainted.
 */
PyAPI_FUNC(void) _PyAnotaTaint_PropagateBinary(PyObject *left, PyObject *right, PyObject *result);

PyAPI_FUNC(void) _PyAnotaTaint_PropagateRef(PyObject *source, PyObject **target);
PyAPI_FUNC(void) _PyAnotaTaint_PropagateBinaryRef(PyObject *left, PyObject *right,
                                                  PyObject **result);
PyAPI_FUNC(void) _PyAnotaTaint_PropagateSubscrRef(PyObject *container, PyObject *key,
                                                  PyObject **result);
PyAPI_DATA(Py_ssize_t) _PyAnotaTaint_InstalledOrigins;
PyAPI_FUNC(void) _PyAnotaTaint_PropagateElementRef(PyObject *src, PyObject **result);
PyAPI_FUNC(int) _PyAnotaTaint_PropagateElements(PyObject *src, PyObject **items,
                                                Py_ssize_t n);
PyAPI_FUNC(int) _PyAnotaTaint_PropagateOwnLabel(PyObject *src, PyObject *target);
PyAPI_FUNC(int) _PyAnotaTaint_PropagateDictValues(PyObject *dict);
PyAPI_FUNC(int) _PyAnotaTaint_PrepareInplace(PyObject *left, PyObject *right);
PyAPI_FUNC(int) _PyAnotaTaint_PropagateMatchKeys(PyObject *subject, PyObject *keys,
                                                 PyObject *values);
PyAPI_FUNC(int) _PyAnotaTaint_PropagateStarArgs(PyObject **args);
PyAPI_FUNC(void) _PyAnotaTaint_PropagateAttrRef(PyObject *obj, PyObject *name,
                                               PyObject **result);
PyAPI_FUNC(int) _PyAnotaTaint_PropagateStore(PyObject *container, PyObject *sub,
                                             PyObject *v);

PyAPI_FUNC(void) _PyAnotaTaint_PostCall(PyObject *func, PyObject *result, PyObject *taint_sources);
PyAPI_FUNC(void) _PyAnotaTaint_PostCallRef(PyObject *func, PyObject **result,
                                           PyObject *taint_sources);

PyAPI_FUNC(int) _PyAnotaTaint_IsTainted(PyObject *obj);

PyAPI_FUNC(int) _PyAnotaTaint_ExportBuffer(PyObject *source,
                                           void *buf,
                                           Py_ssize_t size);
PyAPI_FUNC(int) _PyAnotaTaint_ImportBuffer(PyObject *target,
                                           const void *buf,
                                           Py_ssize_t size);

PyAPI_FUNC(void) _PyAnotaTaint_NativeCallBegin(void);
PyAPI_FUNC(int) _PyAnotaTaint_NativeCallEnd(PyObject *func);
PyAPI_FUNC(int) _PyAnotaTaint_RecordNativeSinkLabel(const char *sink_name,
                                                    int fd,
                                                    unsigned int label);

#ifdef __cplusplus
}
#endif

#endif /* !Py_ANOTA_TAINT_H */
