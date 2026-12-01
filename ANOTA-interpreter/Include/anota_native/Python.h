#ifndef ANOTA_NATIVE_SHIM_PYTHON_H
#define ANOTA_NATIVE_SHIM_PYTHON_H

#include_next "Python.h"

#ifndef Py_LIMITED_API
#include "anota_taint.h"

static inline char *
_anota_bridge_bytes_data(PyObject *op)
{
    return PyBytes_AsString(op);
}

static inline char *
_anota_bridge_bytearray_data(PyObject *op)
{
    return PyByteArray_AsString(op);
}

static inline void *
_anota_bridge_unicode_data(PyObject *op)
{
    void *data = PyUnicode_DATA(op);
    (void)_PyAnotaTaint_ExportBuffer(
        op, data, PyUnicode_GET_LENGTH(op) * (Py_ssize_t)PyUnicode_KIND(op));
    return data;
}

#undef PyBytes_AS_STRING
#define PyBytes_AS_STRING(op) _anota_bridge_bytes_data(_PyObject_CAST(op))
#undef PyByteArray_AS_STRING
#define PyByteArray_AS_STRING(op) _anota_bridge_bytearray_data(_PyObject_CAST(op))
#undef PyUnicode_DATA
#define PyUnicode_DATA(op) _anota_bridge_unicode_data(_PyObject_CAST(op))

#endif
#endif
