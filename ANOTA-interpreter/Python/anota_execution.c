#include "Python.h"
#include "anota_execution.h"

#include "anota_report.h"

typedef struct {
    PyObject_HEAD
} AnotaExecutionObject;

static PyTypeObject AnotaExecution_Type;
static PyObject *anota_exec_singleton = NULL;

static int
anota_exec_check(PyObject *args, PyObject *kwargs, const char *name,
                 int violation_when_true, int cond_optional)
{
    static char *kwlist[] = {"cond", "msg", NULL};
    char format[32];
    PyObject *cond = NULL;
    PyObject *msg = NULL;

    PyOS_snprintf(format, sizeof(format), "%s:%s", cond_optional ? "|OO" : "O|O", name);
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, format, kwlist, &cond, &msg)) {
        return -1;
    }

    int unconditional = cond == NULL;
    if (!unconditional) {
        int truth = PyObject_IsTrue(cond);
        if (truth < 0) {
            /* Propagate error from PyObject_IsTrue (e.g. __bool__ raised). */
            return -1;
        }
        if (truth != violation_when_true) {
            return 0;
        }
    }

    int has_msg = msg != NULL && !Py_IsNone(msg);
    char exc_message[96], policy[64];
    PyOS_snprintf(policy, sizeof(policy), "ANOTA_EXECUTION.%s", name);
    if (unconditional) {
        PyOS_snprintf(exc_message, sizeof(exc_message),
                      "ANOTA_EXECUTION.%s reached (unconditional)", name);
    }
    else {
        PyOS_snprintf(exc_message, sizeof(exc_message), "ANOTA_EXECUTION.%s condition %s",
                      name, violation_when_true ? "is true" : "failed");
    }
    char msg_text[512];
    char human[768];
    char detail[64];
    if (has_msg) {
        _PyAnotaReport_DescribeSelector(msg, msg_text, sizeof(msg_text));
    }
    if (unconditional) {
        PyOS_snprintf(detail, sizeof(detail), "%s reached (unconditional)", name);
    }
    else {
        PyOS_snprintf(detail, sizeof(detail), "%s condition %s", name,
                      violation_when_true ? "is true" : "is false");
    }
    PyOS_snprintf(human, sizeof(human), "%s%s%s", detail,
                  has_msg ? ": " : "", has_msg ? msg_text : "");
    _PyAnotaReport report = {
        .kind = ANOTA_KIND_EXECUTION,
        .op = name,
        .target = has_msg ? msg_text : NULL,
        .detail = detail,
        .policy = policy,
        .message = human,
        .exc_message = exc_message,
        .exc_value = has_msg ? msg : NULL,
    };
    return _PyAnotaReport_Violation(&report);
}

static PyObject *
anota_exec_block(AnotaExecutionObject *self, PyObject *args, PyObject *kwargs)
{
    int has_cond = PyTuple_GET_SIZE(args) > 0 ||
                   (kwargs != NULL && PyDict_GetItemString(kwargs, "cond") != NULL);
    int legacy = _PyAnotaReport_Compat();
    if (legacy && has_cond && PyErr_WarnEx(
            PyExc_DeprecationWarning,
            "ANOTA_COMPAT=1: ANOTA_EXECUTION.BLOCK(cond) uses the legacy polarity "
            "(violation when cond is false); use ANOTA_EXECUTION.REQUIRE(cond) for "
            "that meaning. ANOTA_COMPAT will be removed in the next release.", 1) < 0) {
        return NULL;
    }
    if (anota_exec_check(args, kwargs, "BLOCK", !legacy, 1) < 0) {
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyObject *
anota_exec_require(AnotaExecutionObject *self, PyObject *args, PyObject *kwargs)
{
    if (anota_exec_check(args, kwargs, "REQUIRE", 0, 0) < 0) {
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyMethodDef anota_exec_methods[] = {
    {"BLOCK", (PyCFunction)(void(*)(void))anota_exec_block, METH_VARARGS | METH_KEYWORDS,
     PyDoc_STR("BLOCK(cond, msg=None)\n"
               "Report a violation if cond is truthy (the paper's semantics);\n"
               "return None otherwise. BLOCK() without a condition always\n"
               "reports: the region must not be reached. The response follows\n"
               "ANOTA_ON_VIOLATION[_EXECUTION]: log (return None), raise\n"
               "(AnotaViolation) or abort. ANOTA_COMPAT=1 (deprecated) gives\n"
               "BLOCK(cond) the meaning of REQUIRE.\n"
               "\n"
               "Example:\n"
               "    ANOTA_EXECUTION.BLOCK(user.type != 'admin')\n")},
    {"REQUIRE", (PyCFunction)(void(*)(void))anota_exec_require, METH_VARARGS | METH_KEYWORDS,
     PyDoc_STR("REQUIRE(cond, msg=None)\n"
               "Report a violation if cond is falsy (the inverse of BLOCK);\n"
               "return None otherwise.\n"
               "\n"
               "Example:\n"
               "    ANOTA_EXECUTION.REQUIRE(user.type == 'admin')\n")},
    {NULL, NULL}
};

static PyTypeObject AnotaExecution_Type = {
    PyVarObject_HEAD_INIT(NULL, 0)
    "ANOTA_EXECUTION",                  /* tp_name */
    sizeof(AnotaExecutionObject),       /* tp_basicsize */
    0,                                  /* tp_itemsize */
    (destructor)PyObject_Del,           /* tp_dealloc */
    0,                                  /* tp_vectorcall_offset */
    0,                                  /* tp_getattr */
    0,                                  /* tp_setattr */
    0,                                  /* tp_as_async */
    0,                                  /* tp_repr */
    0,                                  /* tp_as_number */
    0,                                  /* tp_as_sequence */
    0,                                  /* tp_as_mapping */
    0,                                  /* tp_hash */
    0,                                  /* tp_call */
    0,                                  /* tp_str */
    PyObject_GenericGetAttr,            /* tp_getattro */
    0,                                  /* tp_setattro */
    0,                                  /* tp_as_buffer */
    Py_TPFLAGS_DEFAULT,                 /* tp_flags */
    "ANOTA_EXECUTION condition checker",/* tp_doc   */
    0,                                  /* tp_traverse */
    0,                                  /* tp_clear */
    0,                                  /* tp_richcompare */
    0,                                  /* tp_weaklistoffset */
    0,                                  /* tp_iter  */
    0,                                  /* tp_iternext */
    anota_exec_methods,                 /* tp_methods */
    0,                                  /* tp_members */
    0,                                  /* tp_getset */
    0,                                  /* tp_base  */
    0,                                  /* tp_dict  */
    0,                                  /* tp_descr_get */
    0,                                  /* tp_descr_set */
    0,                                  /* tp_dictoffset */
    0,                                  /* tp_init  */
    PyType_GenericAlloc,                /* tp_alloc */
    PyType_GenericNew,                  /* tp_new   */
};


/* Public entry: get or create the singleton object. */

PyObject *
_PyAnotaExecution_GetSingleton(void)
{
    if (anota_exec_singleton != NULL) {
        Py_INCREF(anota_exec_singleton);
        return anota_exec_singleton;
    }

    if (PyType_Ready(&AnotaExecution_Type) < 0) {
        return NULL;
    }

    AnotaExecutionObject *self =
        PyObject_New(AnotaExecutionObject, &AnotaExecution_Type);
    if (self == NULL) {
        return NULL;
    }

    anota_exec_singleton = (PyObject *)self;
    Py_INCREF(anota_exec_singleton);
    return anota_exec_singleton;
}
