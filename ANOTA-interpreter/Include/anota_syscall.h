#ifndef Py_ANOTA_SYSCALL_H
#define Py_ANOTA_SYSCALL_H
#ifdef __cplusplus
extern "C" {
#endif

#include "Python.h"
PyAPI_FUNC(int) _PyAnotaSyscall_IsController(PyObject *obj);

/* Public-ish helper used by bltinmodule.c to expose the singleton
   ANOTA_SYSCALL policy controller. */
PyAPI_FUNC(PyObject *) _PyAnotaSyscall_GetSingleton(void);
PyAPI_FUNC(int) _PyAnotaSyscall_ClearAll(void);
PyAPI_FUNC(PyObject *) _PyAnotaSyscall_CheckURL(PyObject *self, PyObject *args);
PyAPI_FUNC(PyObject *) _PyAnotaSyscall_URLActive(PyObject *self, PyObject *unused);

PyAPI_FUNC(int) _PyAnotaSyscall_Init(void);

#define ANOTA_BUILTIN_CREATE_THEN_RESTRICT 0x1u
#define ANOTA_BUILTIN_LOST_RACE            0x2u

#define ANOTA_TOCTOU_CHECK_USE             0x1
#define ANOTA_TOCTOU_CREATE_RESTRICT       0x2
#define ANOTA_TOCTOU_BOTH                  0x3

PyAPI_DATA(int) _PyAnotaSyscall_ToctouSensitiveOn;

PyAPI_FUNC(void) _PyAnotaSyscall_ToctouWrite(int fd, PyObject *data);
#define _PyAnotaSyscall_TOCTOU_WRITE(fd, data) \
    do { \
        if (_PyAnotaSyscall_ToctouSensitiveOn) { \
            _PyAnotaSyscall_ToctouWrite((fd), (data)); \
        } \
    } while (0)

PyAPI_FUNC(int) _PyAnotaSyscall_ParseBuiltinRules(PyObject *value, unsigned *out);
PyAPI_FUNC(int) _PyAnotaSyscall_ParseToctouSensitive(PyObject *value, int *out);
PyAPI_FUNC(PyObject *) _PyAnotaSyscall_ToctouPatternList(int mask);
PyAPI_FUNC(void) _PyAnotaSyscall_SetToctouOptions(int toctou_sensitive, unsigned builtin_rules);
PyAPI_FUNC(int) _PyAnotaSyscall_ToctouSensitive(void);
PyAPI_FUNC(unsigned) _PyAnotaSyscall_BuiltinRules(void);
PyAPI_FUNC(PyObject *) _PyAnotaSyscall_BuiltinRuleList(unsigned rules);
PyAPI_FUNC(void) _PyAnotaSyscall_StartupSession(void);

PyAPI_FUNC(int) _PyAnotaSyscall_ImportEnter(void);
PyAPI_FUNC(void) _PyAnotaSyscall_ImportLeave(int previous);
PyAPI_FUNC(int) _PyAnotaSyscall_IgnoreImports(void);
PyAPI_FUNC(void) _PyAnotaSyscall_SetIgnoreImports(int on);

PyAPI_FUNC(int) _PyIO_AnotaStreamFd(PyObject *stream);

#define ANOTA_ROLE_FILE    0x01
#define ANOTA_ROLE_OPEN    0x02
#define ANOTA_ROLE_READ    0x04
#define ANOTA_ROLE_WRITE   0x08
#define ANOTA_ROLE_NETWORK 0x10

typedef enum {
    ANOTA_OPERAND_PATH = 1,
    ANOTA_OPERAND_FD,
    ANOTA_OPERAND_ADDRESS,
    ANOTA_OPERAND_PROTOCOL,
    ANOTA_OPERAND_SCHEME,
    ANOTA_OPERAND_HOST,
} _PyAnotaOperandType;

#define ANOTA_DIR_FD_CWD (-100)

#define ANOTA_FDT_PATH 1
#define ANOTA_FDT_NONE 2
#define ANOTA_FDT_UNRESOLVED 3

typedef struct {
    _PyAnotaOperandType type;
    unsigned roles;
    const char *cpath;
    PyObject *value;
    int dir_fd;
    int fd;
    int fd_kind;
    int fd_remembered;
    const char *ip;
    long number;
    long mode;
    int block_only;
} _PyAnotaOperand;

typedef struct {
    int url;
    const char *api;
    const char *const *raw;
    const char *const *scopes;
    unsigned groups;
    int noperands;
    _PyAnotaOperand operand[2];
} _PyAnotaObservation;

PyAPI_FUNC(int) _PyAnotaSyscall_Active(void);

PyAPI_FUNC(int) _PyAnotaSyscall_Observe(const _PyAnotaObservation *obs);

PyAPI_FUNC(int) _PyAnotaSyscall_ObserveOpen(const char *api, const char *cpath,
                                            PyObject *path_obj, int dir_fd,
                                            int flags, long mode);
PyAPI_FUNC(int) _PyAnotaSyscall_ObserveFdOpen(const char *api, int fd, int flags);
PyAPI_FUNC(int) _PyAnotaSyscall_ObserveExec(const char *api, const char *cpath,
                                            PyObject *path_obj, int fd);

PyAPI_FUNC(int) _PyAnotaSyscall_ObserveSpawn(const char *api, char *const exec_array[],
                                             const char *cwd, int cwd_unknown);
PyAPI_FUNC(int) _PyAnotaSyscall_ObserveSpawnPath(const char *api, const char *path,
                                                 int search);


typedef enum {
    ANOTA_FS_REMOVE = 0, ANOTA_FS_RMDIR, ANOTA_FS_MKDIR, ANOTA_FS_CHMOD,
    ANOTA_FS_LCHMOD, ANOTA_FS_CHOWN, ANOTA_FS_LCHOWN, ANOTA_FS_TRUNCATE,
    ANOTA_FS_UTIME, ANOTA_FS_SETXATTR, ANOTA_FS_REMOVEXATTR, ANOTA_FS_LISTDIR,
    ANOTA_FS_SCANDIR, ANOTA_FS_RENAME, ANOTA_FS_LINK, ANOTA_FS_SYMLINK,
    ANOTA_FS_COUNT
} _PyAnotaFsOp;
PyAPI_FUNC(int) _PyAnotaSyscall_ObserveFs(_PyAnotaFsOp op, const char *path, int is_fd,
                                          int fd, int dir_fd, int has_mode, long mode);
PyAPI_FUNC(int) _PyAnotaSyscall_ObserveOpenPath(const char *api, const char *cpath,
                                                PyObject *path_obj, int dir_fd,
                                                int flags, long mode,
                                                PyObject **checked_path);
PyAPI_FUNC(unsigned long) _PyAnotaSyscall_CheckStamp(void);
PyAPI_FUNC(unsigned long long) _PyAnotaSyscall_FdEpoch(void);
PyAPI_FUNC(int) _PyAnotaSyscall_OpenedFd(int fd, PyObject *checked_path, int flags,
                                         unsigned long stamp, unsigned long long epoch);
PyAPI_FUNC(void) _PyAnotaSyscall_ClosedFd(int fd);
PyAPI_FUNC(void) _PyAnotaSyscall_ClosedFdRange(int low, int high);
PyAPI_FUNC(void) _PyAnotaSyscall_CloseDone(int fd);
PyAPI_FUNC(void) _PyAnotaSyscall_CloseRangeDone(int low, int high);
PyAPI_FUNC(unsigned long long) _PyAnotaSyscall_FdLifetime(int fd);
PyAPI_FUNC(int) _PyAnotaSyscall_DupFd(int oldfd, int newfd, unsigned long long epoch,
                                      unsigned long long src_lifetime);
PyAPI_FUNC(int) _PyAnotaSyscall_ObserveFdIO(const char *api, const char *raw, int fd,
                                            int write);
PyAPI_FUNC(int) _PyAnotaSyscall_ObserveFdIO2(const char *api, const char *raw, int in_fd,
                                             int out_fd);
PyAPI_FUNC(Py_ssize_t) _PyAnota_Read(int fd, void *buf, size_t count,
                                     const char *api, const char *raw);
PyAPI_FUNC(Py_ssize_t) _PyAnota_Write(int fd, const void *buf, size_t count,
                                      const char *api, const char *raw);

PyAPI_FUNC(int) _PyAnotaSyscall_ObserveFopen(const char *api, const char *path,
                                             const char *mode);
PyAPI_FUNC(int) _PyAnotaSyscall_ObserveFs2(_PyAnotaFsOp op, const char *src, int src_dir_fd,
                                           const char *dst, int dst_dir_fd);



PyAPI_FUNC(PyObject *) _PyAnotaSyscall_SignalStart(PyObject *self,
                                                   PyObject *args,
                                                   PyObject *kwds);
PyAPI_FUNC(PyObject *) _PyAnotaSyscall_SignalStop(PyObject *self,
                                                  PyObject *args);

#ifdef __cplusplus
}
#endif

#endif /* !Py_ANOTA_SYSCALL_H */
