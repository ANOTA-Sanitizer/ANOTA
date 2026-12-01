#ifndef Py_ANOTA_NATIVE_CAPABILITY_H
#define Py_ANOTA_NATIVE_CAPABILITY_H

#define ANOTA_DFSAN_CAPABILITY_SYMBOL "_anota_dfsan_capability"
#define ANOTA_DFSAN_CAPABILITY_MAGIC 0x414e4f5441444653ULL
#define ANOTA_DFSAN_CAPABILITY_VERSION 1u

struct _anota_dfsan_capability {
    unsigned long long magic;
    unsigned int version;
    unsigned int label_bits;
};

#ifndef Py_BUILD_CORE
#  ifdef __cplusplus
extern "C" {
extern
#  endif
__attribute__((weak, used, visibility("default")))
const struct _anota_dfsan_capability _anota_dfsan_capability = {
    ANOTA_DFSAN_CAPABILITY_MAGIC, ANOTA_DFSAN_CAPABILITY_VERSION, 8u
};
#  ifdef __cplusplus
}
#  endif
#endif

#endif
