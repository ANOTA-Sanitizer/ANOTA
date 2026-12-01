#include "Python.h"
#include "anota_label.h"
#include "pycore_anota_label.h"
#include "anota_report.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static int fault_sites = 0;
static Py_ssize_t fault_skip = 0;
static Py_ssize_t fault_count = 0;
static Py_ssize_t fault_hits = 0;

int
_PyAnotaLabel_FaultInjected(int site)
{
    if ((fault_sites & site) == 0 || fault_count == 0) {
        return 0;
    }
    if (fault_skip > 0) {
        fault_skip--;
        return 0;
    }
    fault_count--;
    fault_hits++;
    return 1;
}

Py_ssize_t
_PyAnotaLabel_TestFailAllocations(int sites, Py_ssize_t skip, Py_ssize_t count)
{
    if (count >= 0) {
        fault_sites = count > 0 ? sites : 0;
        fault_skip = skip > 0 ? skip : 0;
        fault_count = count;
    }
    return fault_hits;
}

void
_PyAnota_NewLifetime(PyObject *op)
{
    if (op != NULL) {
        _PyAnotaLabel_NewLifetime(op);
    }
}

void
_PyAnota_RetireLifetime(void *op)
{
    if (op != NULL) {
        _PyAnotaLabel_Retire(op);
    }
}

#ifdef ANOTA_LABEL_SIDE_TABLE

typedef _PyAnotaLabelEntry label_entry;

#define MIN_CAPACITY_BITS 10
#define NOT_FOUND ((size_t)-1)

_PyAnotaLabelTableState _PyAnotaLabel_State = {0, NULL, 0};

#define LIVE (_PyAnotaLabel_State.live)
#define ENTRIES (_PyAnotaLabel_State.entries)
#define BITS (_PyAnotaLabel_State.bits)
#define CAPACITY (ENTRIES ? (size_t)1 << BITS : (size_t)0)

static uint64_t next_generation = 1;
static Py_ssize_t high_water = 0;
static Py_ssize_t storage_failures = 0;

static size_t
find_slot(uintptr_t key)
{
    size_t mask, i;
    if (ENTRIES == NULL || key == 0) {
        return NOT_FOUND;
    }
    mask = CAPACITY - 1;
    i = _PyAnotaLabel_HomeSlot(key, BITS);
    for (;;) {
        uintptr_t k = ENTRIES[i].key;
        if (k == key) {
            return i;
        }
        if (k == 0) {
            return NOT_FOUND;
        }
        i = (i + 1) & mask;
    }
}

static void
place(label_entry *table, unsigned int bits, const label_entry *e)
{
    size_t mask = ((size_t)1 << bits) - 1;
    size_t i = _PyAnotaLabel_HomeSlot(e->key, bits);
    while (table[i].key != 0) {
        i = (i + 1) & mask;
    }
    table[i] = *e;
}

static int
grow_to(Py_ssize_t needed)
{
    unsigned int bits = ENTRIES ? BITS : MIN_CAPACITY_BITS;
    size_t cap = (size_t)1 << bits;
    size_t old_cap = CAPACITY;
    label_entry *table;

    while ((size_t)needed > cap / 2) {
        if (bits >= sizeof(size_t) * 8 - 2 ||
            cap > SIZE_MAX / 2 / sizeof(label_entry)) {
            return -1;
        }
        bits++;
        cap <<= 1;
    }
    if (cap == old_cap) {
        return 0;
    }
    table = _PyAnotaLabel_FaultInjected(_PyAnotaLabel_FAULT_TABLE) ? NULL :
        (label_entry *)calloc(cap, sizeof(label_entry));
    if (table == NULL) {
        return -1;
    }
    for (size_t i = 0; i < old_cap; i++) {
        if (ENTRIES[i].key != 0) {
            place(table, bits, &ENTRIES[i]);
        }
    }
    free(ENTRIES);
    ENTRIES = table;
    BITS = bits;
    return 0;
}

static int
reserve(Py_ssize_t extra)
{
    Py_ssize_t needed = LIVE + extra;
    if (ENTRIES != NULL && (size_t)needed <= CAPACITY / 2) {
        return 0;
    }
    return grow_to(needed);
}

static void
storage_failure(void)
{
    storage_failures++;
    if (storage_failures <= 32 || storage_failures % 1000 == 0) {
        _PyAnotaReport report = {
            .kind = ANOTA_KIND_TAINT,
            .op = "label-store",
            .detail = "label side table could not grow",
            .message = "the label side table could not grow; a taint label "
                       "was not recorded",
        };
        _PyAnotaReport_Incomplete(&report);
    }
}

static void
insert_new(uintptr_t key, Py_ssize_t label, uint64_t generation)
{
    label_entry e = {key, label, generation};
    place(ENTRIES, BITS, &e);
    LIVE++;
    if (LIVE > high_water) {
        high_water = LIVE;
    }
}

static void
delete_at(size_t i)
{
    size_t mask = CAPACITY - 1;
    size_t j = i;
    for (;;) {
        size_t h;
        j = (j + 1) & mask;
        if (ENTRIES[j].key == 0) {
            break;
        }
        h = _PyAnotaLabel_HomeSlot(ENTRIES[j].key, BITS);
        if (j > i ? (h <= i || h > j) : (h <= i && h > j)) {
            ENTRIES[i] = ENTRIES[j];
            i = j;
        }
    }
    ENTRIES[i].key = 0;
    ENTRIES[i].label = 0;
    ENTRIES[i].generation = 0;
    LIVE--;
}

Py_ssize_t
_PyAnotaLabelTable_Get(const void *addr)
{
    size_t i = find_slot((uintptr_t)addr);
    return i == NOT_FOUND ? 0 : ENTRIES[i].label;
}

int
_PyAnotaLabelTable_Set(const void *addr, Py_ssize_t label)
{
    uintptr_t key = (uintptr_t)addr;
    size_t i;

    if (label == 0) {
        _PyAnotaLabelTable_Erase(addr);
        return 0;
    }
    if (key == 0) {
        PyErr_SetString(PyExc_SystemError, "ANOTA label for a NULL object");
        return -1;
    }
    i = find_slot(key);
    if (i != NOT_FOUND) {
        ENTRIES[i].label = label;
        return 0;
    }
    if (reserve(1) < 0) {
        storage_failure();
        PyErr_NoMemory();
        return -1;
    }
    insert_new(key, label, next_generation++);
    return 0;
}

void
_PyAnotaLabelTable_Erase(const void *addr)
{
    size_t i;
    if (LIVE == 0) {
        return;
    }
    i = find_slot((uintptr_t)addr);
    if (i != NOT_FOUND) {
        delete_at(i);
    }
}

int
_PyAnotaLabelTable_PrepareMove(const void *addr, _PyAnotaLabelToken *token)
{
    size_t i = find_slot((uintptr_t)addr);
    token->label = 0;
    token->generation = 0;
    if (i == NOT_FOUND) {
        return 0;
    }
    token->label = ENTRIES[i].label;
    token->generation = ENTRIES[i].generation;
    if (reserve(1) < 0) {
        storage_failure();
        PyErr_NoMemory();
        return -1;
    }
    return 0;
}

void
_PyAnotaLabelTable_CommitMove(const void *old_addr, const void *new_addr,
                              const _PyAnotaLabelToken *token)
{
    size_t i;

    if (token->label != 0) {
        i = find_slot((uintptr_t)old_addr);
        if (i != NOT_FOUND && ENTRIES[i].generation == token->generation) {
            if (old_addr == new_addr) {
                return;
            }
            delete_at(i);
        }
    }
    i = find_slot((uintptr_t)new_addr);
    if (i != NOT_FOUND) {
        delete_at(i);
    }
    if (token->label != 0) {
        if (reserve(1) < 0) {
            storage_failure();
            return;
        }
        insert_new((uintptr_t)new_addr, token->label, token->generation);
    }
}

static void
drop_table(void)
{
    LIVE = 0;
    free(ENTRIES);
    ENTRIES = NULL;
    BITS = 0;
}

void
_PyAnotaLabel_ClearAll(void)
{
    drop_table();
}

void
_PyAnotaLabel_Sweep(int (*keep)(Py_ssize_t label))
{
    for (size_t i = 0; i < CAPACITY && LIVE > 0; i++) {
        while (ENTRIES[i].key != 0 && !keep(ENTRIES[i].label)) {
            delete_at(i);
        }
    }
    if (LIVE == 0) {
        drop_table();
    }
}

void
_PyAnotaLabel_Fini(void)
{
    drop_table();
}

Py_ssize_t
_PyAnotaLabel_DebugLookup(const void *addr)
{
    return LIVE ? _PyAnotaLabelTable_Get(addr) : 0;
}

Py_ssize_t
_PyAnotaLabel_DebugCount(void)
{
    return LIVE;
}

int
_PyAnotaLabel_DebugStats(Py_ssize_t *live, Py_ssize_t *slots,
                         Py_ssize_t *peak, Py_ssize_t *failures)
{
    *live = LIVE;
    *slots = (Py_ssize_t)CAPACITY;
    *peak = high_water;
    *failures = storage_failures;
    return 1;
}

#else

Py_ssize_t
_PyAnotaLabel_DebugLookup(const void *addr)
{
    (void)addr;
    return -1;
}

Py_ssize_t
_PyAnotaLabel_DebugCount(void)
{
    return -1;
}

int
_PyAnotaLabel_DebugStats(Py_ssize_t *live, Py_ssize_t *slots,
                         Py_ssize_t *peak, Py_ssize_t *failures)
{
    *live = *slots = *peak = *failures = -1;
    return 0;
}

void
_PyAnotaLabel_ClearAll(void)
{
}

void
_PyAnotaLabel_Sweep(int (*keep)(Py_ssize_t label))
{
    (void)keep;
}


void
_PyAnotaLabel_Fini(void)
{
}

#endif
