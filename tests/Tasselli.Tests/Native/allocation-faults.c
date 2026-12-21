/* Preloaded into Tasselli.Argon2Probe: makes chosen allocations of libsodium,
   and of no other library, fail with ENOMEM. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>

#ifdef __APPLE__
#include <stdlib.h>
#define REPLACE(name) replaced_##name
#define REAL(name) name
#define INTERPOSE(name)                                                       \
    __attribute__((used)) static struct {                                     \
        const void *replacement;                                              \
        const void *original;                                                 \
    } interpose_##name __attribute__((section("__DATA,__interpose"))) = {     \
        (const void *) &replaced_##name, (const void *) &name};
#else
#define REPLACE(name) name
#define REAL(name) real_##name
#define INTERPOSE(name)
static void *(*real_malloc)(size_t);
static void *(*real_mmap)(void *, size_t, int, int, int, off_t);
#endif

static atomic_int fail_matrix;
static atomic_int fail_at;
static atomic_int failed;

void tasselli_fail_matrix(int on) { atomic_store(&fail_matrix, on); }

/* The nth malloc from now on; 0 stops. */
void tasselli_fail_allocation(int nth)
{
    atomic_store(&failed, 0);
    atomic_store(&fail_at, nth);
}

int tasselli_failed(void) { return atomic_load(&failed); }

static int from_libsodium(void *caller)
{
    Dl_info info;
    return dladdr(caller, &info) != 0 && info.dli_fname != NULL
        && strstr(info.dli_fname, "libsodium") != NULL;
}

void *REPLACE(malloc)(size_t size)
{
#ifndef __APPLE__
    if (real_malloc == NULL) {
        real_malloc = (void *(*) (size_t)) dlsym(RTLD_NEXT, "malloc");
    }
#endif
    if (atomic_load(&fail_at) > 0
        && from_libsodium(__builtin_return_address(0))
        && atomic_fetch_sub(&fail_at, 1) == 1) {
        atomic_fetch_add(&failed, 1);
        errno = ENOMEM;
        return NULL;
    }
    return REAL(malloc)(size);
}
INTERPOSE(malloc)

void *REPLACE(mmap)(void *address, size_t length, int protection, int flags,
                    int file, off_t offset)
{
#ifndef __APPLE__
    if (real_mmap == NULL) {
        real_mmap = (void *(*) (void *, size_t, int, int, int, off_t))
            dlsym(RTLD_NEXT, "mmap");
    }
#endif
    if (atomic_load(&fail_matrix)
        && from_libsodium(__builtin_return_address(0))) {
        errno = ENOMEM;
        return MAP_FAILED;
    }
    return REAL(mmap)(address, length, protection, flags, file, offset);
}
INTERPOSE(mmap)
