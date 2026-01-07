#ifndef UTILS_H
#define UTILS_H

#include <stddef.h>

void errx(int r, const char *fmt, ...) __attribute__ ((noreturn, format(printf, 2, 3)));
void errw(int r, const char *fmt, ...) __attribute__ ((noreturn, format(printf, 2, 3)));
void err(int r, const char *fmt, ...) __attribute__ ((noreturn, format(printf, 2, 3)));

void warnx(const char *fmt, ...) __attribute__ ((format(printf, 1, 2)));
void warnw(const char *fmt, ...) __attribute__ ((format(printf, 1, 2)));

static inline void _skip_args(int unused, ...) { (void) unused; }

#define log_debug_common(F, ...) do { if (log_debug_enable) F(__VA_ARGS__); else _skip_args(0, __VA_ARGS__);  } while (0)

#define log_debugx(...) log_debug_common(warnx, __VA_ARGS__)
#define log_debugw(...) log_debug_common(warnw, __VA_ARGS__)

extern int log_debug_enable;

void *memchr_inv(const void *s, int c, size_t n);

#define xmalloc(Size) (malloc(Size) ?: (err(1, "%s: malloc", __func__), NULL))
#define xcalloc(N, Size) (calloc(N, Size) ?: (err(1, "%s: calloc", __func__), NULL))
#define xrealloc(Ptr, Size) (realloc(Ptr, Size) ?: (err(1, "%s: realloc", __func__), NULL))
#define xstrdup(Str) (strdup(Str) ?: (err(1, "%s: strdup", __func__), NULL))

#define ARRSZE(X) (sizeof(X) / sizeof(*(X)))

#ifdef __x86_64__
#define _PRIu_ptrdiff_t "llx"
#define _PRIu_size_t "llu"
#define _PRIu_SIZE_T "llu"
#else
#define _PRIu_ptrdiff_t "x"
#define _PRIu_size_t "u"
#define _PRIu_SIZE_T "lu"
#endif

#define PRIu(Type) _PRIu_##Type
#define PRIx(Type) _PRIx_##Type

#endif
