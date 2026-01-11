#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <windows.h>

#include "utils.h"

int log_debug_enable = 0;

static char program_invocation_name[512];

__attribute__((constructor))
static void program_invocation_name_ctor(void) {
	GetModuleFileNameA(NULL, program_invocation_name, sizeof(program_invocation_name));
}

static void vwarn_print(const char *fmt, va_list args)
{
	fprintf(stderr, "%s: ", program_invocation_name);
	vfprintf(stderr, fmt, args);
}

static void vwarnx(const char *fmt, va_list args)
{
	vwarn_print(fmt, args);
	fprintf(stderr, "\n");
}

static void vwarnw(const char *fmt, va_list args)
{
	char *msgBuf;

	vwarn_print(fmt, args);

	DWORD dw = GetLastError();

	if (FormatMessage(
			FORMAT_MESSAGE_ALLOCATE_BUFFER|FORMAT_MESSAGE_FROM_SYSTEM|FORMAT_MESSAGE_IGNORE_INSERTS,
			NULL,
			dw,
			MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
			(LPSTR) &msgBuf,
			0,
			NULL)) {
		fprintf(stderr, ": %s", msgBuf);
	} else {
		fprintf(stderr, ": GetLastError() = %ld\n", dw);
	}
}

static void vwarn(const char *fmt, va_list args)
{
	vwarn_print(fmt, args);

	fprintf(stderr, ": %s\n", strerror(errno));
}

void warnw(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);

	vwarnw(fmt, ap);

	va_end(ap);
}

void warnx(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);

	vwarnx(fmt, ap);

	va_end(ap);
}

void errx(int r, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);

	vwarnx(fmt, ap);

	va_end(ap);

	exit(r);
}

void errw(int r, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);

	vwarnw(fmt, ap);

	va_end(ap);

	exit(r);
}

void err(int r, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);

	vwarn(fmt, ap);

	va_end(ap);

	exit(r);
}

void *memchr_inv(const void *s, int c, size_t n)
{
	const char *arr = s;
	char lookup = c;
	for (size_t i = 0; i < n; i++)
		if (arr[i] != lookup)
			return (void *)&arr[i];
	return NULL;
}
