#include <stdio.h>
#include <string.h>
#include <errno.h>

#include <windows.h>
#include <process.h>

int wmain(int argc, const wchar_t **argv)
{
	(void) argc;
	intptr_t hProcess = 0;
	if ((hProcess = _wspawnv(_P_NOWAIT, argv[1], argv + 1)) == -1) {
		fprintf(stderr, "_wspawnv: %s\n", strerror(errno));
		return 1;
	}

	int termstat;
	if (_cwait(&termstat, hProcess, 0) == -1) {
		fprintf(stderr, "_cwait: %s\n", strerror(errno));
		return 1;
	}

	return termstat;
}
