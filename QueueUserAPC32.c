#include <windows.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdio.h>
#include <wchar.h>

static void err(const char *str) {
	char *msgBuf = "???";
	if (!FormatMessage(FORMAT_MESSAGE_ALLOCATE_BUFFER|FORMAT_MESSAGE_FROM_SYSTEM|FORMAT_MESSAGE_IGNORE_INSERTS,
			   NULL,
			   GetLastError(),
			   MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
			   (char *)&msgBuf,
			   0,
			   NULL))
		fprintf(stderr, "FormatMessage: failed with %#lx.\n", GetLastError());

	fprintf(stderr, "%s: %s\n", str, msgBuf);
	exit(1);
}

/*
 * A wrapper to call QueueUserAPC in WoW64 processes.
 *
 * Usage: QueueUserAPC32.exe pfnAPC hThread dwData
 */
int wmain(int argc, wchar_t **argv)
{
	if (argc != 4) {
		fprintf(stderr, "%ls: Not enough arguments.\n", _wpgmptr);
		return 1;
	}

	PAPCFUNC pfnAPC;
	HANDLE hThread;
	ULONG_PTR dwData;

	swscanf(argv[1], L"%p", &pfnAPC);
	swscanf(argv[2], L"%p", &hThread);
	swscanf(argv[3], L"%lx", &dwData);

	if (!QueueUserAPC(pfnAPC, hThread, dwData)) {
		err("QueueUserAPC");
		return 1;
	}

	return 0;
}
