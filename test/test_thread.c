#include <stdio.h>
#include <string.h>
#include <errno.h>

#include <windows.h>
#include <process.h>

#ifndef DLLEXT
#define DLLEXT ".dll"
#endif

static DWORD WINAPI my_thread(LPVOID lpParameter)
{
	(void) lpParameter;

	HMODULE module = LoadLibraryA("dll" DLLEXT);
	if (!module) {
		fprintf(stderr, "LoadLibraryA failed: %#lx.\n", GetLastError());
		return 1;
	}

	const char *(*a_hooked_function)(void) =
		(void *)GetProcAddress(module, "a_hooked_function");
	if (!a_hooked_function) {
		fprintf(stderr, "GetProcAddress failed: %lu.\n", GetLastError());
		return 1;
	}

	return strcmp(a_hooked_function(), "injected");
}

int wmain()
{
	HANDLE hThread = CreateThread(NULL, 0, my_thread, NULL, 0, 0);
	if (hThread == NULL) {
		fprintf(stderr, "CreateThread failed: %lu.\n", GetLastError());
		return 1;
	}
	if (WaitForSingleObject(hThread, 10000) == WAIT_FAILED) {
		fprintf(stderr, "WaitForSingleObject failed: %lu.\n", GetLastError());
		return 1;
	}

	DWORD exit_code;
	if (!GetExitCodeThread(hThread, &exit_code)) {
		fprintf(stderr, "GetExitCodeThread failed: %lu.\n", GetLastError());
		return 1;
	}

	return exit_code;
}
