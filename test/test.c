#include <stdio.h>
#include <string.h>
#include <errno.h>

#include <windows.h>
#include <process.h>

static int kind_recursive;

static DWORD WINAPI my_thread(LPVOID lpParameter)
{
	(void) lpParameter;
	HMODULE module = LoadLibraryA("dll.dll");
	const char *(*a_hooked_function)(void) =
		(void *)GetProcAddress(module, "a_hooked_function");
	printf("test2%s: %s\n", kind_recursive ? "rec" : "", a_hooked_function());

	return 0;
}

int wmain(int argc, wchar_t **argv)
{
	(void) argc;

	kind_recursive = !!getenv("TEST_RECURSIVE");

	int failed = 0;

	char buf[512];
	strcpy(buf, "fail");

	printf("test1%s: %s\n", kind_recursive ? "rec" : "", buf);
	if (!strcmp(buf, "fail"))
		failed = 1;

	HANDLE hThread = CreateThread(NULL, 0, my_thread, NULL, 0, 0);
	WaitForSingleObject(hThread, INFINITE);

	if (!kind_recursive) {
		const wchar_t *new_env[] = {
			L"TEST_RECURSIVE=1",
			NULL,
		};
		intptr_t hProcess = 0;
		if ((hProcess = _wspawnve(_P_NOWAIT, argv[0], (void *)argv, new_env)) == -1) {
			fprintf(stderr, "_spawnv %s\n", strerror(errno));
			fwprintf(stderr, L"cmd: %s\n", argv[0]);
		}

		if (_cwait(NULL, hProcess, 0) == -1)
			fprintf(stderr, "_cwait %d\n", errno);
	}

	return failed;
}
