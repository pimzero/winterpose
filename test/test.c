#include <stdio.h>
#include <string.h>
#include <errno.h>

#include <windows.h>
#include <process.h>

int main(int argc, char **argv)
{
	(void) argc;

	int failed = 0;

	char buf[512];
	strcpy(buf, "fail");

	printf("test1: %s\n", buf);
	if (!strcmp(buf, "fail"))
		failed = 1;

	if (!getenv("TEST_RECURSIVE")) {
		const char *new_env[] = {
			"TEST_RECURSIVE=1",
			NULL,
		};
		intptr_t hProcess = 0;
		if ((hProcess = _spawnve(_P_NOWAIT, argv[0], (void *)argv, new_env)) == -1)
			fprintf(stderr, "_spawnv %d\n", errno);

		if (_cwait(NULL, hProcess, 0) == -1)
			fprintf(stderr, "_cwait %d\n", errno);
	}

	return failed;
}
