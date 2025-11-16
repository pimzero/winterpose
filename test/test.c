#include <stdio.h>
#include <string.h>

#include <windows.h>

int main()
{
	int failed = 0;

	char buf[512];
	strcpy(buf, "fail");

	printf("test1: %s\n", buf);
	if (!strcmp(buf, "fail"))
		failed = 1;

	return failed;
}
