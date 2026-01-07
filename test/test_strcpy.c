#include <string.h>

char buf[512];
char buf2[] = "fail";

int wmain()
{
	strcpy(buf, buf2);

	return strcmp(buf, "success");
}
