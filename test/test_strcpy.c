#include <string.h>

int wmain()
{
	char buf[512];
	strcpy(buf, "fail");

	return strcmp(buf, "success");
}
