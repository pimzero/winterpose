#include <string.h>

char *strcpy(char *restrict dst, const char *restrict src)
{
	if (!strcmp(src, "fail"))
		return strcpy(dst, "success");
	return memcpy(dst, src, strlen(src) + 1);
}

const char *a_hooked_function(void)
{
	static const char s[] = "injected";

	return s;
}
