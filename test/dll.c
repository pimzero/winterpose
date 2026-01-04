const char *a_hooked_function(void);

const char *a_hooked_function(void)
{
	static const char s[] = "original";

	return s;
}
