#if defined(__x86_64__)

OBJS+=stubs64.o

#elif defined(__i386__)

OBJS+=stubs32.o

#else
#error "Unsupported architecture"
#endif
