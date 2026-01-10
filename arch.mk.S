#if defined(__x86_64__)

OBJS+=stubs64.o stubs32.o

QueueUserAPC32.exe: CFLAGS += -m32
QueueUserAPC32.exe: QueueUserAPC32.o FORCE

$(BIN): QueueUserAPC32.exe

clean::
	$(RM) QueueUserAPC32.exe QueueUserAPC32.o

#elif defined(__i386__)

OBJS+=stubs32.o

#else
#error "Unsupported architecture"
#endif
