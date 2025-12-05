CFLAGS=-std=c99 -Wall -Wextra
CC=x86_64-w64-mingw32-cc

BIN=winterpose.exe
OBJS=winterpose.o stubs.o utils.o wine_internals.o

MAN=$(BIN:.exe=.1)
DEPS=$(OBJS:.o=.d)

all: $(BIN) $(MAN)

$(BIN): CPPFLAGS += -MMD
$(BIN): $(OBJS)

%.exe: %.o
	$(LINK.c) $^ $(LDLIBS) -o $@

%.dll:
	$(LINK.c) -shared $^ $(LDLIBS) -o $@

.scd.1:
	scdoc <$< >$@

.SUFFIXES: .1 .scd

-include $(DEPS)

clean::
	$(RM) -r $(BIN) $(MAN) $(OBJS) $(DEPS)

.PHONY: all clean

include test/build.mk
