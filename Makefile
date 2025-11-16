CFLAGS=-std=c99 -Wall -Wextra
CC=x86_64-w64-mingw32-cc

BIN=winterpose.exe
MAN=$(BIN:.exe=.1)
OBJS=winterpose.o stubs.o utils.o wine_internals.o
DEPS=$(OBJS:.o=.d)

TEST_DLL_OBJS=test/inject.o
TEST_DLL=test/inject.dll
TEST_BINS=test/test.exe

all: $(BIN) $(MAN)

$(BIN): CPPFLAGS += -MMD
$(BIN): $(OBJS)

test: $(BIN) $(TEST_BINS) $(TEST_DLL)
	for i in $(TEST_BINS); do ./$(BIN) -l $(TEST_DLL) $$i ; done

$(TEST_BINS): CFLAGS += -fno-builtin
$(TEST_BINS):

$(TEST_DLL): $(TEST_DLL_OBJS)

%.exe: %.o
	$(LINK.c) $^ $(LDLIBS) -o $@

%.dll:
	$(LINK.c) -shared $^ $(LDLIBS) -o $@

.scd.1:
	scdoc <$< >$@

.SUFFIXES: .1 .scd

-include $(DEPS)

clean:
	$(RM) -r $(BIN) $(MAN) $(OBJS) $(DEPS) \
		$(TEST_BINS) $(TEST_DLL) $(TEST_DLL_OBJS)

.PHONY: all test clean
