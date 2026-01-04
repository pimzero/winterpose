path := $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))

TEST_DLL_OBJS=$(path)/inject.o
TEST_DLL=$(path)/inject.dll
TEST_DLL2_OBJS=$(path)/dll.o
TEST_DLL2=$(path)/dll.dll
TEST_BINS=$(path)/test.exe

TESTS=$(TEST_BINS:.exe=.test)

test: $(TESTS)

$(path)/test.o: CFLAGS += -fno-builtin

$(TEST_DLL): $(TEST_DLL_OBJS)

$(TEST_DLL2): $(TEST_DLL2_OBJS)

.SUFFIXES: .test

%.test: %.exe $(BIN) $(TEST_DLL) $(TEST_DLL2)
	./$(BIN) -l $(TEST_DLL) $<
	./$(BIN) -f -l $(TEST_DLL) $<
	./$(BIN) -r -l $(TEST_DLL) $<
	./$(BIN) -f -r -l $(TEST_DLL) $<

clean::
	$(RM) -r $(TEST_BINS) $(TEST_DLL) $(TEST_DLL_OBJS) $(TEST_DLL2) $(TEST_DLL2_OBJS) $(wildcard $(path)/.*.cmd)

.PHONY: test

.PRECIOUS: $(TEST_BINS) $(TEST_BINS:.exe=.o)
