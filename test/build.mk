path := $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))

TEST_DLL_OBJS=$(path)/inject.o
TEST_DLL=$(path)/inject.dll
TEST_BINS=$(path)/test.exe

test: $(BIN) $(TEST_BINS) $(TEST_DLL)
	for i in $(TEST_BINS); do ./$(BIN) -l $(TEST_DLL) $$i ; done

$(TEST_BINS): CFLAGS += -fno-builtin
$(TEST_BINS):

$(TEST_DLL): $(TEST_DLL_OBJS)

clean::
	$(RM) -r $(TEST_BINS) $(TEST_DLL) $(TEST_DLL_OBJS) $(wildcard $(path)/.*.cmd)

.PHONY: test
