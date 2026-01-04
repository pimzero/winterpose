path := $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))

TEST_DLLS=$(path)/inject.dll $(path)/dll.dll
TEST_BINS=$(path)/test_strcpy.exe $(path)/test_thread.exe $(path)/fork.exe

test: $(BIN) $(TEST_BINS) $(TEST_DLLS)
	BIN="$(BIN)" TEST_PATH="$(path)" python "$(path)/tests.py"

$(TEST_BINS:.exe=.o) $(TEST_DLLS:.dll=.o): CFLAGS += -fno-builtin

$(path)/inject.dll: $(path)/inject.o
$(path)/dll.dll: $(path)/dll.o

clean::
	$(RM) -r $(TEST_BINS) $(TEST_BINS:.exe=.o) $(TEST_DLLS) $(TEST_DLLS:.dll=.o) $(wildcard $(path)/.*.cmd)

.PHONY: test

.PRECIOUS: $(TEST_BINS:.exe=.o)
