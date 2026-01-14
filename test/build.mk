path := $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))

TEST_DLLS = \
	    $(path)/dll.dll  \
	    $(path)/fuzz_inject.dll \
	    $(path)/fuzz_orig.dll \
	    $(path)/inject.dll \

TEST_BINS = \
	    $(path)/fork.exe \
	    $(path)/fuzz_test.exe \
	    $(path)/test_strcpy.exe \
	    $(path)/test_thread.exe \

include $(path)/arch.mk.s

test: test/all
	BIN="$(BIN)" TEST_PATH="$(path)" python "$(path)/tests.py"

test/all: $(BIN) $(TEST_BINS) $(TEST_DLLS)

$(path)/huge.c: # FORCE
	for i in $$(seq 10000); do echo "int a_func_$$i(void) { return $$i; }"; done >$@

$(path)/fuzz_test.c: $(path)/fuzz.py
	cd $(path) && python ./fuzz.py

$(path)/fuzz_inject.c $(path)/fuzz_orig.c: $(path)/fuzz_test.c

# Make sure that there is enough space for the patching the jmp_abs
$(path)/fuzz_orig.dll $(path)/fuzz_orig.32.dll: CFLAGS += -falign-functions=16

$(path)/fuzz_test.exe: LDLIBS=-L$(path) -lfuzz_orig
$(path)/fuzz_test.exe: $(path)/fuzz_orig.dll

$(path)/fuzz_test.32.exe: LDLIBS=-L$(path) -lfuzz_orig.32
$(path)/fuzz_test.32.exe: $(path)/fuzz_orig.32.dll

$(TEST_BINS:.exe=.o) $(TEST_DLLS:.dll=.o): CFLAGS += -fno-builtin

clean::
	$(RM) -r $(TEST_BINS) $(TEST_BINS:.exe=.o) $(TEST_DLLS) $(TEST_DLLS:.dll=.o) $(wildcard $(path)/.*.cmd)

.PHONY: test test/all

.PRECIOUS: $(TEST_BINS:.exe=.o) $(TEST_DLLS:.dll=.o)
