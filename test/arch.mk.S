#if defined(__x86_64__)

TEST_BINS32 := $(TEST_BINS:.exe=.32.exe)
TEST_DLLS32 := $(TEST_DLLS:.dll=.32.dll)

TEST_BINS += $(TEST_BINS32)
TEST_DLLS += $(TEST_DLLS32)

$(TEST_BINS32) $(TEST_DLLS32): CFLAGS += -m32
$(TEST_BINS32) $(TEST_DLLS32): CPPFLAGS += -DDLLEXT='".32.dll"'

test: export TESTOPTS += test32

#endif
