CFLAGS=-std=c99 -Wall -Wextra
CC=$(if $(filter -m32,$(CFLAGS)),i686-w64-mingw32-cc,x86_64-w64-mingw32-cc)
LDFLAGS=-municode

BIN=winterpose.exe
OBJS=winterpose.o utils.o rbtree.o winhelpers.o pe.o

MAN=$(BIN:.exe=.1)

all: $(BIN) $(MAN)

include arch.mk.s

$(BIN): private LDLIBS=-lshlwapi
$(BIN): $(OBJS)

$(OBJS): CPPFLAGS += -MMD

include test/build.mk

clean::
	$(RM) -r $(BIN) $(MAN) $(OBJS) $(DEPS) $(wildcard .*.cmd)

.PHONY: all clean

# Build helpers
.scd.1:
	scdoc <$< >$@

.SUFFIXES: .1 .scd

DEPS += $(OBJS:.o=.d)
-include $(DEPS)

^!FORCE = $(filter-out FORCE,$^)
?!FORCE = $(filter-out FORCE,$?)

%.o: %.c FORCE
	$(call if_changed,$(COMPILE.c) $(OUTPUT_OPTION) $<)

# For testing: Same as above, so test/ can build 32b and 64b tests binaries
%.32.o: %.c FORCE
	$(call if_changed,$(COMPILE.c) $(OUTPUT_OPTION) $<)

%.o: %.S FORCE
	$(call if_changed,$(COMPILE.S) $(OUTPUT_OPTION) $<)

%.s: %.S FORCE
	$(call if_changed,$(PREPROCESS.S) -P -traditional-cpp $(CFLAGS) $< >$@)

%.exe: %.o FORCE
	$(call if_changed,$(LINK.o) $(filter %.o,$(^!FORCE)) $(LDLIBS) -o $@)

%.dll: %.o FORCE
	$(call if_changed,$(LINK.o) -shared $(filter %.o,$(^!FORCE)) $(LDLIBS) -o $@)

# Provide a "if_changed" function à la Kbuild.
empty :=
space := $(empty) $(empty)

_escape_spaces = $(subst $(space),_,$(strip $1))
_cmp_strings = $(filter-out x$(call _escape_spaces,$1),x$(call _escape_spaces,$2))

_savedcmd = $(dir $@)/.$(notdir $@).cmd

define if_changed
	$(if $(filter FORCE,$?),,$(error missing FORCE prereq))\
	$(if $(?!FORCE)$(call _cmp_strings,$1,$(file <$(_savedcmd))),
		$1 $(file >$(_savedcmd),$1),
		)
endef

FORCE:

.PHONY: FORCE
