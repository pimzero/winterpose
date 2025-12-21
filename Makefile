CFLAGS=-std=c99 -Wall -Wextra
CC=x86_64-w64-mingw32-cc

BIN=winterpose.exe
OBJS=winterpose.o stubs.o utils.o wine_internals.o

OBJS_DEBUG=debug.o
ifdef DEBUG
OBJS+=$(OBJS_DEBUG)
else
OBJS-notbuilt+=$(OBJS_DEBUG)
endif

MAN=$(BIN:.exe=.1)
DEPS=$(OBJS:.o=.d)

all: $(BIN) $(MAN)

$(BIN): $(OBJS)

$(OBJS): CPPFLAGS += -MMD
winterpose.o: CPPFLAGS += -DDEBUG=$(DEBUG)

include test/build.mk

clean::
	$(RM) -r $(BIN) $(MAN) $(OBJS) $(DEPS) $(OBJS-notbuilt) $(OBJS-notbuilt:.o=.d) $(wildcard .*.cmd)

.PHONY: all clean

# Build helpers
.scd.1:
	scdoc <$< >$@

.SUFFIXES: .1 .scd

-include $(DEPS)

^!FORCE = $(filter-out FORCE,$^)
?!FORCE = $(filter-out FORCE,$?)

%.o: %.c FORCE
	$(call if_changed,$(COMPILE.c) $(OUTPUT_OPTION) $<)

%.exe: %.o FORCE
	$(call if_changed,$(LINK.c) $(^!FORCE) $(LDLIBS) -o $@)

%.dll: FORCE
	$(call if_changed,$(LINK.c) -shared $(^!FORCE) $(LDLIBS) -o $@)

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
