# Note that these actually #include everything they need, except ccan/ and bitcoin/.
# That allows for unit testing of statics, and special effects.
SPECULAD_TEST_SRC := $(wildcard speculad/test/run-*.c)
SPECULAD_TEST_OBJS := $(SPECULAD_TEST_SRC:.c=.o)
SPECULAD_TEST_PROGRAMS := $(SPECULAD_TEST_OBJS:.o=)

ALL_C_SOURCES += $(SPECULAD_TEST_SRC)
ALL_TEST_PROGRAMS += $(SPECULAD_TEST_PROGRAMS)

$(SPECULAD_TEST_PROGRAMS): libcommon.a

$(SPECULAD_TEST_OBJS): $(SPECULAD_SRC) speculad/test/Makefile

check-units: $(SPECULAD_TEST_PROGRAMS:%=unittest/%)
