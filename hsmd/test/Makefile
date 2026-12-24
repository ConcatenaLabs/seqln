HSMD_TEST_SRC := $(wildcard hsmd/test/run-*.c)
HSMD_TEST_OBJS := $(HSMD_TEST_SRC:.c=.o)
HSMD_TEST_PROGRAMS := $(HSMD_TEST_OBJS:.o=)

ALL_C_SOURCES += $(HSMD_TEST_SRC)
ALL_TEST_PROGRAMS += $(HSMD_TEST_PROGRAMS)

$(HSMD_TEST_PROGRAMS): hsmd/hsmd_wiregen.o hsmd/hsm_utxo.o hsmd/libhsmd.o libcommon.a
$(HSMD_TEST_OBJS): $(HSMD_HEADERS) $(HSMD_SRC) hsmd/test/Makefile

check-units: $(HSMD_TEST_PROGRAMS:%=unittest/%)
