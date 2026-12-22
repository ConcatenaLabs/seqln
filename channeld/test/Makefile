# Note that these actually #include everything they need, except ccan/ and bitcoin/.
# That allows for unit testing of statics, and special effects.
CHANNELD_TEST_SRC := $(wildcard channeld/test/run-*.c)
CHANNELD_TEST_OBJS := $(CHANNELD_TEST_SRC:.c=.o)
CHANNELD_TEST_PROGRAMS := $(CHANNELD_TEST_OBJS:.o=)

ALL_C_SOURCES += $(CHANNELD_TEST_SRC)
ALL_TEST_PROGRAMS += $(CHANNELD_TEST_PROGRAMS)

# run-full_channel.o and run-channel_limits.o need a special version of some
# common files!
CHANNELD_TEST_FULL_CHANNEL := channeld/test/run-full_channel channeld/test/run-channel_limits
$(filter-out $(CHANNELD_TEST_FULL_CHANNEL),$(CHANNELD_TEST_PROGRAMS)): libcommon.a

$(CHANNELD_TEST_FULL_CHANNEL):			\
	$(BITCOIN_OBJS)				\
	wire/towire.o				\
	wire/fromwire.o				\
	common/amount.o				\
	common/autodata.o			\
	common/channel_type.o			\
	common/credit_scripts.o			\
	common/daemon_conn.o			\
	common/features.o			\
	common/htlc_state.o			\
	common/htlc_trim.o			\
	common/htlc_tx.o			\
	common/initial_commit_tx.o		\
	common/key_derive.o			\
	common/msg_queue.o			\
	common/permute_tx.o			\
	common/point_lock.o			\
	common/pseudorand.o			\
	common/randbytes.o			\
	common/setup.o				\
	common/sym_channel.o			\
	common/sym_lanes.o			\
	common/sym_scripts.o			\
	common/sym_state.o			\
	common/tcov_commit_tx.o			\
	common/tcov_scripts.o			\
	common/utils.o				\
	channeld/tcov_channel.o

$(CHANNELD_TEST_OBJS): $(CHANNELD_HEADERS) $(CHANNELD_SRC) channeld/test/Makefile

check-units: $(CHANNELD_TEST_PROGRAMS:%=unittest/%)
