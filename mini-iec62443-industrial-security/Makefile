# Makefile for mini-iec62443-industrial-security
# IEC 62443 Industrial Automation and Control Systems Security
#
# Targets:
#   make          - build and run test suite
#   make examples - build and run examples
#   make bench    - run performance benchmarks
#   make demo     - run security dashboard demo
#   make clean    - remove build artifacts

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c99 -O2 -g
LDFLAGS  = -lm
SRC_DIR  = src
INC_DIR  = include
BUILD_DIR = build

SRCS = $(SRC_DIR)/iec62443_defs.c \
       $(SRC_DIR)/iec62443_risk.c \
       $(SRC_DIR)/iec62443_zone_conduit.c \
       $(SRC_DIR)/iec62443_crypto.c \
       $(SRC_DIR)/iec62443_access.c \
       $(SRC_DIR)/iec62443_audit.c \
       $(SRC_DIR)/iec62443_defense.c

OBJS = $(SRCS:$(SRC_DIR)/%.c=$(BUILD_DIR)/%.o)

TEST_SRC = tests/test_iec62443.c
TEST_BIN = $(BUILD_DIR)/test_iec62443

EXAMPLES = examples/example_risk_assessment \
           examples/example_zone_segmentation \
           examples/example_crypto_ics

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -c $< -o $@

$(TEST_BIN): $(OBJS) $(TEST_SRC) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -o $@ $(TEST_SRC) $(OBJS) $(LDFLAGS)

$(BUILD_DIR)/example_risk_assessment: examples/example_risk_assessment.c $(OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -o $@ $< $(OBJS) $(LDFLAGS)

$(BUILD_DIR)/example_zone_segmentation: examples/example_zone_segmentation.c $(OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -o $@ $< $(OBJS) $(LDFLAGS)

$(BUILD_DIR)/example_crypto_ics: examples/example_crypto_ics.c $(OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -o $@ $< $(OBJS) $(LDFLAGS)

.PHONY: test clean examples bench demo

test: $(TEST_BIN)
	$(TEST_BIN)

examples: $(EXAMPLES:%=$(BUILD_DIR)/%)
	@echo "=== Example: Risk Assessment ==="
	$(BUILD_DIR)/example_risk_assessment
	@echo "=== Example: Zone Segmentation ==="
	$(BUILD_DIR)/example_zone_segmentation
	@echo "=== Example: Crypto for IACS ==="
	$(BUILD_DIR)/example_crypto_ics

$(BUILD_DIR)/bench_iec62443: benches/bench_iec62443.c $(OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -o $@ $< $(OBJS) $(LDFLAGS)

bench: $(BUILD_DIR)/bench_iec62443
	$(BUILD_DIR)/bench_iec62443

$(BUILD_DIR)/demo_security_dashboard: demos/demo_security_dashboard.c $(OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -o $@ $< $(OBJS) $(LDFLAGS)

demo: $(BUILD_DIR)/demo_security_dashboard
	$(BUILD_DIR)/demo_security_dashboard

clean:
	rm -rf $(BUILD_DIR)
