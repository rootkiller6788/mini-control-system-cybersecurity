# Makefile for mini-security-monitoring-siem-soc
# SIEM & SOC for Industrial Control Systems
#
# Targets:
#   make          - build all examples
#   make test     - build and run test suite
#   make clean    - remove build artifacts

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c99 -O2 -g
LDFLAGS  = -lm
SRC_DIR  = src
INC_DIR  = include
BUILD_DIR = build

SRCS = $(SRC_DIR)/siem_defs.c \
       $(SRC_DIR)/log_collector.c \
       $(SRC_DIR)/correlation_engine.c \
       $(SRC_DIR)/alert_manager.c \
       $(SRC_DIR)/incident_response.c \
       $(SRC_DIR)/threat_intel.c \
       $(SRC_DIR)/soc_metrics.c

OBJS = $(SRCS:$(SRC_DIR)/%.c=$(BUILD_DIR)/%.o)

EXEEXT = .exe
TEST_SRC = tests/test_siem.c
TEST_BIN = $(BUILD_DIR)/test_siem$(EXEEXT)

EX1_BIN = $(BUILD_DIR)/example_bruteforce_detection$(EXEEXT)
EX2_BIN = $(BUILD_DIR)/example_plc_unauthorized$(EXEEXT)
EX3_BIN = $(BUILD_DIR)/example_incident_playbook$(EXEEXT)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -c $< -o $@

$(TEST_BIN): $(OBJS) $(TEST_SRC) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -o $@ $(TEST_SRC) $(OBJS) $(LDFLAGS)

$(EX1_BIN): examples/example_bruteforce_detection.c $(OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -o $@ $< $(OBJS) $(LDFLAGS)

$(EX2_BIN): examples/example_plc_unauthorized.c $(OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -o $@ $< $(OBJS) $(LDFLAGS)

$(EX3_BIN): examples/example_incident_playbook.c $(OBJS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(INC_DIR) -o $@ $< $(OBJS) $(LDFLAGS)

.PHONY: test clean examples all

all: $(TEST_BIN) examples

test: $(TEST_BIN)
	$(TEST_BIN)

examples: $(EX1_BIN) $(EX2_BIN) $(EX3_BIN)
	@echo "=== Example 1: Brute-Force Detection ==="
	$(EX1_BIN)
	@echo ""
	@echo "=== Example 2: PLC Unauthorized Access ==="
	$(EX2_BIN)
	@echo ""
	@echo "=== Example 3: Incident Response Playbook ==="
	$(EX3_BIN)

clean:
	rm -rf $(BUILD_DIR)
