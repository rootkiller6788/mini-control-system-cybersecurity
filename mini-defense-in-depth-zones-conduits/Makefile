# Makefile for mini-defense-in-depth-zones-conduits
# IEC 62443 Defense-in-Depth with Zones and Conduits

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c11 -O2 -g -Iinclude
LDFLAGS  = -lm

SRC_DIR  = src
INC_DIR  = include
TEST_DIR = tests
EXAM_DIR = examples
BUILD_DIR = build

C_SRCS = $(SRC_DIR)/security_zone.c $(SRC_DIR)/security_conduit.c \
         $(SRC_DIR)/risk_assessment.c $(SRC_DIR)/defense_depth.c \
         $(SRC_DIR)/zone_conduit_model.c $(SRC_DIR)/ics_security_standard.c

.PHONY: all test examples clean check quick

all: quick

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

test: $(BUILD_DIR)
	$(CC) $(CFLAGS) $(C_SRCS) $(TEST_DIR)/test_all.c $(LDFLAGS) -o $(BUILD_DIR)/test_all
	./$(BUILD_DIR)/test_all

examples: $(BUILD_DIR)
	$(CC) $(CFLAGS) $(C_SRCS) $(EXAM_DIR)/water_treatment_plant.c $(LDFLAGS) -o $(BUILD_DIR)/water_treatment_plant
	$(CC) $(CFLAGS) $(C_SRCS) $(EXAM_DIR)/power_substation.c $(LDFLAGS) -o $(BUILD_DIR)/power_substation
	$(CC) $(CFLAGS) $(C_SRCS) $(EXAM_DIR)/chemical_plant.c $(LDFLAGS) -o $(BUILD_DIR)/chemical_plant

quick: $(BUILD_DIR)
	$(CC) $(CFLAGS) $(C_SRCS) $(TEST_DIR)/test_all.c $(LDFLAGS) -o $(BUILD_DIR)/test_all
	./$(BUILD_DIR)/test_all

clean:
	rm -rf $(BUILD_DIR)

check:
	@echo "include/ lines:" $$(cat include/*.h | wc -l)
	@echo "src/ (C) lines:" $$(cat src/*.c | wc -l)
	@echo "src/ (Lean) lines:" $$(cat src/*.lean | wc -l)
	@echo "Total (include+src):" $$(cat include/*.h src/*.c src/*.lean | wc -l)
