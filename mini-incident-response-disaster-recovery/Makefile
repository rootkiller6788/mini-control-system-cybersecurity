CC = gcc
CFLAGS = -Wall -Wextra -O2 -std=c11 -Iinclude
LDFLAGS = -lm

SRC_DIR = src
INC_DIR = include
TST_DIR = tests
EXM_DIR = examples
BLD_DIR = build

SRCS = $(wildcard $(SRC_DIR)/*.c)
OBJS = $(patsubst $(SRC_DIR)/%.c,$(BLD_DIR)/%.o,$(SRCS))
TESTS = $(wildcard $(TST_DIR)/*.c)
TEST_BINS = $(patsubst $(TST_DIR)/%.c,$(BLD_DIR)/test_%,$(TESTS))
EXAMPLES = $(wildcard $(EXM_DIR)/*.c)
EXAMPLE_BINS = $(patsubst $(EXM_DIR)/%.c,$(BLD_DIR)/example_%,$(EXAMPLES))
LIB = $(BLD_DIR)/libirdr.a

.PHONY: all
all: $(LIB) examples

$(BLD_DIR):
	mkdir -p $(BLD_DIR)

$(BLD_DIR)/%.o: $(SRC_DIR)/%.c | $(BLD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJS)
	ar rcs $@ $^

.PHONY: examples
examples: $(EXAMPLE_BINS)

$(BLD_DIR)/example_%: $(EXM_DIR)/%.c $(LIB) | $(BLD_DIR)
	$(CC) $(CFLAGS) $< -L$(BLD_DIR) -lirdr $(LDFLAGS) -o $@

.PHONY: tests
tests: $(TEST_BINS)

$(BLD_DIR)/test_%: $(TST_DIR)/%.c $(LIB) | $(BLD_DIR)
	$(CC) $(CFLAGS) $< -L$(BLD_DIR) -lirdr $(LDFLAGS) -o $@

.PHONY: test
test: tests
	@passed=0; failed=0; \
	for t in $(TEST_BINS); do \
		echo "--- $$t ---"; \
		if ./$$t; then passed=$$((passed+1)); else failed=$$((failed+1)); fi; \
	done; \
	echo "$$passed passed, $$failed failed"; \
	test $$failed -eq 0

.PHONY: run-examples
run-examples: examples
	@for e in $(EXAMPLE_BINS); do echo "=== $$e ==="; ./$$e; echo; done

.PHONY: clean
clean:
	rm -rf $(BLD_DIR)

.PHONY: count
count:
	@cat $(INC_DIR)/*.h $(SRC_DIR)/*.c 2>/dev/null | wc -l

.PHONY: help
help:
	@echo "all | test | examples | clean | count | help"
