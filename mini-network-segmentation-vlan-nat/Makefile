# Makefile — mini-network-segmentation-vlan-nat
# Network Segmentation, VLAN (IEEE 802.1Q), and NAT for ICS Cybersecurity

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c11 -O2 -g
LDFLAGS  = -lm
INCLUDES = -Iinclude
AR       = ar
ARFLAGS  = rcs

SRC_DIR  = src
INC_DIR  = include
TST_DIR  = tests
EXM_DIR  = examples
BLD_DIR  = build
LIB_DIR  = build/lib
BIN_DIR  = build/bin

SRCS     = $(wildcard $(SRC_DIR)/*.c)
OBJS     = $(patsubst $(SRC_DIR)/%.c,$(BLD_DIR)/%.o,$(SRCS))
LIB      = $(LIB_DIR)/libnetseg.a

.PHONY: all test examples clean library format-check

all: library test

library: $(LIB)

$(LIB): $(OBJS) | $(LIB_DIR)
	$(AR) $(ARFLAGS) $@ $^

$(BLD_DIR)/%.o: $(SRC_DIR)/%.c | $(BLD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(BLD_DIR):
	mkdir -p $(BLD_DIR)

$(LIB_DIR):
	mkdir -p $(LIB_DIR)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

test: library $(BIN_DIR)
	@echo "=== Compiling Tests ==="
	@for t in $(TST_DIR)/*.c; do \
		name=$$(basename "$$t" .c); \
		echo "  $$name"; \
		$(CC) $(CFLAGS) $(INCLUDES) "$$t" -L$(LIB_DIR) -lnetseg $(LDFLAGS) -o $(BIN_DIR)/$$name || exit 1; \
	done
	@echo "=== Running Tests ==="
	@total=0; passed=0; \
	for t in $(BIN_DIR)/test_*; do \
		if [ -x "$$t" ]; then \
			echo "Running $$(basename $$t)..."; \
			if "$$t"; then passed=$$((passed+1)); echo "  PASS"; \
			else echo "  FAIL"; fi; \
			total=$$((total+1)); \
		fi; \
	done; \
	echo "=== $$passed/$$total tests passed ==="

examples: library $(BIN_DIR)
	@for e in $(EXM_DIR)/*.c; do \
		name=$$(basename "$$e" .c); \
		echo "Compiling example $$name"; \
		$(CC) $(CFLAGS) $(INCLUDES) "$$e" -L$(LIB_DIR) -lnetseg $(LDFLAGS) -o $(BIN_DIR)/$$name; \
	done

clean:
	rm -rf $(BLD_DIR)

format-check:
	@echo "=== Safety Scan ==="
	@grep -rn "_fn[0-9]" --include="*.c" --include="*.h" . 2>/dev/null || echo "  No _fnN patterns (OK)"
	@grep -rn "_aux[0-9]" --include="*.c" --include="*.h" . 2>/dev/null || echo "  No _auxN patterns (OK)"
	@grep -rn "TODO\|FIXME\|stub\|placeholder" --include="*.c" --include="*.h" . 2>/dev/null && echo "  WARNING!" || echo "  No stubs (OK)"
	@echo "=== Line Counts ==="
	@echo -n "include/ + src/: "; find include src -name "*.h" -o -name "*.c" | xargs cat 2>/dev/null | wc -l
