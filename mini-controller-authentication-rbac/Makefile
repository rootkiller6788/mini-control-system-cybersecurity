CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -O2 -g -Iinclude
LDFLAGS = -lm
AR = ar
ARFLAGS = rcs

SRC = src/rbac_core.c       src/auth_engine.c       src/credential_manager.c       src/session_manager.c       src/audit_logger.c       src/access_policy.c
OBJ = $(SRC:.c=.o)
LIB = librbac_auth.a

TEST_SRC = tests/test_rbac_core.c            tests/test_auth_engine.c
TEST_BIN = $(TEST_SRC:.c=)

EXAMPLE_SRC = examples/example_operator_login.c               examples/example_engineer_download.c               examples/example_emergency_override.c
EXAMPLE_BIN = $(EXAMPLE_SRC:.c=)

.PHONY: all clean test examples lib

all: lib test examples

lib: $(LIB)

$(LIB): $(OBJ)
	$(AR) $(ARFLAGS) $@ $^
	@echo "[OK] Library built"

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

tests/%: tests/%.c $(LIB)
	$(CC) $(CFLAGS) $< -L. -lrbac_auth $(LDFLAGS) -o $@

test: $(TEST_BIN)
	@for t in $(TEST_BIN); do echo "Running $$t..."; ./$$t || exit 1; done
	@echo "[OK] All tests passed"

examples/%: examples/%.c $(LIB)
	$(CC) $(CFLAGS) $< -L. -lrbac_auth $(LDFLAGS) -o $@

examples: $(EXAMPLE_BIN)
	@echo "[OK] Examples built"

clean:
	rm -f $(OBJ) $(LIB) $(TEST_BIN) $(EXAMPLE_BIN)

quick: lib
