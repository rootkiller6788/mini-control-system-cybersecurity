# Makefile ！ mini-secure-remote-access-dmz
# IEC 62443-3-3 compliant ICS DMZ security module
# Course: CMU 24-677, RWTH Aachen Industrial Control Systems

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c11 -O2 -Iinclude
LDFLAGS  = -lm
AR       = ar
ARFLAGS  = rcs

SRCDIR   = src
INCDIR   = include
TESTDIR  = tests
EXAMDIR  = examples
DEMODIR  = demos
BENCHDIR = benches
BUILDDIR = build

SRCS     = $(wildcard $(SRCDIR)/*.c)
OBJS     = $(patsubst $(SRCDIR)/%.c,$(BUILDDIR)/%.o,$(SRCS))
TESTS    = $(wildcard $(TESTDIR)/*.c)
TESTBINS = $(patsubst $(TESTDIR)/%.c,$(BUILDDIR)/test_%,$(TESTS))
EXAMPLES = $(wildcard $(EXAMDIR)/*.c)
EXAMBINS = $(patsubst $(EXAMDIR)/%.c,$(BUILDDIR)/example_%,$(EXAMPLES))
DEMOS    = $(wildcard $(DEMODIR)/*.c)
DEMOBINS = $(patsubst $(DEMODIR)/%.c,$(BUILDDIR)/demo_%,$(DEMOS))
BENCHS   = $(wildcard $(BENCHDIR)/*.c)
BENCHBINS= $(patsubst $(BENCHDIR)/%.c,$(BUILDDIR)/bench_%,$(BENCHS))

LIBNAME  = libdmzsecurity.a

.PHONY: all clean test examples demos benches lib

all: lib tests examples demos benches

lib: $(BUILDDIR)/$(LIBNAME)

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

$(BUILDDIR)/%.o: $(SRCDIR)/%.c | $(BUILDDIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILDDIR)/$(LIBNAME): $(OBJS)
	$(AR) $(ARFLAGS) $@ $^

$(BUILDDIR)/test_%: $(TESTDIR)/%.c $(BUILDDIR)/$(LIBNAME) | $(BUILDDIR)
	$(CC) $(CFLAGS) $< -L$(BUILDDIR) -ldmzsecurity $(LDFLAGS) -o $@
	@echo "Running $@..."
	./$@
	@echo "  PASS"

$(BUILDDIR)/example_%: $(EXAMDIR)/%.c $(BUILDDIR)/$(LIBNAME) | $(BUILDDIR)
	$(CC) $(CFLAGS) $< -L$(BUILDDIR) -ldmzsecurity $(LDFLAGS) -o $@

$(BUILDDIR)/demo_%: $(DEMODIR)/%.c $(BUILDDIR)/$(LIBNAME) | $(BUILDDIR)
	$(CC) $(CFLAGS) $< -L$(BUILDDIR) -ldmzsecurity $(LDFLAGS) -o $@

$(BUILDDIR)/bench_%: $(BENCHDIR)/%.c $(BUILDDIR)/$(LIBNAME) | $(BUILDDIR)
	$(CC) $(CFLAGS) -O3 $< -L$(BUILDDIR) -ldmzsecurity $(LDFLAGS) -o $@

tests: $(TESTBINS)

examples: $(EXAMBINS)

demos: $(DEMOBINS)

benches: $(BENCHBINS)

run-examples: examples
	@for e in $(EXAMBINS); do echo "Running $$e..."; ./$$e; echo ""; done

run-demos: demos
	@for d in $(DEMOBINS); do echo "Running $$d..."; ./$$d; echo ""; done

run-benches: benches
	@for b in $(BENCHBINS); do echo "Running $$b..."; ./$$b; echo ""; done

clean:
	rm -rf $(BUILDDIR)

help:
	@echo "Targets:"
	@echo "  make all          ！ Build library, tests, examples, demos, benches"
	@echo "  make lib          ！ Build static library only"
	@echo "  make tests        ！ Build and run all tests"
	@echo "  make examples     ！ Build all examples"
	@echo "  make run-examples ！ Build and run all examples"
	@echo "  make demos        ！ Build all demos"
	@echo "  make benches      ！ Build all benchmarks"
	@echo "  make clean        ！ Remove build artifacts"
