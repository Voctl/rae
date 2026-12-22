CC ?= cc
CFLAGS ?= -O2 -g
WARN = -std=c11 -Wall -Wextra -Wpedantic -Werror
SRCS = src/main.c src/util.c src/lex.c src/parse.c src/encode.c src/elf.c
LIB_SRCS = src/util.c src/lex.c src/parse.c src/encode.c src/elf.c
OBJS = $(SRCS:.c=.o)

all: rae

rae: $(OBJS)
	$(CC) $(CFLAGS) $(WARN) -o $@ $(OBJS)

src/%.o: src/%.c src/rae.h
	$(CC) $(CFLAGS) $(WARN) -Isrc -c $< -o $@

tests/run_tests: tests/run_tests.c tests/testutil.h $(LIB_SRCS) src/rae.h
	$(CC) $(CFLAGS) $(WARN) -Isrc -o $@ tests/run_tests.c $(LIB_SRCS)

tests/fuzz: tests/fuzz.c tests/testutil.h $(LIB_SRCS) src/rae.h
	$(CC) $(CFLAGS) $(WARN) -Isrc -o $@ tests/fuzz.c $(LIB_SRCS)

test: rae tests/run_tests
	./tests/run_tests ./rae

fuzz: rae tests/fuzz
	./tests/fuzz ./rae

sanitize:
	clang $(WARN) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Isrc -o rae-asan $(SRCS)
	clang $(WARN) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Isrc -o tests/run_tests tests/run_tests.c $(LIB_SRCS)
	clang $(WARN) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Isrc -o tests/fuzz tests/fuzz.c $(LIB_SRCS)
	./tests/run_tests ./rae-asan
	./tests/fuzz ./rae-asan

clean:
	rm -f rae rae-asan src/*.o tests/run_tests tests/fuzz
	rm -rf tests/tmp

.PHONY: all test fuzz sanitize clean
