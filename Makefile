CC = gcc
CFLAGS = -std=c11 -O2 -Wall -Wextra -Werror -D_WIN32_WINNT=0x0601
LDFLAGS = -lpsapi

SRC = src/main.c src/pe_parser.c src/proc_mem.c
OUT = hookcheck.exe

.PHONY: all test clean

all: $(OUT)

$(OUT): $(SRC) src/pe_parser.h src/proc_mem.h
	$(CC) $(CFLAGS) $(SRC) -o $(OUT) $(LDFLAGS)

test: all
	$(CC) -std=c11 -O2 -Wall -Wextra -shared tests/hook_lib.c -o tests/hook_lib.dll -Wl,--out-implib,tests/libhook_lib.a
	$(CC) -std=c11 -O2 -Wall -Wextra tests/dummy_target.c -Ltests -lhook_lib -o tests/dummy_target.exe

clean:
	del /Q hookcheck.exe tests\hook_lib.dll tests\libhook_lib.a tests\dummy_target.exe 2>NUL || exit 0
