@echo off
setlocal
echo [*] Building hookcheck.exe...
gcc -std=c11 -O2 -Wall -Wextra -Werror -D_WIN32_WINNT=0x0601 src/main.c src/pe_parser.c src/proc_mem.c -o hookcheck.exe -lpsapi
if %ERRORLEVEL% neq 0 (
    echo [!] Build failed.
    exit /b %ERRORLEVEL%
)
echo [+] Built hookcheck.exe successfully.
