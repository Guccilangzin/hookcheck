# hookcheck

Read-only Windows x64 (`PE32+`) CLI tool written in pure **C11** (zero external dependencies) for detecting **Inline Hooks** and **IAT Hooks** in running processes.

## Features

- **Inline Hook Detection:** Maps clean DLL images from disk, parses their `PE32+` Export Directory (skipping forwarded exports and non-executable data symbols), and compares the first 16 bytes of each exported function against process RAM via `ReadProcessMemory`.
- **Trampoline Classification & Target Resolution:** Automatically identifies common x64 hook stubs (`E9` rel32 JMP, `EB` rel8 JMP, `FF 25` RIP-indirect JMP, `48 B8 ... FF E0` `mov rax; jmp rax`, `49 BB ... 41 FF E3`, `68 ... C3` `push; ret`, or generic patches) and resolves the destination to `module+0xOFFSET` or `<unbacked 0xADDR>`.
- **IAT Hook Detection (`--iat`):** Parses the target executable's Import Directory in memory and verifies that every IAT slot resolves inside its expected loaded DLL (accounting for Windows API-sets and system DLL forwarding).
- **Table & JSON Output:** Human-readable aligned tables by default, or structured `--json` output for scripting and pipelines.
- **100% Read-Only:** Opens target processes strictly with `PROCESS_VM_READ | PROCESS_QUERY_INFORMATION`.

## Build

Requires MinGW-w64 `gcc` (C11, x64):

```bat
build.bat
```

Or with `make`:

```sh
make
make test   # also builds tests/hook_lib.dll and tests/dummy_target.exe
```

Manual `gcc` command:

```sh
gcc -std=c11 -O2 -Wall -Wextra -Werror -D_WIN32_WINNT=0x0601 src/main.c src/pe_parser.c src/proc_mem.c -o hookcheck.exe -lpsapi
```

## Usage

```text
hookcheck.exe --pid <PID> [options]

Options:
  --pid <PID>             Target process ID (required)
  --modules <m1,m2,...>   Comma-separated DLLs for inline scan
                          (default: ntdll.dll,kernel32.dll)
  --iat                   Scan main executable Import Address Table
  --all                   Include CLEAN entries in output
  --json                  Emit structured JSON output
  -h, --help              Show help message
```

## Example Output

### Scanning the included test harness (`tests/dummy_target.exe`)

```text
$ hookcheck.exe --pid 17400 --modules hook_lib.dll --iat
[target] dummy_target.exe (PID 17400, x64)

[inline hooks]
  STATUS  MODULE           FUNCTION                   RVA        DISK BYTES          MEMORY BYTES        TYPE               TARGET
  ------  ------           --------                   ---        ----------          ------------        ----               ------
  HOOKED  hook_lib.dll     TargetFuncInline           0x00001420 48 83 EC 18 8D 41   48 B8 D0 14 9D 32   INLINE_MOV_RAX_JMP dummy_target.exe+0x14D0

[iat hooks] (dummy_target.exe)
  STATUS   IMPORT DLL           FUNCTION                     IAT SLOT           RESOLVED TARGET
  ------   ----------           --------                     --------           ---------------
  IAT_HOOK hook_lib.dll         TargetFuncIat                0x00007FF6329D8438 dummy_target.exe+0x14E0

[summary] 3 exports checked | 1 inline hooks | 45 IAT entries checked | 1 IAT hooks
```

### JSON Output (`--json`)

```json
{
  "target": { "pid": 17400, "name": "dummy_target.exe", "arch": "x64" },
  "inline_findings": [
    {
      "status": "HOOKED",
      "module": "hook_lib.dll",
      "function": "TargetFuncInline",
      "rva": "0x00001420",
      "va": "0x00007FFE93761420",
      "type": "INLINE_MOV_RAX_JMP",
      "disk_bytes": "48 83 EC 18 8D 41 0D C1 E1 02 89 44 24 0C 8B 44",
      "mem_bytes": "48 B8 D0 14 9D 32 F6 7F 00 00 FF E0 24 0C 8B 44",
      "target": "dummy_target.exe+0x14D0"
    }
  ],
  "iat_findings": [
    {
      "status": "IAT_HOOK",
      "owner": "dummy_target.exe",
      "import_dll": "hook_lib.dll",
      "function": "TargetFuncIat",
      "iat_slot": "0x00007FF6329D8438",
      "resolved_va": "0x00007FF6329D14E0",
      "target": "dummy_target.exe+0x14E0"
    }
  ],
  "summary": {
    "exports_checked": 3,
    "inline_hooks": 1,
    "iat_checked": 45,
    "iat_hooks": 1
  }
}
```

### Scanning real Windows DLLs (`ntdll.dll`, `kernel32.dll`)

```text
$ hookcheck.exe --pid 17400 --modules ntdll.dll,kernel32.dll
[target] dummy_target.exe (PID 17400, x64)

[summary] 3875 exports checked | 0 inline hooks
```

## License

MIT
