# WinProxyChains

A native Windows (x64) recreation of [haad/proxychains](https://github.com/haad/proxychains) written in pure C with zero external dependencies.

## Features

- **Proxy Protocols:** SOCKS4, SOCKS4a, SOCKS5 (no-auth and username/password), and HTTP (`CONNECT`, with optional Basic auth).
- **Chaining Modes:**
  - `strict_chain`: uses all configured proxies in exact order.
  - `dynamic_chain`: skips dead/unreachable proxies automatically.
  - `random_chain`: selects a random chain of length `chain_len` from reachable proxies.
- **DNS Proxying (`proxy_dns`):** Intercepts `getaddrinfo`, `GetAddrInfoW`, and `gethostbyname`, returning synthetic IPv4 addresses from `remote_dns_subnet` (default `224.0.0.0/8`) and forwarding hostnames directly to the proxy (SOCKS4a / SOCKS5 `ATYP=3` / HTTP `CONNECT`).
- **Localnet Bypass (`localnet`):** Supports CIDR (`127.0.0.0/8`) and dotted masks (`127.0.0.0/255.0.0.0`) to bypass proxies for local networks.
- **Child Process Inheritance:** Hooks `CreateProcessA`/`CreateProcessW` to automatically inject `proxychains_hook.dll` into x64 child processes.
- **Dynamic DLL Loading:** Hooks `LoadLibrary*` and `GetProcAddress` so dynamically loaded modules and function-pointer lookups are also intercepted.

## Build (MSVC x64)

Requirements: Visual Studio (with C/C++ x64 build tools) and CMake.

```powershell
.\build.ps1
```

Outputs are placed in `build\bin\`:
- `proxychains2.exe` (CLI launcher)
- `proxychains2_hook.dll` (IAT hook & proxy engine DLL)
- `proxychains2.conf` (default config; `proxychains.conf` also supported as fallback)
- `test_client.exe` and `test_suite.exe` (end-to-end test suite)

All binaries are built with the static MSVC CRT (`/MT`) so no external VC++ Redistributable is required.

## Usage

```powershell
.\build\bin\proxychains2.exe [-q] [-f <config_file>] <program> [args...]
```

Example:
```powershell
.\build\bin\proxychains2.exe -f .\proxychains2.conf curl.exe https://example.com
```

### Config Search Order

1. `-f <config_file>` CLI argument
2. `PROXYCHAINS2_CONF_FILE` or `PROXYCHAINS_CONF_FILE` environment variable
3. `.\proxychains2.conf` or `.\proxychains.conf` (current working directory)
4. `<exe_dir>\proxychains2.conf` or `<exe_dir>\proxychains.conf` (next to `proxychains2.exe`)
5. `%USERPROFILE%\.proxychains\proxychains2.conf` or `%USERPROFILE%\.proxychains\proxychains.conf`

## Architecture

1. **`proxychains2.exe`** (`src/launcher/`): Parses CLI options, locates `proxychains2.conf` (or `proxychains.conf`) and `proxychains2_hook.dll`, spawns the target x64 process with `CREATE_SUSPENDED`, injects `proxychains2_hook.dll` via `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread(LoadLibraryW)`, and resumes the main thread.
2. **`proxychains2_hook.dll`** (`src/hook/`):
   - `iat_hook.c`: Walks PE Import Address Tables of all loaded modules and patches `ws2_32.dll` / `wsock32.dll` / `kernel32.dll` imports.
   - `fake_dns.c`: Thread-safe mapping between hostnames and synthetic IPs in `<remote_dns_subnet>.0.0.0/8`.
   - `proxy_proto.c`: Blocking/non-blocking-aware SOCKS4/4a, SOCKS5, and HTTP `CONNECT` protocol clients.
   - `chain.c`: `strict_chain`, `dynamic_chain`, `random_chain`, and `localnet` routing.
   - `hooks.c`: Winsock2 (`connect`, `WSAConnect`, `getaddrinfo`, `GetAddrInfoW`, `gethostbyname`, `freeaddrinfo`, `FreeAddrInfoW`), loader (`LoadLibrary*`, `GetProcAddress`), and process (`CreateProcessA/W`) hooks with thread-local reentrancy guards.

## Running Tests

```powershell
.\build\bin\test_suite.exe
```

## Limitations

- **x64 only:** Both `proxychains2.exe` and `proxychains2_hook.dll` target x64 Windows; 32-bit (WoW64) targets are rejected cleanly by the launcher.
- **TCP (`SOCK_STREAM`) IPv4 only:** UDP and raw sockets are passed through directly, matching `haad/proxychains`.
- **Dynamically linked Winsock2:** Statically linked or raw-syscall binaries without `ws2_32.dll` imports are not intercepted.
