# UNI DLL Injector

A DLL injector built around the same loader path Process Hacker uses, with a Process Hacker-style
window: menu bar, toolbar with a filter box, process list, right-click **Inject DLL...**, status bar.

## Build

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

The build uses the C# compiler that ships with .NET Framework / Visual Studio, so the .NET SDK is
not required. Output goes to `bin\`:

| File | Purpose |
| --- | --- |
| `bin\UniInjector.exe` | The app (64-bit). Double-click to run. |
| `bin\UniInjector.x86.exe` | 32-bit helper. Launched automatically for 32-bit targets; also runs as the app on 32-bit Windows. |

The binaries target **.NET Framework 4.7.2** and run on **Windows 10 or 11**; neither the .NET SDK
nor a separate runtime install is needed.

Keep both files in the same folder.

## Use

1. Start the app (run it **as administrator** for elevated targets, services and processes owned by
   other users; protected/PPL processes refuse injection either way).
2. Click the process in the list — type in **Filter** to search by name, PID or path.
3. Right-click the process (or **File > Inject DLL...**, `Ctrl+I`, or double-click) and pick the DLL.
4. The result appears in the status bar. Failures also open a message box with the loader's status.

## Injection method

This follows Process Hacker's approach: the native loader is called directly instead of using
`LoadLibraryW` from a remote thread.

1. `OpenProcess` with thread/VM rights, plus `SeDebugPrivilege` when the token allows it.
2. One page is allocated in the target with `VirtualAllocEx` containing:
   * the DLL path as UTF-16,
   * a `UNICODE_STRING` pointing at it,
   * slots for the returned module handle and `NTSTATUS`,
   * a hand-assembled stub (`x64` and `x86`) that calls `ntdll!LdrLoadDll(NULL, NULL, &DllName, &DllHandle)`.
3. `CreateRemoteThread` runs the stub; the app waits and reads the handle and status back with
   `ReadProcessMemory`.
4. If the load fails with `0xC0000135` (a dependency could not be found), it is retried once with
   the DLL's own folder as the loader search path, the same effect as `LoadLibraryEx` with
   `LOAD_WITH_ALTERED_SEARCH_PATH`. This is what makes DLLs that ship their own dependencies work.
5. A negative `NTSTATUS` is translated into a real reason, e.g.
   `0xC0000142` — `DllMain` returned `FALSE`,
   `0xC000007B` — invalid image for this process. For `0xC0000135` the DLL's import table is read
   and the imports that cannot be found are named in the message.

Because the status is captured, a failure explains itself instead of showing a generic error.

The DLL's machine type is read from its PE header first, so a 64-bit DLL aimed at a 32-bit target is
rejected up front.

### Cross-architecture

The process list shows each target's architecture:

* target matches the running build → injected in-process;
* target is the other architecture → `UniInjector.exe` starts the matching helper
  (`UniInjector.x86.exe`) and reports its result. In a WOW64 process `C:\Windows\System32` is
  redirected to `SysWOW64`, so `System32\foo.dll` resolves to the 32-bit image automatically.

## Command line

```
UniInjector.exe --list
UniInjector.exe --inject --pid 4321 --dll "C:\path\payload.dll"
UniInjector.exe --selftest
```

`--inject` exits with `0` on success and prints `OK: ...` or `ERROR: ...`.

## Troubleshooting

| Message | Meaning |
| --- | --- |
| `OpenProcess failed ... Access is denied` | Run the injector as administrator. |
| `NTSTATUS 0xC0000135 ... Missing: x.dll` | A dependency really is absent. Put it next to the DLL (the retry searches that folder) or on `PATH`. |
| `NTSTATUS 0xC0000142` | The DLL's `DllMain` failed. |
| `NTSTATUS 0xC000007B` | Wrong architecture or a corrupt image. |
| `The DLL is x64 but the target process is x86` | Build/use the DLL for the target's architecture. |
| `helper build ... is missing` | `UniInjector.x86.exe` must sit next to `UniInjector.exe`. |

Injection is refused by some protected processes (anti-cheat, security products, PPL processes) and
may be flagged by antivirus/EDR — that is expected behaviour for this technique. Only inject DLLs
into software you own or are authorised to modify.
