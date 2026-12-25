# Sw0rd

> A Windows kernel-mode driver demonstrating **PatchGuard-resistant SSDT hooking via the Alternate Syscall mechanism**, plus process manipulation primitives (token elevation, PPL removal, process hiding).

![Rust](https://img.shields.io/badge/language-Rust-orange)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-blue)
![Model](https://img.shields.io/badge/driver%20model-WDM-lightgrey)
![Status](https://img.shields.io/badge/status-research%20PoC-red)

---

## 📑 Table of Contents

1. [Summary](#-summary)
2. [What Is This?](#-what-is-this)
3. [Features](#-features)
4. [Architecture](#-architecture)
5. [How It Works](#-how-it-works)
   - [Alternate Syscall Mechanism](#alternate-syscall-mechanism)
   - [Hook Installation](#hook-installation)
   - [Hook Execution](#hook-execution)
   - [KTRAP_FRAME Manipulation](#ktrap_frame-manipulation)
6. [Execution Flow](#-execution-flow)
7. [File Structure](#-file-structure)
8. [Build & Run](#-build--run)
9. [Known Limitations](#-known-limitations)
10. [Legal Disclaimer](#-legal-disclaimer)
11. [References & Thanks](#-references--thanks)

---

## 🎯 Summary

**Sw0rd** is a research kernel driver for Windows 10/11 x64 that:

- Installs a **syscall hook without patching SSDT directly** — instead, it leverages the kernel's *Alternate Syscall* handler mechanism (`PspServiceDescriptorGroupTable`) to redirect selected syscalls to a driver-supplied handler.
- **Targets `hello_world.exe`**: any thread created inside this process gets tagged with the `ALT_SYSCALL_BIT` in its `_KTHREAD`, and its `_EPROCESS.SyscallProviderDispatchContext.slot` is pointed at the driver's slot.
- **Hooks `NtTraceEvent` (SSN `0x005e`)**: for `hello_world` callers, the alt-syscall handler modifies the return value directly via the `_KTRAP_FRAME` (`P3Home = 0xfa`).
- Additionally provides **process manipulation primitives** (token elevation, PPL stripping, process-list unlinking) and a **notify-routine cleanup utility**.

Because the hook is not applied by overwriting the `SSDT` itself, it is **not caught by PatchGuard's SSDT integrity check** — but it *is* blocked by **HVCI** (see [Known Limitations](#-known-limitations)).

[↑ Table of Contents](#-table-of-contents)

---

## ❓ What Is This?

This project is an **educational, proof-of-concept implementation** based on the **Hells Hollow** technique (by 0xflux) — a novel SSDT hooking approach that abuses the *undocumented Alternate Syscall Handler* mechanism introduced in modern Windows kernels.

The classic SSDT hooking approach requires patching the SSDT (or the `_KTHREAD.ServiceTable` pointer), which is **immediately detected by PatchGuard**. The Hells Hollow technique avoids this by:

1. Registering a **new row** in `PspServiceDescriptorGroupTable` (slots `0..19` — this table is *not* checked by PatchGuard).
2. Using the **`ALT_SYSCALL_BIT`** (`0x20`) in `_KTHREAD.DispatchHeader.DebugActive` to make the kernel take the alt-syscall path for selected threads.
3. Setting `_EPROCESS.SyscallProviderDispatchContext.slot` to point at the registered slot.
4. Providing a **descriptor table** where each syscall SSN maps to a 4-bit-aligned RVA of the driver's handler.

The driver then receives every syscall from the targeted thread — allowing argument inspection, return-value manipulation, or complete bypass — **without touching the SSDT at all**.

[↑ Table of Contents](#-table-of-contents)

---

## ✨ Features

| Category | Feature |
|---|---|
| **Hook** | Alternate-syscall-based SSDT hook (PatchGuard-safe) |
| **Target** | Process name `hello_world` (case-insensitive substring match) |
| **Syscall** | `NtTraceEvent` (`SSN = 0x005e`) |
| **Return Manipulation** | `KTRAP_FRAME.P3Home = 0xfa` for targeted threads |
| **Thread Tagging** | `_KTHREAD.DispatchHeader.DebugActive \|= ALT_SYSCALL_BIT` |
| **Process Tagging** | `_EPROCESS.SyscallProviderDispatchContext.slot = SLOT_ID` |
| **Dynamic Offset Discovery** | Fallback byte-pattern scanning for unrecognized builds |
| **Process Primitives** | `elevate` (token copy), `remove_ppl`, `hide_process` |
| **Cleanup** | Removes `PsSetCreateProcessNotifyRoutineEx` callbacks on unload |
| **Memory Write** | MDL-based `write_readonly` for writing to protected pages |
| **Build Support** | Windows 10 (19041–19045), Windows 11 (22000/22621/22631, 26100) + fallback scanner |

[↑ Table of Contents](#-table-of-contents)

---

## 🏗️ Architecture

### High-Level Architecture
┌─────────────────────────────────────────────────────────────────┐
│ USER MODE │
│ │
│ ┌──────────────────┐ │
│ │ hello_world.exe │ │
│ └────────┬─────────┘ │
│ │ syscall (e.g. NtTraceEvent) │
│ ▼ │
│ ┌──────────────────┐ │
│ │ ntdll.dll! │ │
│ │ NtTraceEvent │ │
│ └────────┬─────────┘ │
└────────────┼────────────────────────────────────────────────────┘
│ syscall instruction
┌────────────▼────────────────────────────────────────────────────┐
│ KERNEL MODE │
│ │
│ ┌──────────────────────────────┐ │
│ │ kiSystemCall64 (ntoskrnl) │ │
│ └──────────────┬───────────────┘ │
│ │ │
│ ├─► is ALT_SYSCALL_BIT set on _KTHREAD? │
│ │ ├──► YES → use alt-syscall dispatch │
│ │ └──► NO → normal SSDT path │
│ │ │
│ ▼ │
│ ┌──────────────────────────────────┐ │
│ │ PspServiceDescriptorGroupTable │ │
│ │ row[0] → Sw0rd dispatch table │ ◄── written by driver │
│ │ row[1..] → standard SSDT rows │ │
│ └──────────────┬───────────────────┘ │
│ │ │
│ ▼ │
│ ┌──────────────────────────────────┐ │
│ │ Sw0rd.sys!syscall_handler │ │
│ │ receives (fn, ssn, args, p3) │ │
│ │ can manipulate _KTRAP_FRAME │ │
│ └──────────────┬───────────────────┘ │
│ │ │
│ ▼ │
│ ┌──────────────────────────────────┐ │
│ │ Return value → P3Home → RAX │ │
│ └──────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────┘

text

### Component Architecture
┌──────────────────────────────────────────────────────────────────┐
│ Sw0rd.sys │
├──────────────────────────────────────────────────────────────────┤
│ │
│ ┌─────────────┐ ┌──────────────────┐ ┌──────────────────┐ │
│ │ lib.rs │──►│ alt_syscalls.rs │◄──│ thread.rs │ │
│ │ │ │ │ │ │ │
│ │ DriverEntry │ │ AltSyscalls │ │ thread_callback │ │
│ │ DriverUnload│ │ ├ init_for_sys │ │ └ on new thread │ │
│ │ │ │ ├ syscall_hndlr │ │ (tag w/ bit) │ │
│ └─────────────┘ │ └ uninstall │ └──────────────────┘ │
│ └────────┬─────────┘ │
│ │ uses │
│ ┌─────────────┐ │ │
│ │ offsets.rs │────────────┤ │
│ │ │ │ │
│ │ build-specific offsets │ │
│ │ (fallback: scan) │ │
│ └─────────────┘ │ │
│ ▼ │
│ ┌──────────────────────────────────────────────────────────┐ │
│ │ utils.rs │ │
│ │ ├ get_module_base_and_sz │ │
│ │ ├ scan_module_for_byte_pattern │ │
│ │ ├ write_readonly (MDL-based write primitive) │ │
│ │ └ thread_to_process_name │ │
│ └──────────────────────────────────────────────────────────┘ │
│ │
│ ┌───────────────────────┐ ┌────────────────────────────────┐ │
│ │ process_manipulation │ │ callback_manipulation │ │
│ │ ├ elevate (token) │ │ └ remove_process_callbacks │ │
│ │ ├ remove_ppl │ │ (invoked on unload) │ │
│ │ └ hide_process │ └────────────────────────────────┘ │
│ └───────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘

text

[↑ Table of Contents](#-table-of-contents)

---

## 🔬 How It Works

### Alternate Syscall Mechanism

Windows 11 (and later Windows 10 builds) introduced an **Alternate Syscall Handler** path in `kiSystemCall64`. When a thread's `_KTHREAD.DispatchHeader.DebugActive` has bit `0x20` set, the kernel does **not** go through the SSDT — instead it consults:

1. `_EPROCESS.SyscallProviderDispatchContext.slot` (a `u32` slot index, `0..19`)
2. `PspServiceDescriptorGroupTable[slot]` (a `PspServiceDescriptorRow`)
3. That row's `ssn_dispatch_table` (a driver-allocated descriptor table)
4. The descriptor's upper 28 bits = **RVA** (relative to `driver_base`) of the handler inside the driver

The dispatcher then jumps to `driver_base + RVA` with the signature:

```c
i32 syscall_handler(void *nt_function, u32 ssn, void *args_base, void *p3_home);
Where p3_home is a pointer to _KTRAP_FRAME.P3Home — the slot the kernel will later load into RAX as the syscall return value.

text
_KTHREAD.DispatchHeader.DebugActive  bit 0x20 = 1
       │
       ▼
Kernel sees ALT_SYSCALL_BIT ──► takes alt-syscall path
       │
       ▼
_EPROCESS.SyscallProviderDispatchContext.slot = SLOT_ID
       │
       ▼
PspServiceDescriptorGroupTable[SLOT_ID].ssn_dispatch_table
       │
       ▼
descriptors[ssn] = (RVA << 4) | flags
       │
       ▼
Sw0rd.sys!syscall_handler(nt_function, ssn, args, p3_home)
Hook Installation
AltSyscalls::initialise_for_system performs:

text
1. Allocate AltSyscallDispatchTable (SSN_COUNT = 0x500 descriptors)
   │
   ├─► For each ssn in 0..0x500:
   │      descriptors[ssn] = (RVA(syscall_handler) << 4)
   │                         | GENERIC_PATH_FLAGS
   │                         | (NUM_QWORD_STACK_ARGS & 0xF)
   │
   ▼
2. Leak the table (`Box::leak`) so it stays alive for driver lifetime
   │
   ▼
3. Locate PspServiceDescriptorGroupTable in ntoskrnl
   │      ├─► scan for a byte pattern (build-specific)
   │      ├─► compute RIP-relative `lea rcx, [rip+disp]` at +0x77
   │      └─► fallback: scan for any `lea rcx, [rip+disp]` → kernel data
   │
   ▼
4. write_readonly(&rows[SLOT_ID], &new_row, sizeof(PspServiceDescriptorRow))
   │      ├─► IoAllocateMdl on target page
   │      ├─► MmBuildMdlForNonPagedPool
   │      ├─► MmProtectMdlSystemAddress(PAGE_READWRITE)
   │      ├─► MmMapLockedPagesSpecifyCache
   │      ├─► ptr::copy_nonoverlapping
   │      ├─► MmUnmapLockedPages + IoFreeMdl
   │      └─► fallback: direct write (will fault on HVCI)
   │
   ▼
5. walk_active_processes_and_set_bits(Enable, &["hello_world"])
   │      ├─► ZwGetNextProcess → walk process list
   │      ├─► ZwGetNextThread  → walk threads
   │      ├─► if process name contains "hello_world":
   │      │      ├─► set ALT_SYSCALL_BIT on _KTHREAD
   │      │      └─► set _EPROCESS.SyscallProviderDispatchContext.slot
   │      └─► ZwClose all opened handles
   │
   ▼
6. set_thread_creation_callback()
   └─► PsSetCreateThreadNotifyRoutine(thread_callback)
          └─► for every *future* thread, tag if process is hello_world
Hook Execution
When hello_world makes a syscall:

text
ntdll!NtTraceEvent → syscall instruction
       │
       ▼
kiSystemCall64
       │  reads _KTHREAD (gs:[0x188])
       │  sees DebugActive & 0x20 != 0
       ▼
Alt-syscall dispatcher
       │  reads _EPROCESS.SyscallProviderDispatchContext.slot
       │  reads PspServiceDescriptorGroupTable[slot].ssn_dispatch_table
       │  reads descriptors[ssn]  (ssn = 0x005e for NtTraceEvent)
       ▼
Sw0rd!syscall_handler(fn, ssn=0x005e, args_base, p3_home)
       │
       ├─► ssn == 0x005e → hells_hollow_poc()
       │      ├─► process name via gs:[0x188] → IoThreadToProcess
       │      ├─► contains "hello_world"?
       │      │      ├─► YES:
       │      │      │     _KTHREAD + 0x90 → _KTRAP_FRAME*
       │      │      │     _KTRAP_FRAME.P3Home = 0xfa
       │      │      │     return 0   (handled)
       │      │      └─► NO:
       │      │            return 1   (pass-through)
       │      └─► if other ssn: return 1
       │
       ▼
Dispatcher copies P3Home → RAX and returns to user mode
KTRAP_FRAME Manipulation
_KTRAP_FRAME layout (relevant prefix):

text
_KTRAP_FRAME
┌────────────────────────┬────────┐
│ Field                  │ Offset │
├────────────────────────┼────────┤
│ P1Home                 │ 0x00   │
│ P2Home                 │ 0x08   │
│ P3Home  ◄──────────────│ 0x10   │  ← overwritten with 0xfa
│ P4Home                 │ 0x18   │
│ P5Home                 │ 0x20   │
│ P6Home                 │ 0x28   │
│ Rax                    │ 0x30   │
│ ...                    │ ...    │
└────────────────────────┴────────┘
The pointer to this frame is found via:

text
_KTHREAD + 0x90  →  *mut _KTRAP_FRAME
(accessed in alt_syscalls.rs via KThreadLocalDef { junk: [u8; 0x90], k_trap_ptr: *mut KTRAP_FRAME }).

Setting P3Home = 0xfa causes the dispatcher trampoline to load RAX = 0xfa on return to user mode — effectively making NtTraceEvent return 250 for hello_world callers without touching the SSDT.

↑ Table of Contents

🔁 Execution Flow
text
DriverEntry(driver, registry_path)
   │
   ├─► initialise_driver(driver, registry_path)
   │      ├─► duplicate registry path (RtlDuplicateUnicodeString)
   │      ├─► register IRP_MJ_CREATE / IRP_MJ_CLOSE handlers
   │      └─► register DriverUnload
   │
   ├─► offsets::initialize()
   │      ├─► RtlGetVersion → read build number
   │      ├─► match build → hardcoded offsets
   │      └─► fallback: scan PsGetProcessId / PsReferencePrimaryToken /
   │                     PsGetProcessImageFileName / PsIsProtectedProcess
   │
   ├─► AltSyscalls::initialise_for_system(driver)
   │      ├─► allocate & leak AltSyscallDispatchTable
   │      ├─► fill descriptors with RVA of syscall_handler
   │      ├─► locate PspServiceDescriptorGroupTable
   │      │      ├─► byte-pattern scan (ntoskrnl)
   │      │      └─► fallback: lea rcx, [rip+disp] scan
   │      ├─► write_readonly(row[0], new_row)
   │      └─► walk_active_processes_and_set_bits("hello_world")
   │
   └─► set_thread_creation_callback()
          └─► PsSetCreateThreadNotifyRoutine(thread_callback)
                 └─► tags every new hello_world thread with ALT_SYSCALL_BIT

DriverUnload(driver)
   │
   ├─► AltSyscalls::uninstall()
   │      └─► clear ALT_SYSCALL_BIT on all hello_world threads
   │
   ├─► PsRemoveCreateThreadNotifyRoutine(thread_callback)
   │
   ├─► remove_process_callbacks(driver_start, driver_end)
   │      ├─► scan PsSetCreateProcessNotifyRoutineEx for lea rcx, [rip+disp]
   │      └─► zero out any slot whose &!0xF lies in [start, end)
   │
   └─► free duplicated registry path
↑ Table of Contents

📂 File Structure
text
Sw0rd/
├── Cargo.toml                  # crate: Sw0rd (cdylib, WDM driver)
├── build.rs                    # wdk_build::configure_wdk_binary_build()
├── Makefile.toml               # cargo make → cargo build
├── sc.ps1                      # build helper + .dll → .sys rename
└── src/
    ├── lib.rs                  # DriverEntry / DriverUnload / IRP handlers
    ├── alt_syscalls.rs         # AltSyscall table + dispatch + handler
    ├── thread.rs               # PsSetCreateThreadNotifyRoutine + tagging
    ├── offsets.rs              # build-specific offsets + scanners
    ├── process_manipulation.rs # elevate / remove_ppl / hide_process
    ├── callback_manipulation.rs# remove PsSetCreateProcessNotifyRoutineEx entries
    └── utils.rs                # module lookup, MDL write, pattern scan, name lookup
File	Responsibility
lib.rs	Entry point, driver object setup, unload
alt_syscalls.rs	Core — alt-syscall table creation, PspServiceDescriptorGroupTable patching, thread/process tagging, syscall_handler
thread.rs	React to thread creation, tag hello_world threads
offsets.rs	Per-build offsets for _EPROCESS / _KTHREAD fields; fallback scanners
process_manipulation.rs	Token copy (elevate), PPL removal, process-list unlink
callback_manipulation.rs	Zero out PsSetCreateProcessNotifyRoutineEx entries pointing to our driver
utils.rs	Kernel helper routines (module enumeration, MDL write, byte pattern scan)
↑ Table of Contents

⚙️ Build & Run
Prerequisites
Rust nightly (for wdk / wdk-sys crates)

Windows Driver Kit (WDK) installed and matched to your target Windows build

Visual Studio Build Tools (for MSVC linker)

cargo-make (cargo install cargo-make)

Test VM — do not run this on a production machine

Build
powershell
# From the project root
cargo make
Or run the helper script (also renames the .dll to .sys):

powershell
.\sc.ps1
The output driver is produced as:

text
target\debug\Sw0rd.dll   →   mnt\Sw0rd.sys
Load (test environment only)
powershell
sc.exe create Sw0rd type= kernel binPath= "C:\path\to\Sw0rd.sys"
sc.exe start Sw0rd
To unload:

powershell
sc.exe stop Sw0rd
sc.exe delete Sw0rd
Configuration
The target process name and target syscall are currently hardcoded:

Constant	Location	Current value
Target process	thread.rs::thread_reg_alt_callbacks	"hello_world"
Target process	alt_syscalls.rs::walk_active_processes_and_set_bits	Some(&["hello_world"])
Target process	alt_syscalls.rs::hells_hollow_poc	"hello_world"
Hooked SSN	alt_syscalls.rs::NT_TRACE_EVENT_SSN	0x005e
Return value	alt_syscalls.rs::hells_hollow_poc	0xfa
Change these constants and rebuild to target a different process / syscall / return value.

↑ Table of Contents

⚠️ Known Limitations
Limitation	Impact	Mitigation
HVCI blocks writes to PspServiceDescriptorGroupTable	Driver will fail to install the hook on HVCI-enabled systems; write_readonly returns error, fallback also fails	None currently — see References for HVCI-bypass research
gs:[0x188] is a hardcoded _KTHREAD offset	Will break on builds where _KTHREAD layout changes	Replace with PsGetCurrentThread() or a build-discovered offset
PspServiceDescriptorGroupTable scan pattern is build-specific	Byte pattern + +0x77 offset are tuned to a specific build	Fallback scan_table_reference handles some cases; more robust pattern matching needed
SYSCALL_PROVIDER_CONTEXT_OFFSET = 0x7d0 is a fixed constant	Wrong value → silent memory corruption	Should be discovered per-build (currently fixed)
_KTHREAD + 0x90 is a fixed offset	Same as above	Should be discovered per-build
hide_process mutates the process list without an "unhide"	System instability if not undone	Add a corresponding "unhide" or avoid using it
remove_process_callbacks heuristic is fragile	May zero out unrelated global data if the lea pattern matches the wrong target	Additional validation before zeroing is recommended
Only one SSN (0x005e) is handled in syscall_handler	Other syscalls fall through to default return 1	Add more arms to the match ssn block
Pattern scanning in scan_module_for_byte_pattern is O(n × m)	Slow on large modules (ntoskrnl is ~25 MB)	Acceptable at load time; not suitable for hot paths
↑ Table of Contents

⚖️ Legal Disclaimer
This project is provided strictly for educational and security-research purposes.

It is not intended to be used on production systems or systems you do not own.

Running a kernel driver that manipulates undocumented kernel structures may cause BSODs, data loss, or system instability.

Loading unsigned drivers requires Test Signing (bcdedit /set testsigning on) or Disabled Driver Signature Enforcement — both are security risks and must only be used in isolated VMs.

The authors are not responsible for any damage, misuse, or legal consequences resulting from the use of this code.

You are responsible for complying with all applicable laws in your jurisdiction.

↑ Table of Contents

🙏 References & Thanks
This project is a research re-implementation and extension of the Hells Hollow technique. It would not exist without the original work and the surrounding research community.

Primary inspiration

Hells Hollow — A new SSDT hooking technique with alt syscalls (rootkit) by 0xflux —
🔗 https://fluxsec.red/hells-hollow-a-new-SSDT-hooking-technique-with-alt-syscalls-rootkit

Related research & reading

Best EDR Of The Market (V3) — Rootkits, callbacks, and kernel techniques —
🔗 https://xacone.github.io/BestEdrOfTheMarketV3.html#4

WinAltSyscallHandler — a user-mode PoC for the Alternate Syscall Handler mechanism (0xcpu) —
🔗 https://github.com/0xcpu/WinAltSyscallHandler/tree/master

Additional thanks

The Rust wdk / wdk-sys / wdk-build maintainers for making WDM development in Rust possible.

The Windows kernel research community — everyone documenting undocumented _EPROCESS, _KTHREAD, and syscall internals in public write-ups.

↑ Table of Contents

<p align="center"> <sub>Sw0rd — built for research, documentation, and defense. Use responsibly.</sub> </p> ```
