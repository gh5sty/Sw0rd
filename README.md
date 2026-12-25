# Sw0rd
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
