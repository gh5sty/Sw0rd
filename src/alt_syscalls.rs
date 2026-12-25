#![allow(unused_unsafe)]
#![allow(dead_code)]
#![allow(non_snake_case)]
use core::{arch::asm, ffi::c_void, ptr::null_mut};

use alloc::{boxed::Box, string::String, vec::Vec};
use wdk::println;
use wdk_sys::{
    ntddk::{
        IoGetCurrentProcess, IoThreadToProcess, ObReferenceObjectByHandle, ObfDereferenceObject,
        ZwClose,
    },
    PsThreadType, ACCESS_MASK, DISPATCHER_HEADER, DRIVER_OBJECT, HANDLE, KTRAP_FRAME, NTSTATUS,
    OBJ_KERNEL_HANDLE, PETHREAD, PHANDLE, PKTHREAD, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, ULONG,
    _MODE::KernelMode,
};

use crate::{
    offsets,
    utils::{
        DriverError, get_module_base_and_sz, scan_module_for_byte_pattern, thread_to_process_name,
        write_readonly,
    },
};

unsafe extern "system" {
    pub unsafe fn PsGetProcessImageFileName(p_eprocess: *const c_void) -> *const c_void;
}

unsafe extern "system" {
    pub unsafe fn ZwGetNextProcess(
        handle: HANDLE,
        access: ACCESS_MASK,
        attr: ULONG,
        flags: ULONG,
        new_proc_handle: PHANDLE,
    ) -> NTSTATUS;

    pub unsafe fn ZwGetNextThread(
        proc_handle: HANDLE,
        thread_handle: HANDLE,
        access: ACCESS_MASK,
        attr: ULONG,
        flags: ULONG,
        new_thread_handle: PHANDLE,
    ) -> NTSTATUS;
}

const SLOT_ID: u32 = 0;
const SSN_COUNT: u32 = 0x500;

const NT_TRACE_EVENT_SSN: u32 = 0x005e;

const ALT_SYSCALL_BIT: u8 = 0x20;

pub struct AltSyscalls;

#[repr(C)]
pub struct PspServiceDescriptorGroupTable {
    rows: [PspServiceDescriptorRow; 0x20],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct PspServiceDescriptorRow {
    driver_base: *const c_void,
    ssn_dispatch_table: *const AltSyscallDispatchTable,
    _reserved: *const c_void,
}

#[repr(C)]
struct PspSyscallProviderDispatchContext {
    level: u32,
    slot: u32,
}

#[repr(C)]
struct AltSyscallDispatchTable {
    pub count: u32,
    pub descriptors: [u32; SSN_COUNT as usize],
}

#[derive(Copy, Clone)]
pub enum AltSyscallStatus {
    Enable,
    Disable,
}

#[repr(C)]
struct KThreadLocalDef {
    junk: [u8; 0x90],
    k_trap_ptr: *mut KTRAP_FRAME,
}

#[inline(always)]
fn hells_hollow_poc() -> Result<i32, ()> {
    let proc_name = get_process_name().to_lowercase();

    if proc_name.contains("hello_world") {
        println!("Found target process {proc_name}");

        let mut k_thread: *mut c_void = null_mut();
        unsafe {
            asm!(
                "mov {}, gs:[0x188]",
                out(reg) k_thread,
            );

            if k_thread.is_null() {
                return Err(());
            }

            let k_thread = &mut *(k_thread as *mut KThreadLocalDef);

            if k_thread.k_trap_ptr.is_null() {
                return Err(());
            }

            let k_trap = &mut *k_thread.k_trap_ptr;

            println!("Address of _KTRAP_FRAME: {:p}", k_thread.k_trap_ptr);

            k_trap.P3Home = 0xfa;

            println!("Current value of `rax` (ssn): {:X}", k_trap.Rax);
            println!("Returning `rax` result to usermode syscall: {:X}", k_trap.P3Home);
        }

        return Ok(0);
    }

    Ok(1)
}

impl AltSyscalls {
    pub fn initialise_for_system(driver: &mut DRIVER_OBJECT) {
        const NUM_QWORD_STACK_ARGS_TO_CPY: u32 = 0x0;
        const GENERIC_PATH_FLAGS: u32 = 0x10;

        const _: () = assert!(SLOT_ID <= 20, "SLOT_ID for alt syscalls cannot be > 20");

        let driver_base = if !driver.DriverStart.is_null() && driver.DriverSize > 0 {
            driver.DriverStart as *const c_void
        } else {
            match get_module_base_and_sz("Sw0rd.sys") {
                Ok(info) => info.base_address,
                Err(e) => {
                    println!("[-] Could not get base address of driver. {:?}", e);
                    return;
                }
            }
        };

        let callback_address = syscall_handler as *const () as usize;
        let metadata_table = Box::new(AltSyscallDispatchTable {
            count: SSN_COUNT,
            descriptors: [0; SSN_COUNT as usize],
        });

        let p_metadata_table = Box::leak(metadata_table) as *const AltSyscallDispatchTable;

        let rva_offset_callback = callback_address - driver_base as usize;
        if rva_offset_callback > u32::MAX as _ {
            println!(
                "OFfset calculation very wrong? Offset: {:#x}",
                rva_offset_callback
            );
            return;
        }

        for i in 0..SSN_COUNT {
            unsafe { &mut *(p_metadata_table as *mut AltSyscallDispatchTable) }.descriptors[i as usize] =
                ((rva_offset_callback as u32) << 4)
                    | (GENERIC_PATH_FLAGS | (NUM_QWORD_STACK_ARGS_TO_CPY & 0xF));
        }

        println!(
            "Address of the alt syscalls metadata table: {:p}",
            p_metadata_table
        );

        let kernel_service_descriptor_table = match lookup_global_table_address(driver) {
            Ok(t) => t as *mut PspServiceDescriptorGroupTable,
            Err(_) => {
                println!("failed to find kernel table");
                return;
            }
        };

        let new_row = PspServiceDescriptorRow {
            driver_base,
            ssn_dispatch_table: p_metadata_table,
            _reserved: core::ptr::null(),
        };

        let row_addr = unsafe {
            &mut (*kernel_service_descriptor_table).rows[SLOT_ID as usize]
                as *mut PspServiceDescriptorRow
        } as *mut c_void;

        let wrote = unsafe {
            write_readonly(
                row_addr,
                &new_row as *const PspServiceDescriptorRow as *const c_void,
                core::mem::size_of::<PspServiceDescriptorRow>(),
            )
        };

        if wrote.is_err() {
            unsafe {
                (*kernel_service_descriptor_table).rows[SLOT_ID as usize] = new_row;
            }
        }

        Self::walk_active_processes_and_set_bits(AltSyscallStatus::Enable, Some(&["hello_world"]));
    }

    pub fn configure_thread_for_alt_syscalls(p_k_thread: PKTHREAD, status: AltSyscallStatus) {
        if p_k_thread.is_null() {
            return;
        }

        let dispatch_hdr = unsafe { &mut *(p_k_thread as *mut DISPATCHER_HEADER) };

        let already = unsafe {
            dispatch_hdr
                .__bindgen_anon_1
                .__bindgen_anon_6
                .__bindgen_anon_2
                .DebugActive
                & ALT_SYSCALL_BIT
        } == ALT_SYSCALL_BIT;

        if already && matches!(status, AltSyscallStatus::Enable) {
            return;
        }

        unsafe {
            match status {
                AltSyscallStatus::Enable => {
                    dispatch_hdr
                        .__bindgen_anon_1
                        .__bindgen_anon_6
                        .__bindgen_anon_2
                        .DebugActive |= ALT_SYSCALL_BIT
                }
                AltSyscallStatus::Disable => {
                    dispatch_hdr
                        .__bindgen_anon_1
                        .__bindgen_anon_6
                        .__bindgen_anon_2
                        .DebugActive &= !ALT_SYSCALL_BIT
                }
            }
        }
    }

    pub fn configure_process_for_alt_syscalls(p_k_thread: PKTHREAD) {
        if p_k_thread.is_null() {
            return;
        }

        let p_eprocess = unsafe { IoThreadToProcess(p_k_thread as PETHREAD) } as *mut u8;

        let syscall_provider_dispatch_ctx: &mut PspSyscallProviderDispatchContext =
            if !p_eprocess.is_null() {
                unsafe {
                    let addr = p_eprocess.add(offsets::syscall_provider_context())
                        as *mut PspSyscallProviderDispatchContext;
                    &mut *addr
                }
            } else {
                return;
            };

        syscall_provider_dispatch_ctx.slot = SLOT_ID;
    }

    pub fn uninstall() {
        Self::walk_active_processes_and_set_bits(AltSyscallStatus::Disable, Some(&["hello_world"]));
    }

    fn walk_active_processes_and_set_bits(
        status: AltSyscallStatus,
        isolated_processes: Option<&[&str]>,
    ) {
        let current_process = unsafe { IoGetCurrentProcess() };
        if current_process.is_null() {
            println!("current_process was NULL");
            return;
        }

        let mut next_proc: HANDLE = null_mut();
        let mut cur_proc: HANDLE = null_mut();
        let mut cur_thread: HANDLE = null_mut();
        let mut next_thread: HANDLE = null_mut();

        let mut handles: Vec<HANDLE> = Vec::new();
        let mut process_guard: usize = 0;

        loop {
            if process_guard > 0x2000 {
                break;
            }
            process_guard += 1;

            let result = unsafe {
                ZwGetNextProcess(
                    cur_proc,
                    PROCESS_ALL_ACCESS,
                    OBJ_KERNEL_HANDLE,
                    0,
                    &mut next_proc,
                )
            };

            if result != 0 || next_proc.is_null() || cur_proc == next_proc {
                break;
            }

            cur_proc = next_proc;

            let mut thread_guard: usize = 0;

            loop {
                if thread_guard > 0x4000 {
                    break;
                }
                thread_guard += 1;

                let result = unsafe {
                    ZwGetNextThread(
                        cur_proc,
                        cur_thread,
                        THREAD_ALL_ACCESS,
                        OBJ_KERNEL_HANDLE,
                        0,
                        &mut next_thread,
                    )
                };

                if result != 0 || next_thread.is_null() || cur_thread == next_thread {
                    break;
                }

                cur_thread = next_thread;

                let mut pe_thread: *mut c_void = null_mut();

                let _ = unsafe {
                    ObReferenceObjectByHandle(
                        cur_thread,
                        THREAD_ALL_ACCESS,
                        *PsThreadType,
                        KernelMode as _,
                        &mut pe_thread,
                        null_mut(),
                    )
                };

                if !pe_thread.is_null() {
                    if let Some(proc_vec) = &isolated_processes {
                        match thread_to_process_name(pe_thread as *mut _) {
                            Ok(current_process_name) => {
                                for needle in proc_vec.into_iter() {
                                    if current_process_name
                                        .to_lowercase()
                                        .contains(&needle.to_lowercase())
                                    {
                                        println!("Process name found for alt syscalls: {}", needle);
                                        Self::configure_thread_for_alt_syscalls(
                                            pe_thread as *mut _,
                                            status,
                                        );
                                        Self::configure_process_for_alt_syscalls(
                                            pe_thread as *mut _,
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                println!(
                                    "Unable to get process name to set alt syscall bits on targeted process. {:?}",
                                    e
                                );
                                let _ = unsafe { ObfDereferenceObject(pe_thread) };
                                continue;
                            }
                        }
                    }

                    Self::configure_thread_for_alt_syscalls(pe_thread as *mut _, status);
                    Self::configure_process_for_alt_syscalls(pe_thread as *mut _);

                    let _ = unsafe { ObfDereferenceObject(pe_thread) };
                }

                handles.push(cur_thread);
            }

            cur_thread = null_mut();

            handles.push(cur_proc);
        }

        for handle in handles {
            if !handle.is_null() {
                let _ = unsafe { ZwClose(handle) };
            }
        }
    }
}

pub unsafe extern "system" fn syscall_handler(
    _p_nt_function: c_void,
    ssn: u32,
    args_base: *const c_void,
    p3_home: *const c_void,
) -> i32 {
    if args_base.is_null() || p3_home.is_null() {
        println!("Args base or arg4 was null??");
        return 1;
    }

    match ssn {
        NT_TRACE_EVENT_SSN => {
            if let Ok(val) = hells_hollow_poc() {
                return val;
            }
        }
        _ => (),
    }

    1
}

#[inline(always)]
fn is_kernel_data(addr: *const u8) -> bool {
    let v = addr as usize;
    v >= 0xFFFF_8000_0000_0000 && v & 0x7 == 0
}

#[inline(always)]
fn scan_table_reference(fn_address: *const u8) -> Option<*const c_void> {
    let mut index = 0x40usize;

    while index < 0x200 {
        let b = unsafe { core::slice::from_raw_parts(fn_address.add(index), 7) };

        if b[0] == 0x48 && b[1] == 0x8D && b[2] == 0x0D {
            let disp = unsafe { core::ptr::read_unaligned(fn_address.add(index + 3) as *const i32) };
            let target =
                unsafe { fn_address.add(index + 7) as isize + disp as isize } as *const c_void;

            if is_kernel_data(target as *const u8) {
                return Some(target);
            }
        }

        index += 1;
    }

    None
}

fn lookup_global_table_address(_driver: &DRIVER_OBJECT) -> Result<*mut c_void, DriverError> {
    let module = match get_module_base_and_sz("ntoskrnl.exe") {
        Ok(k) => k,
        Err(e) => {
            println!("Unable to get kernel base address. {:?}", e);
            return Err(DriverError::ModuleNotFound);
        }
    };

    let fn_address = scan_module_for_byte_pattern(
        module.base_address,
        module.size_of_image,
        &[
            0x48, 0x89, 0x5c, 0x24, 0x08,
            0x55,
            0x56,
            0x57,
            0x41, 0x56,
            0x41, 0x57,
            0x48, 0x83, 0xec, 0x30,
            0x48, 0x83, 0x64, 0x24, 0x70, 0x00,
            0x48, 0x8b, 0xf1,
            0x65, 0x48, 0x8b, 0x2c, 0x25, 0x88, 0x01, 0x00,
            0x00,
            0xf6, 0x45, 0x03, 0x04,
        ],
    )? as *const u8;

    let instruction_address = unsafe { fn_address.add(0x77) };

    println!(
        "Instruction address to get offset: {:p}",
        instruction_address
    );

    let disp32 =
        unsafe { core::ptr::read_unaligned((instruction_address.add(3)) as *const i32) } as isize;
    let next_rip = instruction_address as isize + 7;
    let absolute = (next_rip + disp32) as *const c_void;

    if is_kernel_data(absolute as *const u8) {
        println!("Address of PspServiceDescriptorGroupTable: {:p}", absolute);
        return Ok(absolute as *mut _);
    }

    println!("Fixed offset gave a non-kernel-data address, falling back to scan.");

    match scan_table_reference(fn_address) {
        Some(found) => {
            println!("Address of PspServiceDescriptorGroupTable: {:p}", found);
            Ok(found as *mut _)
        }
        None => {
            println!("Could not locate PspServiceDescriptorGroupTable.");
            Err(DriverError::FunctionNotFoundInModule)
        }
    }
}

#[inline(always)]
fn get_process_name() -> String {
    let mut pkthread: *mut c_void = null_mut();

    unsafe {
        asm!(
            "mov {}, gs:[0x188]",
            out(reg) pkthread,
        )
    };

    if pkthread.is_null() {
        return String::new();
    }

    let p_eprocess = unsafe { IoThreadToProcess(pkthread as PETHREAD) } as *mut c_void;
    if p_eprocess.is_null() {
        return String::new();
    }

    let mut img = unsafe { PsGetProcessImageFileName(p_eprocess) } as *const u8;
    if img.is_null() {
        return String::new();
    }

    let mut current_process_thread_name = String::new();
    let mut counter: usize = 0;
    while unsafe { core::ptr::read_unaligned(img) } != 0 && counter < 15 {
        current_process_thread_name.push(unsafe { *img } as char);
        img = unsafe { img.add(1) };
        counter += 1;
    }

    current_process_thread_name
}