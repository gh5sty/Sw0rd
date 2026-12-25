#![allow(unused_unsafe)]
#![allow(dead_code)]
#![allow(non_snake_case)]
use core::{arch::asm, ffi::c_void, ptr::null_mut};

use wdk::println;
use wdk_sys::{BOOLEAN, ntddk::PsSetCreateThreadNotifyRoutine};

use crate::{
    alt_syscalls::{AltSyscallStatus, AltSyscalls},
    offsets,
    utils::thread_to_process_name,
};

pub fn set_thread_creation_callback() {
    if unsafe { PsSetCreateThreadNotifyRoutine(Some(thread_callback)) } != 0 {
        println!("Failed to call set_thread_creation_callback");
    }
}

pub unsafe extern "C" fn thread_callback(
    _pid: *mut c_void,
    _thread_id: *mut c_void,
    _create: BOOLEAN,
) {
    if _create == 0 {
        return;
    }
    thread_reg_alt_callbacks();
}

pub fn thread_reg_alt_callbacks() {
    if !unsafe { offsets::is_initialized() } {
        return;
    }

    let mut ke_thread: *mut c_void = null_mut();

    unsafe {
        asm!(
            "mov {}, gs:[0x188]",
            out(reg) ke_thread,
        )
    };

    if ke_thread.is_null() || (ke_thread as usize) & 0x7 != 0 {
        println!("Invalid KTHREAD pointer on thread creation.");
        return;
    }

    let thread_process_name = match thread_to_process_name(ke_thread as *mut _) {
        Ok(t) => t.to_lowercase(),
        Err(e) => {
            println!("Could not get process name on new thread creation. {:?}", e);
            return;
        }
    };

    for needle in ["hello_world"] {
        if thread_process_name.contains(&needle) {
            AltSyscalls::configure_thread_for_alt_syscalls(
                ke_thread as *mut _,
                AltSyscallStatus::Enable,
            );
            AltSyscalls::configure_process_for_alt_syscalls(ke_thread as *mut _);
        }
    }
}