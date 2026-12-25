#![allow(unused_unsafe)]
#![allow(dead_code)]
#![allow(non_snake_case)]
use core::{
    ffi::{CStr, c_void},
    ptr,
    slice::from_raw_parts,
};

use alloc::string::String;

use wdk::println;
use wdk_sys::{
    _EPROCESS, _KTHREAD, LIST_ENTRY, UNICODE_STRING,
    _MEMORY_CACHING_TYPE, _MM_PAGE_PRIORITY,
    _MODE::KernelMode,
    PAGE_READWRITE,
    ntddk::{
        IoAllocateMdl, IoFreeMdl, IoThreadToProcess, MmBuildMdlForNonPagedPool,
        MmMapLockedPagesSpecifyCache, MmProtectMdlSystemAddress, MmUnmapLockedPages,
    },
};

unsafe extern "system" {
    pub unsafe fn PsGetProcessImageFileName(p_eprocess: *const c_void) -> *const c_void;
}

#[derive(Debug)]
pub enum DriverError {
    NullPtr,
    ModuleNotFound,
    FunctionNotFoundInModule,
    BufferTooSmall,
    Unknown(String),
}

pub struct ModuleImageBaseInfo {
    pub base_address: *const c_void,
    pub size_of_image: usize,
}

unsafe extern "C" {
    static PsLoadedModuleList: LIST_ENTRY;
}

#[repr(C)]
struct LdrDataTableEntry {
    InLoadOrderLinks: LIST_ENTRY,
    InMemoryOrderLinks: LIST_ENTRY,
    InInitializationOrderLinks: LIST_ENTRY,
    DllBase: *const c_void,
    EntryPoint: *const c_void,
    SizeOfImage: u32,
    _padding: u32,
    FullDllName: UNICODE_STRING,
    BaseDllName: UNICODE_STRING,
}

#[inline(always)]
pub fn get_module_base_and_sz(needle: &str) -> Result<ModuleImageBaseInfo, DriverError> {
    let head = unsafe { &PsLoadedModuleList as *const LIST_ENTRY };
    let mut link = unsafe { (*head).Flink };
    let mut guard: usize = 0;

    while link != head as *mut LIST_ENTRY {
        if guard > 0x1000 {
            break;
        }
        guard += 1;

        if link.is_null() {
            break;
        }

        let entry = link as *mut LdrDataTableEntry;
        let unicode = unsafe { &(*entry).BaseDllName };
        let len = (unicode.Length / 2) as usize;
        let buf = unicode.Buffer;

        if !buf.is_null() && len > 0 && len < 256 {
            let slice = unsafe { from_raw_parts(buf, len) };
            let name = String::from_utf16_lossy(slice);

            if name.eq_ignore_ascii_case(needle) {
                let base = unsafe { (*entry).DllBase };
                let size = unsafe { (*entry).SizeOfImage } as usize;
                if !base.is_null() && size > 0 {
                    return Ok(ModuleImageBaseInfo {
                        base_address: base,
                        size_of_image: size,
                    });
                }
            }
        }

        link = unsafe { (*entry).InLoadOrderLinks.Flink };
    }

    Err(DriverError::ModuleNotFound)
}

pub fn scan_module_for_byte_pattern(
    image_base: *const c_void,
    image_size: usize,
    pattern: &[u8],
) -> Result<*const c_void, DriverError> {
    if image_base.is_null() || image_size == 0 || pattern.is_empty() {
        return Err(DriverError::NullPtr);
    }

    let image_base = image_base as *const u8;
    let mut cursor = image_base;
    let end_of_image = unsafe { image_base.add(image_size) };

    if image_size < pattern.len() {
        return Err(DriverError::BufferTooSmall);
    }

    let last = end_of_image as usize - pattern.len();

    while (cursor as usize) <= last {
        unsafe {
            let bytes = from_raw_parts(cursor, pattern.len());
            if bytes == pattern {
                return Ok(cursor as *const _);
            }
            cursor = cursor.add(1);
        }
    }

    Err(DriverError::FunctionNotFoundInModule)
}

pub unsafe fn write_readonly(
    target: *mut c_void,
    src: *const c_void,
    len: usize,
) -> Result<(), DriverError> {
    if target.is_null() || src.is_null() || len == 0 {
        return Err(DriverError::NullPtr);
    }

    let mdl = unsafe { IoAllocateMdl(target, len as u32, 0, 0, ptr::null_mut()) };
    if mdl.is_null() {
        return Err(DriverError::Unknown(String::from("IoAllocateMdl failed")));
    }

    unsafe {
        MmBuildMdlForNonPagedPool(mdl);
        let _ = MmProtectMdlSystemAddress(mdl, PAGE_READWRITE);
    }

    let mapped = unsafe {
        MmMapLockedPagesSpecifyCache(
            mdl,
            KernelMode as i8,
            _MEMORY_CACHING_TYPE::MmCached as _,
            ptr::null_mut(),
            0,
            _MM_PAGE_PRIORITY::NormalPagePriority as _,
        )
    };

    if mapped.is_null() {
        unsafe { IoFreeMdl(mdl) };
        return Err(DriverError::Unknown(String::from("map failed")));
    }

    unsafe {
        ptr::copy_nonoverlapping(src as *const u8, mapped as *mut u8, len);
        MmUnmapLockedPages(mapped, mdl);
        IoFreeMdl(mdl);
    }

    Ok(())
}

pub fn thread_to_process_name<'a>(thread: *mut _KTHREAD) -> Result<&'a str, DriverError> {
    if thread.is_null() {
        return Err(DriverError::NullPtr);
    }

    let process = unsafe { IoThreadToProcess(thread as *mut _) };

    if process.is_null() {
        println!("PEPROCESS was null.");
        return Err(DriverError::NullPtr);
    }

    eprocess_to_process_name(process as *mut _)
}

pub fn eprocess_to_process_name<'a>(process: *mut _EPROCESS) -> Result<&'a str, DriverError> {
    let name_ptr = unsafe { PsGetProcessImageFileName(process as *mut _) };

    if name_ptr.is_null() {
        println!("Name ptr was null");
        return Err(DriverError::NullPtr);
    }

    let name = match unsafe { CStr::from_ptr(name_ptr as *const i8) }.to_str() {
        Ok(name_str) => name_str,
        Err(e) => {
            println!("Could not get the process name as a str. {e}");
            return Err(DriverError::ModuleNotFound);
        }
    };

    Ok(name)
}