#![allow(unused_unsafe)]
#![allow(dead_code)]
#![allow(non_snake_case)]
use wdk_sys::{ntddk::MmGetSystemRoutineAddress, UNICODE_STRING};

static mut ACTIVE_PROCESS_LINKS_OFFSET: usize = 0;
static mut TOKEN_OFFSET: usize = 0;
static mut UNIQUE_PROCESS_ID_OFFSET: usize = 0;
static mut PROTECTION_OFFSET: usize = 0;
static mut SIGNATURE_LEVEL_OFFSET: usize = 0;
static mut SECTION_SIGNATURE_LEVEL_OFFSET: usize = 0;
static mut IMAGE_FILE_NAME_OFFSET: usize = 0;
static mut SYSCALL_PROVIDER_CONTEXT_OFFSET: usize = 0x7d0;
static mut SUPPORTED: bool = false;
static mut INITIALIZED: bool = false;

#[repr(C)]
struct RtlOsVersionInfoW {
    size: u32,
    major: u32,
    minor: u32,
    build: u32,
    platform: u32,
    csd: [u16; 128],
}

unsafe extern "system" {
    fn RtlGetVersion(info: *mut RtlOsVersionInfoW) -> i32;
}

pub unsafe fn initialize() -> bool {
    if unsafe { INITIALIZED } {
        return unsafe { SUPPORTED };
    }

    let mut info = RtlOsVersionInfoW {
        size: core::mem::size_of::<RtlOsVersionInfoW>() as u32,
        major: 0,
        minor: 0,
        build: 0,
        platform: 0,
        csd: [0; 128],
    };

    if unsafe { RtlGetVersion(&mut info) } != 0 {
        unsafe { INITIALIZED = true };
        return false;
    }

    match info.build {
        19041..=19045 => {
            unsafe {
                ACTIVE_PROCESS_LINKS_OFFSET = 0x448;
                TOKEN_OFFSET = 0x4b8;
                UNIQUE_PROCESS_ID_OFFSET = 0x440;
                PROTECTION_OFFSET = 0x87A;
                SIGNATURE_LEVEL_OFFSET = 0x878;
                SECTION_SIGNATURE_LEVEL_OFFSET = 0x879;
                IMAGE_FILE_NAME_OFFSET = 0x5a8;
                SYSCALL_PROVIDER_CONTEXT_OFFSET = 0x7d0;
                SUPPORTED = true;
                INITIALIZED = true;
            }
        }
        22000 | 22621 | 22631 => {
            unsafe {
                ACTIVE_PROCESS_LINKS_OFFSET = 0x448;
                TOKEN_OFFSET = 0x4b8;
                UNIQUE_PROCESS_ID_OFFSET = 0x440;
                PROTECTION_OFFSET = 0x87A;
                SIGNATURE_LEVEL_OFFSET = 0x878;
                SECTION_SIGNATURE_LEVEL_OFFSET = 0x879;
                IMAGE_FILE_NAME_OFFSET = 0x5a8;
                SYSCALL_PROVIDER_CONTEXT_OFFSET = 0x7d0;
                SUPPORTED = true;
                INITIALIZED = true;
            }
        }
        26100 => {
            unsafe {
                ACTIVE_PROCESS_LINKS_OFFSET = 0x1d8;
                TOKEN_OFFSET = 0x248;
                UNIQUE_PROCESS_ID_OFFSET = 0x1d0;
                PROTECTION_OFFSET = 0x5FA;
                SIGNATURE_LEVEL_OFFSET = 0x5F8;
                SECTION_SIGNATURE_LEVEL_OFFSET = 0x5F9;
                IMAGE_FILE_NAME_OFFSET = 0x338;
                SYSCALL_PROVIDER_CONTEXT_OFFSET = 0x7d0;
                SUPPORTED = true;
                INITIALIZED = true;
            }
        }
        _ => {
            let mut ok = true;

            if let Some(off) = unsafe { scan_unique_process_id_offset() } {
                unsafe {
                    UNIQUE_PROCESS_ID_OFFSET = off;
                    ACTIVE_PROCESS_LINKS_OFFSET = off + 8;
                }
            } else {
                ok = false;
            }

            if let Some(off) = unsafe { scan_token_offset() } {
                unsafe { TOKEN_OFFSET = off };
            } else {
                ok = false;
            }

            if let Some(off) = unsafe { scan_image_file_name_offset() } {
                unsafe { IMAGE_FILE_NAME_OFFSET = off };
            } else {
                ok = false;
            }

            match unsafe { scan_protection_offset() } {
                Some(off) if off > 0x100 && off < 0x1000 => unsafe {
                    PROTECTION_OFFSET = off;
                    SIGNATURE_LEVEL_OFFSET = off.saturating_sub(2);
                    SECTION_SIGNATURE_LEVEL_OFFSET = off.saturating_sub(1);
                },
                _ => ok = false,
            }

            unsafe {
                SUPPORTED = ok;
                INITIALIZED = true;
            }
        }
    }

    unsafe { SUPPORTED }
}

unsafe fn export_address(name: &str) -> Option<*const u8> {
    let mut name_buf = [0u16; 64];

    for (i, c) in name.encode_utf16().enumerate() {
        if i < 64 {
            name_buf[i] = c;
        }
    }

    let mut unicode = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: ((name.len() + 1) * 2) as u16,
        Buffer: name_buf.as_mut_ptr(),
    };

    let func = unsafe { MmGetSystemRoutineAddress(&mut unicode) } as *const u8;

    if func.is_null() {
        return None;
    }

    Some(func)
}

unsafe fn scan_unique_process_id_offset() -> Option<usize> {
    let func = unsafe { export_address("PsGetProcessId")? };

    for i in 0..64usize {
        let b = unsafe { core::slice::from_raw_parts(func.add(i), 7) };

        if b[0] == 0x48 && b[1] == 0x8B && b[2] == 0x81 {
            let off = unsafe { core::ptr::read_unaligned(func.add(i + 3) as *const u32) } as usize;
            if off >= 0x100 && off < 0x1000 {
                return Some(off);
            }
        }

        if b[0] == 0x48 && b[1] == 0x8B && b[2] == 0x41 {
            let off = b[3] as usize;
            if off >= 0x40 && off < 0x1000 {
                return Some(off);
            }
        }
    }

    None
}

unsafe fn scan_token_offset() -> Option<usize> {
    let func = unsafe { export_address("PsReferencePrimaryToken")? };

    for i in 0..64usize {
        let b = unsafe { core::slice::from_raw_parts(func.add(i), 7) };

        if b[0] == 0x48 && b[1] == 0x8D && b[2] == 0x81 {
            let off = unsafe { core::ptr::read_unaligned(func.add(i + 3) as *const u32) } as usize;
            if off >= 0x100 && off < 0x1000 {
                let tail = unsafe { core::slice::from_raw_parts(func.add(i + 7), 16) };
                if tail.windows(2).any(|w| w[0] == 0xF0 && w[1] == 0xFF) {
                    return Some(off);
                }
            }
        }
    }

    None
}

unsafe fn scan_image_file_name_offset() -> Option<usize> {
    let func = unsafe { export_address("PsGetProcessImageFileName")? };

    for i in 0..64usize {
        let b = unsafe { core::slice::from_raw_parts(func.add(i), 7) };

        if b[0] == 0x48 && b[1] == 0x8D && b[2] == 0x81 {
            let off = unsafe { core::ptr::read_unaligned(func.add(i + 3) as *const u32) } as usize;
            if off >= 0x100 && off < 0x1000 {
                return Some(off);
            }
        }

        if b[0] == 0x48 && b[1] == 0x8D && b[2] == 0x41 {
            let off = b[3] as usize;
            if off >= 0x40 && off < 0x1000 {
                return Some(off);
            }
        }
    }

    None
}

unsafe fn scan_protection_offset() -> Option<usize> {
    let name = "PsIsProtectedProcess";
    let mut name_buf = [0u16; 32];

    for (i, c) in name.encode_utf16().enumerate() {
        if i < 32 {
            name_buf[i] = c;
        }
    }

    let mut unicode = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: ((name.len() + 1) * 2) as u16,
        Buffer: name_buf.as_mut_ptr(),
    };

    let func = unsafe { MmGetSystemRoutineAddress(&mut unicode) } as *const u8;

    if func.is_null() {
        return None;
    }

    for i in 0..32 {
        let b = unsafe { core::slice::from_raw_parts(func.add(i), 8) };

        if b[0] == 0x0F && b[1] == 0xB6 && b[2] == 0x81 {
            return Some(unsafe { core::ptr::read_unaligned(func.add(i + 3) as *const u32) } as usize);
        }
        if b[0] == 0x8A && b[1] == 0x81 {
            return Some(unsafe { core::ptr::read_unaligned(func.add(i + 2) as *const u32) } as usize);
        }
        if b[0] == 0x0F && b[1] == 0xB6 && b[2] == 0x41 {
            return Some(b[3] as usize);
        }
        if b[0] == 0x8A && b[1] == 0x41 {
            return Some(b[2] as usize);
        }
    }

    None
}

pub unsafe fn active_process_links() -> usize { unsafe { ACTIVE_PROCESS_LINKS_OFFSET } }
pub unsafe fn token() -> usize { unsafe { TOKEN_OFFSET } }
pub unsafe fn unique_process_id() -> usize { unsafe { UNIQUE_PROCESS_ID_OFFSET } }
pub unsafe fn protection() -> usize { unsafe { PROTECTION_OFFSET } }
pub unsafe fn signature_level() -> usize { unsafe { SIGNATURE_LEVEL_OFFSET } }
pub unsafe fn section_signature_level() -> usize { unsafe { SECTION_SIGNATURE_LEVEL_OFFSET } }
pub unsafe fn image_file_name() -> usize { unsafe { IMAGE_FILE_NAME_OFFSET } }
pub unsafe fn syscall_provider_context() -> usize { unsafe { SYSCALL_PROVIDER_CONTEXT_OFFSET } }
pub unsafe fn is_supported() -> bool { unsafe { SUPPORTED } }
pub unsafe fn is_initialized() -> bool { unsafe { INITIALIZED } }