//! Synthetic x64 portable application used only by the EXE capture fixture.
//! No app data, networking, registry, services or runtime dependency.
#![no_std]
#![no_main]

use core::{ffi::c_void, ptr::null_mut};

const fn wide<const N: usize>(ascii: &[u8; N]) -> [u16; N] {
    let mut text = [0; N];
    let mut i = 0;
    while i < N {
        text[i] = ascii[i] as u16;
        i += 1;
    }
    text
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn MessageBoxW(window: *mut c_void, text: *const u16, title: *const u16, kind: u32) -> i32;
}
#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn ExitProcess(code: u32) -> !;
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { ExitProcess(90) }
}
#[unsafe(no_mangle)]
extern "system" fn fixture_entry() -> ! {
    let message = wide(b"AIW captured application: offline control. Close this window normally.\0");
    let title = wide(b"AIW captured application\0");
    let result = unsafe { MessageBoxW(null_mut(), message.as_ptr(), title.as_ptr(), 0) };
    unsafe { ExitProcess(if result == 1 { 0 } else { 1 }) }
}
